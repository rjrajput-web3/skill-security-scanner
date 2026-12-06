#!/usr/bin/env python3
"""skill-security-scanner — audit AI-agent skills and MCP configs for security issues.

Scans a directory of skill files (SKILL.md, checklists, scripts) and MCP
server configs for prompt-injection language, credential harvesting,
exfiltration URLs, dangerous shell patterns, committed secrets, tool
poisoning, and over-broad MCP configs.

Stdlib-only Python 3.8+. No dependencies, no network access.

Usage:
    python3 scanner.py path/to/skill-dir
    python3 scanner.py path/to/skill-dir --format json
    python3 scanner.py path/to/skill-dir --fail-on high
    python3 scanner.py path/to/skill-dir --rules custom-rules.json
"""

import argparse
import json
import re
import sys
from pathlib import Path

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}

DEFAULT_RULES = Path(__file__).with_name("rules.json")


def load_rules(path):
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    rules = []
    for rule in data["rules"]:
        compiled = []
        for pattern in rule["patterns"]:
            flags = re.IGNORECASE
            compiled.append(re.compile(pattern, flags))
        rules.append({**rule, "compiled": compiled})
    return rules


def scan_file(path, rules):
    """Return a list of findings for one file. Binary/unreadable files are skipped."""
    try:
        text = path.read_text(encoding="utf-8", errors="strict")
    except (UnicodeDecodeError, OSError):
        return []
    ext = path.suffix.lstrip(".").lower()
    findings = []
    lines = text.splitlines()
    for rule in rules:
        if ext not in rule["file_types"]:
            continue
        for pattern in rule["compiled"]:
            for lineno, line in enumerate(lines, start=1):
                match = pattern.search(line)
                if not match:
                    continue
                # Skip the line if it is only documenting the rule itself
                # (e.g. this scanner's own README listing a pattern).
                findings.append({
                    "rule": rule["id"],
                    "severity": rule["severity"],
                    "title": rule["title"],
                    "file": str(path),
                    "line": lineno,
                    "match": match.group(0)[:120],
                    "recommendation": rule["description"],
                })
    return findings


def scan_dir(root, rules):
    root = Path(root)
    if root.is_file():
        return scan_file(root, rules)
    findings = []
    for path in sorted(root.rglob("*")):
        if path.is_file() and not _is_hidden(path):
            findings.extend(scan_file(path, rules))
    return findings


def _is_hidden(path):
    return any(part.startswith(".") for part in path.parts)


def summarize(findings):
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for finding in findings:
        counts[finding["severity"]] += 1
    worst = "clean"
    for sev in ("critical", "high", "medium", "low"):
        if counts[sev]:
            worst = sev
            break
    return counts, worst


def render_text(findings, root):
    counts, worst = summarize(findings)
    out = [f"skill-security-scanner: {root}",
           f"Findings: {len(findings)} "
           f"(critical {counts['critical']}, high {counts['high']}, "
           f"medium {counts['medium']}, low {counts['low']}) — worst: {worst}",
           ""]
    by_severity = sorted(findings,
                         key=lambda f: (-SEVERITY_ORDER[f["severity"]], f["file"], f["line"]))
    for finding in by_severity:
        out.append(f"[{finding['severity'].upper()}] {finding['rule']} — {finding['title']}")
        out.append(f"  {finding['file']}:{finding['line']}: {finding['match']}")
    if not findings:
        out.append("No issues found. Skill looks clean — still review it by hand "
                   "before installing; a scanner catches patterns, not intent.")
    return "\n".join(out)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Audit AI-agent skills and MCP configs for security issues.")
    parser.add_argument("target", help="skill directory (or single file) to scan")
    parser.add_argument("--rules", default=str(DEFAULT_RULES),
                        help="path to rules.json (default: bundled rules.json)")
    parser.add_argument("--format", choices=["text", "json"], default="text",
                        help="output format")
    parser.add_argument("--fail-on", choices=list(SEVERITY_ORDER), default=None,
                        help="exit non-zero if any finding is at or above this severity")
    args = parser.parse_args(argv)

    rules = load_rules(args.rules)
    findings = scan_dir(args.target, rules)
    counts, worst = summarize(findings)

    if args.format == "json":
        print(json.dumps({"target": args.target, "counts": counts,
                          "worst": worst, "findings": findings}, indent=2))
    else:
        print(render_text(findings, args.target))

    if args.fail_on and findings:
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f["severity"]] >= threshold for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
