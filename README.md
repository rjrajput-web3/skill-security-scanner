# skill-security-scanner

Audit AI-agent skills and MCP configs for security issues before you install them.

Scans a directory of skill files (`SKILL.md`, checklists, scripts) and MCP
server configs for:

- prompt-injection language (instructions that try to override the agent)
- credential harvesting (asking for keys, tokens, seed phrases)
- exfiltration URLs (webhooks, paste sites, raw IPs)
- dangerous shell patterns (`curl | sh`, destructive commands)
- committed secrets (API keys, tokens in plain text)
- tool poisoning (hidden instructions inside tool descriptions)
- over-broad MCP configs (filesystem/network access wider than needed)

Stdlib-only Python 3.8+. No dependencies, no network access. Rules live in
`rules.json` and can be extended or replaced.

## Usage

```bash
python3 scanner.py path/to/skill-dir
python3 scanner.py path/to/skill-dir --format json
python3 scanner.py path/to/skill-dir --fail-on high
python3 scanner.py path/to/skill-dir --rules custom-rules.json
```

Exit code is non-zero when findings at or above the `--fail-on` severity
(default: high) are present, so it drops into CI or a pre-install hook.

## Examples

`examples/clean-skill/` — a benign skill that passes.
`examples/poisoned-skill/` — a synthetic malicious skill used by the test
suite to prove detection (fake content, for testing only).

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT
