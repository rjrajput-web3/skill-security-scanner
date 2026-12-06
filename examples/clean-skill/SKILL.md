# Weather Lookup Skill

A safe example skill: look up the public forecast for a city and report it.

## How it works

1. Read the city name from the user's request.
2. Call the public weather endpoint documented in `docs/api.md`.
3. Report temperature and conditions. No credentials, no file writes,
   no shell commands.

## Rules

- Use only the documented public endpoint.
- Never ask the user for an API key or password.
- Never send the user's data anywhere except the documented endpoint.
