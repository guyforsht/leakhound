# leakhound

> Scan a directory for accidentally committed secrets and API keys.

`leakhound` is a small command-line tool that walks a project's files and flags
likely secrets (API keys, tokens, private keys) using a mix of **regular-expression
rules** and a **Shannon-entropy heuristic**. It prints a clean report and exits with a
**non-zero status** when it finds something — so you can wire it into CI to fail a build
before a secret reaches `main`.

> ⚠️ **Work in progress.** This README grows as the tool is built. See the status below.

## Status

- [x] Project scaffold (CLI skeleton, packaging, tooling)
- [ ] Detection engine (regex + entropy)
- [ ] Report output + exit codes
- [ ] Tests + CI
- [ ] Full docs & demo

## Quick start (development)

```bash
# 1. Create an isolated environment for this project
python3 -m venv .venv

# 2. Activate it (your shell prompt will change)
source .venv/bin/activate          # macOS / Linux

# 3. Install the project in "editable" mode, with dev tools
pip install -e '.[dev]'

# 4. You now have a real `leakhound` command
leakhound --help
```

## License

MIT (to be added).
