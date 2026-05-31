# leakhound

> Scan a directory for accidentally committed secrets and API keys — and fail CI before they reach `main`.

[![CI](https://github.com/your-username/leakhound/actions/workflows/ci.yml/badge.svg)](https://github.com/your-username/leakhound/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

`leakhound` is a small command-line tool that walks your project's files and flags
likely secrets — AWS keys, GitHub/Slack tokens, private keys — using two complementary
techniques: **regular-expression rules** for known key formats and a **Shannon-entropy
heuristic** for unknown, random-looking strings. It prints a clean report and exits
**non-zero** when it finds something, so you can drop it into CI as a guard.

> ⚠️ Replace `your-username` in the badge/links above once you push this to GitHub.

## Demo

```text
$ leakhound examples/
                        leakhound — potential secrets
┏━━━━━━━━━━━━━┳━━━━━━┳━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━┓
┃ File        ┃ Line ┃ Rule                ┃ Confidence ┃ Secret (redacted) ┃
┡━━━━━━━━━━━━━╇━━━━━━╇━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━┩
│ config.py   │    4 │ aws-access-key-id   │ high       │ AKIA******MPLE    │
│ config.py   │    5 │ github-token        │ high       │ ghp_******Q7r8    │
│ service.env │    2 │ high-entropy-string │ low        │ SESS******O4kW    │
└─────────────┴──────┴─────────────────────┴────────────┴───────────────────┘

Found 3 potential secret(s): 2 high, 1 low.
$ echo $?
1
```

Secrets are always **redacted** in output (even in `--json`) so the report itself never
leaks the value into a terminal or CI log.

## Install

Not on PyPI — install from source:

```bash
git clone https://github.com/your-username/leakhound.git
cd leakhound
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e .                 # adds the `leakhound` command
```

## Usage

```bash
leakhound                 # scan the current directory
leakhound path/to/repo    # scan a directory
leakhound config.py       # scan a single file
leakhound . --json        # machine-readable output (for CI / tooling)
leakhound . --strict      # also fail on low-confidence (entropy) findings
```

### Exit codes (this is what makes it CI-friendly)

| Code | Meaning |
|------|---------|
| `0`  | Clean — no findings (or only low-confidence ones, without `--strict`) |
| `1`  | Secret(s) found — fail the build |
| `2`  | Usage error (e.g. the path doesn't exist) |

### In a CI pipeline

```yaml
- name: Scan for secrets
  run: |
    pip install -e .
    leakhound .
```

## How it works

A small four-stage pipeline. Each stage is a plain function, so each is easy to test
in isolation:

```
 leakhound <path>
       │
       ▼
   scanner.py     walk the tree (prune .git/node_modules/.venv…),
       │          skip binary (NUL byte) and >1 MB files, read line by line
       ▼
  detectors/      regex_rules.scan_line  → HIGH-confidence (known formats)
       │          entropy.scan_line      → LOW-confidence  (random-looking)
       ▼          (both share one interface: scan_line(path, line_no, text))
   models.py      each hit becomes a frozen Finding(path, line, rule, match, confidence)
       │
       ▼
   report.py      render a Rich table or redacted JSON,
                  and compute the exit code (the two-tier policy)
```

### Detection rules

**Regex (high-confidence)** — anchored patterns for documented key formats:
`aws-access-key-id`, `github-token`, `slack-token`, `google-api-key`,
`stripe-secret-key`, and PEM `private-key` headers.

**Entropy (low-confidence)** — Shannon entropy `H = −Σ p(c)·log₂ p(c)` measures how
random a string is. We extract long base64/hex runs (≥ 24 chars) and flag the ones whose
entropy crosses a strict threshold (base64 ≥ 4.5, hex ≥ 3.5), catching secrets that match
no known format.

## Key decisions & tradeoffs

| Decision | Why | Tradeoff |
|----------|-----|----------|
| **Regex + entropy together** | Regex is precise but only finds known formats; entropy finds the unknown ones | Entropy is noisy (hashes/UUIDs look random too) |
| **Two-tier exit code** | Regex hits fail CI; entropy hits only warn (unless `--strict`) | A real secret in an unknown format won't fail CI by default |
| **Working tree only, not git history** | Keeps scope small and the tool fast | Secrets buried in old commits are missed (the honest next step) |
| **Line-based scanning** | Simple, gives exact line numbers, easy to test | Multi-line secrets (full PEM blocks) only match on their header line |
| **Always redact output** | A scanner that prints live secrets is worse than none | You see *where* a secret is, not its full value |
| **`src/` layout + thin CLI** | Forces testing the *installed* package; logic lives in pure functions | A little more directory nesting |

## Limitations & what I'd do next

- **Git history scanning** — where real leaks usually hide; the biggest natural extension.
- **Entropy false positives** — git SHAs and hashes are high-entropy; that's *why* entropy
  findings are low-confidence/warn-only. A custom allowlist/baseline would help.
- **More rules + `.leakhoundignore`** — broaden coverage and let teams suppress known-safe hits.
- **Performance at scale** — streaming and parallelism for very large monorepos.

## Development

```bash
pip install -e '.[dev]'   # install with pytest + ruff
pytest -q                 # run the test suite
ruff check .              # lint
ruff format .             # auto-format
```

CI (GitHub Actions) runs `ruff` + `pytest` on Python 3.9 and 3.13 for every push and PR.

## License

[MIT](LICENSE) © Guy Forsht
