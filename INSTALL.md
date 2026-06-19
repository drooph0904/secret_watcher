# Installation Guide

## 1. Prerequisites

- **Python 3.12 or newer** (`python3 --version`)
- **Git**
- **TruffleHog v3** — required for *real* scans. Not needed for `--mock` mode.

### Install TruffleHog

macOS (Homebrew):
```bash
brew install trufflehog
```

Linux / manual (official installer):
```bash
curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh \
  | sh -s -- -b /usr/local/bin
```

Verify:
```bash
trufflehog --version
```

If TruffleHog is installed somewhere not on `PATH`, set `scanner.trufflehog_path` in
`config.toml` to its absolute path.

## 2. Install the project

```bash
git clone <your-repo-url> secret_watcher
cd secret_watcher

python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate

pip install -e ".[dev]"            # installs the `secretwatch` CLI + test deps
```

This installs the `secretwatch` console command into the virtual environment.

## 3. Configure

```bash
cp config.example.toml config.toml
```

Edit `config.toml` to set keywords, thresholds, and your disclosure contact details.

Provide a GitHub token via the environment (recommended; raises Search API rate limits):

```bash
export GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxx
```

A **fine-grained, read-only public-repo** token is sufficient and recommended — this
tool only reads public metadata.

## 4. Verify the install

Run the offline pipeline (no token, no TruffleHog needed):

```bash
secretwatch discover --mock --queue
secretwatch scan --mock
secretwatch stats --mock
secretwatch dashboard --mock --once
```

Run the test suite:

```bash
pytest -q
```

## 5. First real run

```bash
secretwatch discover --queue     # uses GITHUB_TOKEN + config keywords
secretwatch scan                 # uses TruffleHog
secretwatch report               # writes disclosure files to reports/
```

## Troubleshooting

| Symptom | Fix |
|---------|-----|
| `TruffleHog not found` | Install it (step 1) or set `scanner.trufflehog_path`, or use `--mock`. |
| GitHub `403` / rate limit | Set `GITHUB_TOKEN`; the client also backs off automatically. |
| Empty scan queue | Run `secretwatch discover --queue` first. |
| `command not found: secretwatch` | Activate the venv, or run `python -m secret_watcher.cli.main`. |

## Data locations

- Database: `data/secretwatch.db` (created automatically)
- Logs: `data/secretwatch.log`
- Reports: `reports/`

The `data/` directory and generated reports are git-ignored — a findings database holds
exposure metadata and should not be committed.
