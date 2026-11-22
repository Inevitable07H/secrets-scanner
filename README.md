# Secrets & Static Analysis Scanner

Scans a codebase for hardcoded secrets (in current files **and** full git
history) plus language-specific dangerous code patterns in Python,
JavaScript, and Java. Tracks runs over time and diffs each scan against the
last one so you immediately see what's new.

## Why git history matters

Removing a secret from your current files doesn't remove it from git
history — anyone with `git log` can still find it in an old commit. This
tool scans both, separately, so a "fixed" leak still shows up as a finding
until you actually rotate the credential (removal from history via rebase
doesn't undo exposure if it was ever pushed).

## What it detects

**Secrets** (pattern-based, redacted in output):
AWS keys, GitHub tokens (classic, OAuth, fine-grained), Slack tokens/webhooks,
Google API keys, Stripe keys, Twilio/SendGrid keys, JWTs, private key headers,
generic `api_key=`/`secret=`/`password=` assignments, basic auth in URLs.

**High-entropy strings** — a catch-all for secrets that don't match a known
format: any quoted string ≥20 chars with Shannon entropy above the threshold
gets flagged as low-severity for manual review (this *will* have false
positives — hashes, UUIDs, etc. — it's a backstop, not a confirmed finding).

**Dangerous code patterns** by language:
- **Python**: `eval`/`exec`, `os.system`, `subprocess(shell=True)`, `pickle.loads`,
  unsafe `yaml.load`, string-concatenated SQL, `assert` used for security checks
- **JavaScript**: `eval`, `new Function()`, `innerHTML` assignment, `document.write`,
  `child_process.exec` with concatenation, string-concatenated SQL, disabled TLS validation
- **Java**: `Runtime.exec` with concatenation, `ObjectInputStream` deserialization,
  string-concatenated SQL, `Statement` instead of `PreparedStatement`,
  trust-all `X509TrustManager`, hardcoded `SecretKeySpec` keys

## Running in GitHub Codespaces

1. Push this folder to a repo (or add it alongside another project).
2. Open in Codespaces — `requirements.txt` installs automatically. Git is
   already present in the base image, so history scanning works out of the box.
3. Run it against any repo you have checked out in the Codespace:
   ```bash
   python main.py -p /path/to/target-repo
   ```

## Usage

```bash
# Scan current directory, current files + full git history
python main.py -p .

# Scan a specific path
python main.py -p /path/to/repo

# Skip git history (current files only — faster)
python main.py -p . --skip-git-history

# Cap history scan to the most recent N commits (default 500)
python main.py -p . --max-commits 200

# Markdown only, no PDF
python main.py -p . --no-pdf

# Verbose logging
python main.py -p . --verbose
```

## Output

- `data/<target>/<timestamp>.json` — full structured result for that run
- `reports/<target>_<timestamp>.md` — human-readable report
- `reports/<target>_<timestamp>.pdf` — same report as a formatted PDF
- `logs/<target>.log` — run log

Secrets are **redacted** in all output (e.g. `ghp_****************6789`) —
the tool tells you a secret exists and roughly where, it doesn't print it in
full.

## Project layout

```
secrets-scanner/
├── main.py                     # CLI entrypoint / orchestrator
├── modules/
│   ├── secret_patterns.py      # regex patterns for known secret formats
│   ├── dangerous_patterns.py   # per-language risky-code patterns
│   ├── file_scanner.py         # walks working tree, applies patterns + entropy
│   ├── git_history_scanner.py  # walks commit history for secrets
│   ├── diff.py                 # new/resolved findings vs. last run
│   ├── report.py / pdf_report.py
│   └── utils.py                # logging, entropy, redaction, binary detection
├── data/                        # run history (gitignored)
├── reports/                     # generated reports (gitignored)
└── .devcontainer/
```

## Known limitations (be aware before trusting results blindly)

- Pattern-based detection will miss secrets in unusual formats and will
  occasionally flag non-secrets (especially the entropy check) — treat
  findings as leads to verify, not confirmed vulnerabilities.
- Dangerous-pattern checks are regex-based, not full AST analysis — they
  catch the common/obvious forms but can be evaded by unusual formatting
  and won't catch every semantic variant of a risky pattern.
- Large repos with long histories can take a while; use `--max-commits` to
  bound the git history scan.
- This complements, but doesn't replace, tools like `gitleaks`, `trufflehog`,
  `bandit`, or `semgrep` for production use — it's a solid custom tool for
  your own workflow and a good project to extend further.

## A note on what to do with findings

If you find a real secret (confirmed, not a false positive): **rotate the
credential**, don't just delete it from the file. If it was ever pushed to a
remote, assume it's compromised regardless of whether you scrub history
afterward.
