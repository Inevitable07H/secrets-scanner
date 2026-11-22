"""Regex patterns for well-known secret formats, plus a generic catch-all."""

import re

# Each pattern: (name, compiled regex, severity)
# Severity reflects how damaging/confirmed the finding typically is.
SECRET_PATTERNS = [
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "high"),
    ("AWS Secret Access Key (contextual)", re.compile(
        r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?"
    ), "critical"),
    ("GitHub Personal Access Token", re.compile(r"\bghp_[A-Za-z0-9]{36}\b"), "critical"),
    ("GitHub OAuth Token", re.compile(r"\bgho_[A-Za-z0-9]{36}\b"), "critical"),
    ("GitHub App Token", re.compile(r"\b(ghu|ghs)_[A-Za-z0-9]{36}\b"), "critical"),
    ("GitHub Fine-grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{70,}\b"), "critical"),
    ("Slack Token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "high"),
    ("Slack Webhook", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}"), "medium"),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), "high"),
    ("Stripe Live Secret Key", re.compile(r"\bsk_live_[A-Za-z0-9]{20,}\b"), "critical"),
    ("Stripe Test Secret Key", re.compile(r"\bsk_test_[A-Za-z0-9]{20,}\b"), "medium"),
    ("Twilio API Key", re.compile(r"\bSK[a-f0-9]{32}\b"), "high"),
    ("SendGrid API Key", re.compile(r"\bSG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}\b"), "high"),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"), "medium"),
    ("Private Key Header", re.compile(
        r"-----BEGIN (RSA|DSA|EC|OPENSSH|PGP)?\s?PRIVATE KEY-----"
    ), "critical"),
    ("Generic API Key/Secret Assignment", re.compile(
        r"(?i)(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)"
        r"\s*[:=]\s*['\"]([A-Za-z0-9/_\-+=]{16,})['\"]"
    ), "medium"),
    ("Hardcoded Password Assignment", re.compile(
        r"(?i)\bpassword\s*[:=]\s*['\"](?!.*\{\{)(?!changeme|example|xxx|placeholder|your_password)([^'\"]{6,})['\"]"
    ), "medium"),
    ("Basic Auth in URL", re.compile(r"https?://[^/\s:]+:[^/\s@]+@[^/\s]+"), "high"),
]


def scan_text_for_secrets(text: str) -> list[dict]:
    """Scan a text blob (file content or a git diff line) for known secret patterns.

    Returns a list of {name, severity, match, start, end} dicts; `match` is the raw
    matched text (callers should redact before display/storage).
    """
    findings = []
    for name, pattern, severity in SECRET_PATTERNS:
        for m in pattern.finditer(text):
            findings.append({
                "name": name,
                "severity": severity,
                "match": m.group(0),
                "start": m.start(),
                "end": m.end(),
            })
    return findings
