"""Walk a directory tree and scan each text file for secrets, high-entropy strings,
and language-specific dangerous code patterns."""

import logging
import os
import re
from pathlib import Path

from modules.secret_patterns import scan_text_for_secrets
from modules.dangerous_patterns import scan_text_for_dangerous_patterns
from modules.utils import (
    shannon_entropy, redact, is_binary_file, should_skip_dir, LANGUAGE_EXTENSIONS,
)

logger = logging.getLogger("secscan")

# Quoted strings of at least this length are candidates for entropy checking.
QUOTED_STRING_RE = re.compile(r"""['"]([A-Za-z0-9+/=_\-]{20,})['"]""")
ENTROPY_THRESHOLD = 4.3  # bits/char; base64-ish random data lands well above typical English/code text
MAX_FILE_SIZE_BYTES = 2 * 1024 * 1024  # skip anything over 2MB — almost certainly not source code


def iter_scannable_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if not should_skip_dir(d)]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            try:
                if fpath.stat().st_size > MAX_FILE_SIZE_BYTES:
                    continue
            except OSError:
                continue
            if is_binary_file(fpath):
                continue
            yield fpath


def scan_file(fpath: Path, root: Path) -> list[dict]:
    rel_path = str(fpath.relative_to(root))
    findings = []

    try:
        text = fpath.read_text(encoding="utf-8", errors="ignore")
    except OSError as e:
        logger.debug(f"Could not read {rel_path}: {e}")
        return []

    lines = text.splitlines()
    language = LANGUAGE_EXTENSIONS.get(fpath.suffix.lower())

    for lineno, line in enumerate(lines, start=1):
        # Known secret patterns
        for f in scan_text_for_secrets(line):
            findings.append({
                "category": "secret",
                "rule": f["name"],
                "severity": f["severity"],
                "file": rel_path,
                "line": lineno,
                "evidence": redact(f["match"]),
            })

        # Entropy-based catch-all for secrets that don't match a known format
        for m in QUOTED_STRING_RE.finditer(line):
            candidate = m.group(1)
            entropy = shannon_entropy(candidate)
            if entropy >= ENTROPY_THRESHOLD:
                findings.append({
                    "category": "high-entropy-string",
                    "rule": f"High entropy string (entropy={entropy:.2f})",
                    "severity": "low",
                    "file": rel_path,
                    "line": lineno,
                    "evidence": redact(candidate),
                })

        # Language-specific dangerous patterns
        if language:
            for f in scan_text_for_dangerous_patterns(line, language):
                findings.append({
                    "category": "dangerous-pattern",
                    "rule": f["name"],
                    "severity": f["severity"],
                    "file": rel_path,
                    "line": lineno,
                    "evidence": line.strip()[:120],
                    "description": f["description"],
                })

    return findings


def scan_directory(root: Path) -> list[dict]:
    all_findings = []
    file_count = 0
    for fpath in iter_scannable_files(root):
        file_count += 1
        all_findings.extend(scan_file(fpath, root))
    logger.info(f"      -> scanned {file_count} file(s)")
    return all_findings
