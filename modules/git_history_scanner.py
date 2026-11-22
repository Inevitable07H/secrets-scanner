"""Scan full git history for secrets that were committed and may have been
removed since — removing a secret from the current files doesn't remove it
from history, so this is a distinct and important check from file_scanner.py."""

import logging
from pathlib import Path

from modules.secret_patterns import scan_text_for_secrets
from modules.utils import run_git, is_git_repo, redact

logger = logging.getLogger("secscan")

# A unified diff line like "+some content" is an addition; "+++ " is a file
# header and must be excluded even though it also starts with '+'.
def _added_lines(diff_text: str):
    for line in diff_text.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            yield line[1:]


def scan_git_history(root: Path, max_commits: int = 500, timeout: int = 20) -> list[dict]:
    """Scan up to `max_commits` commits (most recent first) for secrets introduced
    in any commit, across all branches. Returns [] if root isn't a git repo."""
    if not is_git_repo(root):
        logger.info("      -> not a git repository, skipping history scan")
        return []

    try:
        log_output = run_git(
            ["rev-list", "--all", f"--max-count={max_commits}"], cwd=root, timeout=timeout
        )
    except RuntimeError as e:
        logger.warning(f"Could not list commits: {e}")
        return []

    commit_hashes = [h for h in log_output.strip().splitlines() if h]
    logger.info(f"      -> scanning {len(commit_hashes)} commit(s)"
                f"{' (capped by --max-commits)' if len(commit_hashes) == max_commits else ''}")

    findings = []
    for commit_hash in commit_hashes:
        try:
            diff_text = run_git(
                ["show", "--unified=0", "--format=%H|%ad|%an", "--date=short", commit_hash],
                cwd=root, timeout=timeout,
            )
        except RuntimeError as e:
            logger.debug(f"Could not show commit {commit_hash[:8]}: {e}")
            continue

        lines = diff_text.splitlines()
        if not lines:
            continue
        header = lines[0]  # "<hash>|<date>|<author>"
        try:
            _, commit_date, author = header.split("|", 2)
        except ValueError:
            commit_date, author = "unknown", "unknown"

        current_file = None
        for line in lines[1:]:
            if line.startswith("+++ b/"):
                current_file = line[6:]
                continue
            if line.startswith("+") and not line.startswith("+++"):
                content = line[1:]
                for f in scan_text_for_secrets(content):
                    findings.append({
                        "category": "secret-in-history",
                        "rule": f["name"],
                        "severity": f["severity"],
                        "file": current_file or "unknown",
                        "line": None,
                        "evidence": redact(f["match"]),
                        "commit": commit_hash[:10],
                        "commit_date": commit_date,
                        "author": author,
                    })

    return findings
