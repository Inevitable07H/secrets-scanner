"""Language-specific dangerous code pattern checks (not secrets — risky constructs)."""

import re

# Each entry: (name, compiled regex, severity, description)
DANGEROUS_PATTERNS = {
    "python": [
        ("eval() usage", re.compile(r"\beval\s*\("), "high",
         "eval() executes arbitrary code built from strings; a common injection vector."),
        ("exec() usage", re.compile(r"\bexec\s*\("), "high",
         "exec() executes arbitrary code; avoid on anything derived from user input."),
        ("os.system() usage", re.compile(r"\bos\.system\s*\("), "medium",
         "Shell command execution; prefer subprocess with a list of args, no shell=True."),
        ("subprocess with shell=True", re.compile(r"subprocess\.\w+\([^)]*shell\s*=\s*True"), "high",
         "shell=True allows shell metacharacter injection if any part of the command is user-controlled."),
        ("pickle.loads on untrusted data", re.compile(r"\bpickle\.loads?\s*\("), "high",
         "Unpickling untrusted data can lead to arbitrary code execution."),
        ("yaml.load without SafeLoader", re.compile(r"yaml\.load\s*\((?!.*Loader\s*=\s*yaml\.SafeLoader)"), "medium",
         "yaml.load without SafeLoader can instantiate arbitrary Python objects."),
        ("Hardcoded SQL string concatenation", re.compile(
            r"(?i)(SELECT|INSERT|UPDATE|DELETE)\s+.{0,80}['\"]?\s*\+\s*\w+"), "medium",
         "String-concatenated SQL is a classic SQL injection vector; use parameterized queries."),
        ("assert for security checks", re.compile(r"^\s*assert\s+.*(auth|permission|is_admin|logged_in)", re.IGNORECASE), "low",
         "assert statements are stripped when Python runs with -O; never use them for security checks."),
    ],
    "javascript": [
        ("eval() usage", re.compile(r"\beval\s*\("), "high",
         "eval() executes arbitrary code built from strings; a common injection vector."),
        ("new Function() from string", re.compile(r"new\s+Function\s*\("), "high",
         "Function constructor from a string behaves like eval(); avoid on dynamic input."),
        ("innerHTML assignment", re.compile(r"\.innerHTML\s*="), "medium",
         "Direct innerHTML assignment can lead to XSS if the value includes unsanitized input."),
        ("document.write usage", re.compile(r"document\.write\s*\("), "low",
         "document.write can introduce XSS and is generally considered bad practice."),
        ("child_process exec with concatenation", re.compile(
            r"child_process\.exec\s*\([^)]*\+"), "high",
         "Concatenating into exec() risks shell injection; use execFile with an argument array instead."),
        ("Hardcoded SQL string concatenation", re.compile(
            r"(?i)(SELECT|INSERT|UPDATE|DELETE)\s+.{0,80}['\"]?\s*\+\s*\w+"), "medium",
         "String-concatenated SQL is a classic SQL injection vector; use parameterized queries."),
        ("Disabled TLS certificate validation", re.compile(
            r"rejectUnauthorized\s*:\s*false"), "high",
         "Disabling TLS certificate validation exposes connections to MITM attacks."),
    ],
    "java": [
        ("Runtime.exec with concatenation", re.compile(
            r"Runtime\.getRuntime\(\)\.exec\s*\([^)]*\+"), "high",
         "Concatenating into Runtime.exec() risks command injection."),
        ("ObjectInputStream (deserialization)", re.compile(r"\bnew\s+ObjectInputStream\b"), "high",
         "Deserializing untrusted data via ObjectInputStream is a known RCE vector in Java."),
        ("Hardcoded SQL string concatenation", re.compile(
            r"(?i)(SELECT|INSERT|UPDATE|DELETE)\s+.{0,80}['\"]?\s*\+\s*\w+"), "medium",
         "String-concatenated SQL is a classic SQL injection vector; use PreparedStatement instead."),
        ("Statement instead of PreparedStatement", re.compile(
            r"createStatement\s*\(\s*\)"), "low",
         "createStatement() combined with concatenated input enables SQL injection; prefer PreparedStatement."),
        ("Trust-all X509TrustManager", re.compile(
            r"X509TrustManager\s*\(\s*\)\s*\{"), "high",
         "Custom TrustManagers that accept all certificates defeat TLS validation."),
        ("Hardcoded cryptographic key", re.compile(
            r"(?i)SecretKeySpec\s*\(\s*['\"]"), "medium",
         "A hardcoded key passed directly to SecretKeySpec suggests a non-rotatable, committed key."),
    ],
}


def scan_text_for_dangerous_patterns(text: str, language: str) -> list[dict]:
    patterns = DANGEROUS_PATTERNS.get(language, [])
    findings = []
    for name, pattern, severity, description in patterns:
        for m in pattern.finditer(text):
            findings.append({
                "name": name,
                "severity": severity,
                "description": description,
                "start": m.start(),
                "end": m.end(),
            })
    return findings
