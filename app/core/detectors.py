
import re


SECRET_PATTERNS = {
    "AWS Access Key": {
        "pattern": r"\bAKIA[0-9A-Z]{16}\b",
        "severity": "CRITICAL"
    },

    "GitHub Token": {
        "pattern": r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b",
        "severity": "CRITICAL"
    },

    "Google API Key": {
        "pattern": r"\bAIza[0-9A-Za-z_-]{35}\b",
        "severity": "HIGH"
    },

    "Private Key": {
        "pattern": r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
        "severity": "CRITICAL"
    },

    "Hardcoded Password": {
        "pattern": r"""(?i)\b(?:password|passwd|pwd)\s*[:=]\s*['"][^'"]{4,}['"]""",
        "severity": "HIGH"
    },

    "API Key or Token": {
        "pattern": r"""(?i)\b(?:api_key|api_token|access_token)\s*[:=]\s*['"][^'"]{8,}['"]""",
        "severity": "HIGH"
    },

    "Generic Secret": {
        "pattern": r"""(?i)\b(?:client_secret|app_secret|secret_key)\s*[:=]\s*['"][^'"]{8,}['"]""",
        "severity": "HIGH"
    },

    "JWT Token": {
        "pattern": r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
        "severity": "HIGH"
    },

    "Slack Token": {
        "pattern": r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
        "severity": "CRITICAL"
    },

    "Database Connection String": {
        "pattern": r"(?i)\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql)://[^/\s:]+:[^@\s]+@[^/\s]+",
        "severity": "CRITICAL"
    }
}


PLACEHOLDER_VALUES = {
    "your_api_key",
    "your_secret",
    "your_password",
    "example",
    "changeme",
    "replace_me",
    "placeholder",
    "dummy",
    "test",
    "null",
    "none"
}

def mask_secret(value):
    assignment_match = re.search(
        r"""[:=]\s*(['"])(.*?)\1""",
        value
    )

    if assignment_match:
        value = assignment_match.group(2)

    if len(value) <= 8:
        return "*" * len(value)

    return value[:4] + "*" * (len(value) - 8) + value[-4:]



def is_placeholder(value):
    normalized = value.lower().strip().strip("'\"")

    # Extract quoted value from assignments
    quoted = re.search(r"""['"]([^'"]+)['"]\s*$""", value)

    if quoted:
        normalized = quoted.group(1).lower().strip()

    if normalized in PLACEHOLDER_VALUES:
        return True

    if normalized.startswith("your_"):
        return True

    return False




def detect_secrets(content):
    findings = []
    seen = set()

    for line_number, line in enumerate(content.splitlines(), start=1):

        for secret_type, details in SECRET_PATTERNS.items():

            matches = re.finditer(details["pattern"], line)

            for match in matches:

                matched_value = match.group()

                if is_placeholder(matched_value):
                    continue

                finding_key = (
                    secret_type,
                    line_number,
                    matched_value
                )

                if finding_key in seen:
                    continue

                seen.add(finding_key)

                # Confidence classification
                if secret_type in {
                    "AWS Access Key",
                    "GitHub Token",
                    "Google API Key",
                    "Private Key",
                    "Slack Token",
                    "JWT Token"
                }:
                    confidence = "HIGH"

                elif secret_type in {
                    "Hardcoded Password",
                    "API Key or Token",
                    "Database Connection String"
                }:
                    confidence = "MEDIUM"

                else:
                    confidence = "LOW"

                findings.append({
                    "type": secret_type,
                    "severity": details["severity"],
                    "confidence": confidence,
                    "line": line_number,
                    "preview": mask_secret(matched_value)
                })

    return findings
