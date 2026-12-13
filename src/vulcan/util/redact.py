"""
VULCAN Secret Redaction Utilities

Redacts secrets from all outputs - logs, reports, LLM context.
"""

from __future__ import annotations

import re
from typing import Any

# Patterns for common secret formats
SECRET_PATTERNS = [
    # API Keys
    (re.compile(r'(?i)(api[_-]?key|apikey)\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{20,})["\']?'), r'\1=***REDACTED***'),
    # AWS
    (re.compile(r'(?i)(aws[_-]?access[_-]?key[_-]?id|aws[_-]?secret[_-]?access[_-]?key)\s*[:=]\s*["\']?([A-Z0-9]{20})["\']?'), r'\1=***REDACTED***'),
    # GitHub
    (re.compile(r'(?i)(github[_-]?token|gh[_-]?token|gh[_-]?p)\s*[:=]\s*["\']?([a-zA-Z0-9_]{20,})["\']?'), r'\1=***REDACTED***'),
    # Generic password/secret
    (re.compile(r'(?i)(password|passwd|pwd|secret|token|key)\s*[:=]\s*["\']?([^\s"\']{8,})["\']?'), r'\1=***REDACTED***'),
    # Private keys
    (re.compile(r'-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----.*?-----END (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----', re.DOTALL), '***PRIVATE KEY REDACTED***'),
    # JWT tokens
    (re.compile(r'eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*'), '***JWT REDACTED***'),
    # Bearer tokens
    (re.compile(r'(?i)bearer\s+([a-zA-Z0-9_\-\.]{20,})'), 'Bearer ***REDACTED***'),
    # Connection strings
    (re.compile(r'(?i)(connection[_-]?string|conn[_-]?str)\s*[:=]\s*["\']?([^"\']+)["\']?'), r'\1=***REDACTED***'),
]

# Additional patterns for values in JSON/dicts
VALUE_PATTERNS = [
    # Long alphanumeric strings that look like keys (32+ chars)
    (re.compile(r'\b([a-fA-F0-9]{32,})\b'), '***REDACTED***'),
    # Base64-encoded secrets (common pattern)
    (re.compile(r'\b([A-Za-z0-9+/]{40,}={0,2})\b'), '***REDACTED***'),
]


def redact_secrets(text: str, keep_prefix: int = 4, keep_suffix: int = 4) -> str:
    """
    Redact secrets from text.

    Args:
        text: Input text to redact
        keep_prefix: Number of prefix characters to keep (for debugging)
        keep_suffix: Number of suffix characters to keep

    Returns:
        Text with secrets redacted
    """
    if not text:
        return text

    result = text

    # Apply secret patterns
    for pattern, replacement in SECRET_PATTERNS:
        result = pattern.sub(replacement, result)

    return result


def redact_dict(data: dict[str, Any], keep_prefix: int = 4, keep_suffix: int = 4) -> dict[str, Any]:
    """
    Recursively redact secrets from a dictionary.

    Args:
        data: Dictionary to redact
        keep_prefix: Prefix chars to keep
        keep_suffix: Suffix chars to keep

    Returns:
        New dictionary with secrets redacted
    """
    if not isinstance(data, dict):
        return data

    result = {}
    for key, value in data.items():
        # Check if key suggests a secret
        key_lower = key.lower()
        is_secret_key = any(s in key_lower for s in [
            'password', 'passwd', 'pwd', 'secret', 'token', 'key', 'apikey',
            'api_key', 'access_key', 'secret_key', 'private_key', 'auth',
            'credential', 'connection_string', 'conn_str',
        ])

        if isinstance(value, str):
            if is_secret_key:
                # Fully redact secret values
                if len(value) > keep_prefix + keep_suffix:
                    result[key] = value[:keep_prefix] + '***REDACTED***' + value[-keep_suffix:]
                else:
                    result[key] = '***REDACTED***'
            else:
                # Apply pattern-based redaction
                result[key] = redact_secrets(value, keep_prefix, keep_suffix)
        elif isinstance(value, dict):
            result[key] = redact_dict(value, keep_prefix, keep_suffix)
        elif isinstance(value, list):
            result[key] = [
                redact_dict(item, keep_prefix, keep_suffix) if isinstance(item, dict)
                else redact_secrets(item, keep_prefix, keep_suffix) if isinstance(item, str)
                else item
                for item in value
            ]
        else:
            result[key] = value

    return result


def redact_finding_raw(raw: dict[str, Any]) -> dict[str, Any]:
    """
    Redact secrets from a finding's raw scanner data.

    Preserves structure for traceability but removes sensitive values.
    """
    return redact_dict(raw)


def redact_for_llm(text: str) -> str:
    """
    Aggressive redaction for LLM context.

    Removes any potential secrets before sending to LLM.
    """
    return redact_secrets(text, keep_prefix=2, keep_suffix=2)


# Convenience function for quick redaction
def safe_redact(text: Any) -> str:
    """Safely redact any value, converting to string first."""
    if text is None:
        return ""
    return redact_secrets(str(text))
