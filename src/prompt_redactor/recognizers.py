"""High-precision recognisers for personal data and secrets in plain text.

Every recogniser is local and deterministic: regular expressions plus, where
the format defines one, a checksum validator (Luhn for payment card numbers,
the Social Security Administration's assignment rules for US Social Security
numbers). No machine-learning model is downloaded or run, so a false negative
is a missing pattern, never a model guess, and the rules can be audited by
reading this file.

Recognisers favour precision over recall: a value is only reported when its
shape is distinctive enough that ordinary prose and code identifiers are not
swept up. Person and place names are deliberately NOT recognised — without a
model they cannot be detected reliably, and guessing at them destroys the
coreference the placeholder vault exists to preserve.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class RecognizedValue:
    """One sensitive value found in a text, with its exact span."""

    kind: str
    placeholder_prefix: str
    start_offset: int
    end_offset: int
    original_text: str


def _passes_luhn_checksum(digits: str) -> bool:
    """Return True when a digit string satisfies the Luhn checksum."""
    checksum_total = 0
    for position_from_right, character in enumerate(reversed(digits)):
        digit = int(character)
        if position_from_right % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum_total += digit
    return checksum_total % 10 == 0


def _is_plausible_social_security_number(digits: str) -> bool:
    """Apply the SSA assignment rules: area 001-665/667-899, group 01-99, serial 0001-9999."""
    area_number = int(digits[0:3])
    group_number = int(digits[3:5])
    serial_number = int(digits[5:9])
    if area_number == 0 or area_number == 666 or 900 <= area_number <= 999:
        return False
    return group_number != 0 and serial_number != 0


# Each entry: (kind, placeholder prefix, compiled pattern, optional validator
# receiving the matched digit string / full match text).
_PATTERN_RECOGNIZERS: list[tuple[str, str, re.Pattern[str], str]] = [
    (
        "private_key_block",
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"
            r"[\s\S]*?-----END (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"
        ),
        "none",
    ),
    (
        "email_address",
        "EMAIL_ADDRESS",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "none",
    ),
    (
        "openai_style_api_key",
        "API_KEY",
        re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"),
        "none",
    ),
    (
        "aws_access_key_id",
        "ACCESS_KEY",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "none",
    ),
    (
        "github_access_token",
        "ACCESS_TOKEN",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b"),
        "none",
    ),
    (
        "slack_access_token",
        "ACCESS_TOKEN",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
        "none",
    ),
    (
        "json_web_token",
        "ACCESS_TOKEN",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        "none",
    ),
    (
        "bearer_authorization_header",
        "ACCESS_TOKEN",
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}"),
        "bearer_value_only",
    ),
    (
        "url_with_password",
        "CONNECTION_STRING",
        re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@]+:[^\s:/@]+@[^\s/]+"),
        "none",
    ),
    (
        "credit_card_number",
        "CREDIT_CARD",
        re.compile(r"\b(?:\d[ -]?){12,18}\d\b"),
        "luhn",
    ),
    (
        "us_social_security_number",
        "SOCIAL_SECURITY_NUMBER",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "social_security",
    ),
    (
        "phone_number",
        "PHONE_NUMBER",
        re.compile(
            r"(?<!\d)(?:\+1[ .-]?)?(?:\(\d{3}\)|\d{3})[ .-]\d{3}[ .-]\d{4}(?!\d)"
        ),
        "none",
    ),
    (
        "ipv4_address",
        "IP_ADDRESS",
        re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
        "ipv4",
    ),
]


def _validator_accepts(validator_name: str, matched_text: str) -> bool:
    if validator_name == "none" or validator_name == "bearer_value_only":
        return True
    if validator_name == "luhn":
        digits_only = re.sub(r"\D", "", matched_text)
        return 13 <= len(digits_only) <= 19 and _passes_luhn_checksum(digits_only)
    if validator_name == "social_security":
        return _is_plausible_social_security_number(matched_text.replace("-", ""))
    if validator_name == "ipv4":
        return all(0 <= int(octet) <= 255 for octet in matched_text.split("."))
    raise ValueError(f"Unknown validator: {validator_name}")


def find_recognized_values(text: str) -> list[RecognizedValue]:
    """Find every recognized sensitive value in *text*.

    Overlapping candidates are resolved in favour of the earliest start and,
    at the same start, the longest match, so a private key block is reported
    once as a block instead of also reporting the tokens inside it.
    """
    candidates: list[RecognizedValue] = []
    for kind, placeholder_prefix, pattern, validator_name in _PATTERN_RECOGNIZERS:
        for match in pattern.finditer(text):
            if not _validator_accepts(validator_name, match.group(0)):
                continue
            start_offset, end_offset = match.start(), match.end()
            original_text = match.group(0)
            if validator_name == "bearer_value_only":
                # Keep the word "Bearer" in the text; only the token is secret.
                token_match = re.search(r"[A-Za-z0-9._~+/=-]{16,}$", original_text)
                assert token_match is not None
                start_offset = match.start() + token_match.start()
                original_text = token_match.group(0)
            candidates.append(
                RecognizedValue(
                    kind=kind,
                    placeholder_prefix=placeholder_prefix,
                    start_offset=start_offset,
                    end_offset=end_offset,
                    original_text=original_text,
                )
            )
    candidates.sort(key=lambda value: (value.start_offset, -(value.end_offset - value.start_offset)))
    accepted: list[RecognizedValue] = []
    occupied_until = -1
    for candidate in candidates:
        if candidate.start_offset < occupied_until:
            continue
        accepted.append(candidate)
        occupied_until = candidate.end_offset
    return accepted
