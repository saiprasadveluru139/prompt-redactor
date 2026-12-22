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

import ipaddress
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


def _is_valid_ipv6_address(candidate_text: str) -> bool:
    """Return True when *candidate_text* parses as a real IPv6 address.

    The candidate pattern is deliberately broad (hex digits, colons, and
    dots, with at least two colons), so this parser check is what keeps
    precision: times of day (``12:34:56``), MAC addresses (six groups, no
    compression), and over-long group sequences are all rejected here
    because none of them is a valid IPv6 address.
    """
    if "%" in candidate_text:
        # Zone identifiers (``fe80::1%eth0``) are interface names, not part
        # of the address value this package redacts.
        return False
    try:
        ipaddress.IPv6Address(candidate_text)
    except ValueError:
        return False
    return True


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
    (
        "ipv6_address",
        "IP_ADDRESS",
        # Broad candidate shape (at least two colons, ending in a hex
        # digit); the parser validator rejects anything that is not a
        # real IPv6 address. Covers the full eight-group form, the
        # ``::``-compressed forms, and the IPv4-embedded form
        # (``::ffff:192.168.0.1``).
        re.compile(r"(?:[0-9A-Fa-f:.]*:){2,}[0-9A-Fa-f:.]*[0-9A-Fa-f]"),
        "ipv6",
    ),
]


# Key names whose assigned value is a secret, mapped to the placeholder
# prefix for that value. A key matches when its full name is in this table
# or when it ends with one of these names as a whole trailing segment, so
# ``database_password`` and ``aws_secret_access_key`` match while
# ``token_count`` (the sensitive word is not the trailing segment) does not.
_KEY_VALUE_SECRET_PLACEHOLDER_PREFIXES: dict[str, str] = {
    "password": "PASSWORD",
    "passwd": "PASSWORD",
    "pwd": "PASSWORD",
    "api_key": "API_KEY",
    "apikey": "API_KEY",
    "secret_key": "SECRET",
    "client_secret": "SECRET",
    "secret": "SECRET",
    "access_token": "ACCESS_TOKEN",
    "auth_token": "ACCESS_TOKEN",
    "refresh_token": "ACCESS_TOKEN",
    "session_token": "ACCESS_TOKEN",
    "token": "ACCESS_TOKEN",
    "access_key": "ACCESS_KEY",
    "private_key": "PRIVATE_KEY",
    "credential": "SECRET",
    "credentials": "SECRET",
}

# Assigned values that are plainly not secrets: environment-variable
# references, documentation placeholders, and empty-ish literals that show
# up constantly in configuration files and log lines.
_NON_SECRET_ASSIGNED_VALUES = {
    "",
    "none",
    "null",
    "true",
    "false",
    "undefined",
    "redacted",
    "[redacted]",
    "changeme",
    "change-me",
    "example",
    "placeholder",
    "masked",
    "hidden",
    "todo",
}

_KEY_VALUE_ASSIGNMENT_PATTERN = re.compile(
    r"""(?P<key_quote>["']?)(?P<key_name>[A-Za-z][A-Za-z0-9_.\-]*)"""
    r"""(?P=key_quote)\s*[:=]\s*"""
    r"""(?P<assigned_value>"[^"\n]+"|'[^'\n]+'|[^\s,;\]]+)"""
)


def _placeholder_prefix_for_key_name(key_name: str) -> str | None:
    """Return the placeholder prefix when *key_name* names a secret.

    The key is normalized to underscore-joined lowercase segments; it
    matches when the whole normalized name is a known secret name, or when
    the name ends with a known secret name as whole trailing segments.
    """
    normalized_key_name = re.sub(r"[.\-]+", "_", key_name.lower()).strip("_")
    if normalized_key_name in _KEY_VALUE_SECRET_PLACEHOLDER_PREFIXES:
        return _KEY_VALUE_SECRET_PLACEHOLDER_PREFIXES[normalized_key_name]
    key_segments = normalized_key_name.split("_")
    for candidate_length in range(len(key_segments) - 1, 0, -1):
        trailing_name = "_".join(key_segments[-candidate_length:])
        if trailing_name in _KEY_VALUE_SECRET_PLACEHOLDER_PREFIXES:
            return _KEY_VALUE_SECRET_PLACEHOLDER_PREFIXES[trailing_name]
    return None


def _is_plausible_assigned_secret_value(value_text: str) -> bool:
    """Reject assigned values that are references or placeholders, not secrets."""
    if len(value_text) < 4:
        return False
    lowered_value = value_text.lower()
    if lowered_value in _NON_SECRET_ASSIGNED_VALUES:
        return False
    if value_text.startswith(("${", "$", "<", "{{", "%(")):
        return False
    if set(value_text) <= {"*", "x", "X", ".", "-"}:
        return False
    # A value that is already one of this package's placeholders needs no
    # redaction (and redacting it would break later restore).
    if re.fullmatch(r"[A-Z][A-Z0-9_]*_\d+", value_text):
        return False
    return True


def _find_key_value_secret_values(text: str) -> list[RecognizedValue]:
    """Find secrets written as ``key=value`` or ``key: value`` assignments.

    This is the shape secrets take in .env files, YAML/INI configuration,
    JSON object members, and log lines — places the shape-based recognisers
    cannot help, because the value itself (a password, a shared secret) has
    no distinctive shape. Only the value is reported; the key name, the
    separator, and any surrounding quotes stay in the text.
    """
    recognized_values: list[RecognizedValue] = []
    for match in _KEY_VALUE_ASSIGNMENT_PATTERN.finditer(text):
        placeholder_prefix = _placeholder_prefix_for_key_name(match.group("key_name"))
        if placeholder_prefix is None:
            continue
        raw_assigned_value = match.group("assigned_value")
        value_start_offset, value_end_offset = match.span("assigned_value")
        if (
            len(raw_assigned_value) >= 2
            and raw_assigned_value[0] in "\"'"
            and raw_assigned_value[-1] == raw_assigned_value[0]
        ):
            value_text = raw_assigned_value[1:-1]
            value_start_offset += 1
            value_end_offset -= 1
        else:
            value_text = raw_assigned_value
        if not _is_plausible_assigned_secret_value(value_text):
            continue
        recognized_values.append(
            RecognizedValue(
                kind="key_value_secret",
                placeholder_prefix=placeholder_prefix,
                start_offset=value_start_offset,
                end_offset=value_end_offset,
                original_text=value_text,
            )
        )
    return recognized_values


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
    if validator_name == "ipv6":
        return _is_valid_ipv6_address(matched_text)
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
    candidates.extend(_find_key_value_secret_values(text))
    # At the same start, the longest match wins; on an exact span tie the
    # key=value assignment wins, because the key name says what the value
    # is in this document (``password=<card-shaped digits>`` is a password).
    candidates.sort(
        key=lambda value: (
            value.start_offset,
            -(value.end_offset - value.start_offset),
            0 if value.kind == "key_value_secret" else 1,
        )
    )
    accepted: list[RecognizedValue] = []
    occupied_until = -1
    for candidate in candidates:
        if candidate.start_offset < occupied_until:
            continue
        accepted.append(candidate)
        occupied_until = candidate.end_offset
    return accepted
