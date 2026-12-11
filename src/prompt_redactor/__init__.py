"""Reversible redaction of personal data and secrets in text and structured payloads."""

from prompt_redactor.placeholder_vault import PlaceholderVault
from prompt_redactor.recognizers import RecognizedValue, find_recognized_values
from prompt_redactor.redactor import (
    PromptRedactor,
    RedactionResult,
    StreamingPlaceholderRestorer,
)

__version__ = "1.0.0"

__all__ = [
    "PlaceholderVault",
    "PromptRedactor",
    "RecognizedValue",
    "RedactionResult",
    "StreamingPlaceholderRestorer",
    "find_recognized_values",
]
