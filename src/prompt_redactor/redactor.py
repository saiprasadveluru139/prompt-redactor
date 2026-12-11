"""The redactor: text in, redacted text plus a vault out; and back again."""

from __future__ import annotations

from dataclasses import dataclass, field

from prompt_redactor.placeholder_vault import PlaceholderVault
from prompt_redactor.recognizers import find_recognized_values


@dataclass
class RedactionResult:
    """The outcome of redacting one text."""

    redacted_text: str
    replacements: list[tuple[str, str]] = field(default_factory=list)
    """(placeholder, kind) pairs, in the order the values appear in the text."""


class PromptRedactor:
    """Redacts recognized values from text and structured payloads.

    One redactor owns one vault: reuse the same redactor for a request and
    its response so placeholders stay stable across the whole exchange.
    """

    def __init__(self, vault: PlaceholderVault | None = None) -> None:
        self.vault = vault if vault is not None else PlaceholderVault()

    def redact_text(self, text: str) -> RedactionResult:
        recognized_values = find_recognized_values(text)
        if not recognized_values:
            return RedactionResult(redacted_text=text)
        redacted_parts: list[str] = []
        replacements: list[tuple[str, str]] = []
        cursor = 0
        for value in recognized_values:
            placeholder = self.vault.placeholder_for(
                value.placeholder_prefix, value.original_text
            )
            redacted_parts.append(text[cursor : value.start_offset])
            redacted_parts.append(placeholder)
            replacements.append((placeholder, value.kind))
            cursor = value.end_offset
        redacted_parts.append(text[cursor:])
        return RedactionResult(
            redacted_text="".join(redacted_parts), replacements=replacements
        )

    def restore_text(self, text: str) -> str:
        """Restore the original values for every placeholder in *text*."""
        return self.vault.restore_text(text)

    def redact_structured_value(self, value: object) -> object:
        """Redact every string inside a JSON-shaped payload, recursively.

        Dictionary keys are left unchanged (they are field names, not data);
        string values, list items, and nested structures are redacted with
        the same vault as plain text, so a value redacted in a payload and
        the same value in prose share one placeholder.
        """
        if isinstance(value, str):
            return self.redact_text(value).redacted_text
        if isinstance(value, list):
            return [self.redact_structured_value(item) for item in value]
        if isinstance(value, dict):
            return {
                key: self.redact_structured_value(item)
                for key, item in value.items()
            }
        return value

    def restore_structured_value(self, value: object) -> object:
        """Restore placeholders inside a JSON-shaped payload, recursively."""
        if isinstance(value, str):
            return self.restore_text(value)
        if isinstance(value, list):
            return [self.restore_structured_value(item) for item in value]
        if isinstance(value, dict):
            return {
                key: self.restore_structured_value(item)
                for key, item in value.items()
            }
        return value


class StreamingPlaceholderRestorer:
    """Restores placeholders in a response that arrives in chunks.

    A placeholder can be split across chunk boundaries (``EMAIL_ADD`` +
    ``RESS_1``). Feeding chunks through this restorer holds back only the
    trailing fragment that could still grow into a placeholder, restores and
    returns everything before it, and :meth:`flush` releases whatever remains
    at end of stream (restoring it if it completed a placeholder, emitting it
    unchanged if it did not).
    """

    def __init__(self, vault: PlaceholderVault) -> None:
        self._vault = vault
        self._held_back_text = ""

    def feed(self, chunk: str) -> str:
        """Accept one chunk and return the text that is safe to emit now."""
        combined_text = self._held_back_text + chunk
        hold_back_length = self._trailing_placeholder_fragment_length(combined_text)
        emit_now = combined_text[: len(combined_text) - hold_back_length]
        self._held_back_text = combined_text[len(combined_text) - hold_back_length :]
        return self._vault.restore_text(emit_now)

    def flush(self) -> str:
        """Return the held-back remainder, restored, at end of stream."""
        remainder = self._vault.restore_text(self._held_back_text)
        self._held_back_text = ""
        return remainder

    def _trailing_placeholder_fragment_length(self, text: str) -> int:
        # The earliest trailing fragment that is a proper prefix of a known
        # placeholder is where a split placeholder might begin; everything
        # from there on is held back. A fragment that turns out to be
        # ordinary text is released unchanged by the next chunk or flush().
        longest_fragment = 0
        for fragment_start in range(len(text)):
            fragment = text[fragment_start:]
            if len(fragment) > 64:
                continue
            if self._vault.contains_placeholder_prefix(fragment):
                longest_fragment = max(longest_fragment, len(fragment))
        return longest_fragment
