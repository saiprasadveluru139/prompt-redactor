"""The placeholder vault: the reversible half of the redaction.

Redaction replaces each sensitive value with a stable placeholder such as
``EMAIL_ADDRESS_1``. The vault remembers which original value each
placeholder stands for, so a response that comes back containing the
placeholder can be restored to the original text.

Stability matters: the same original value always receives the same
placeholder within one vault, so repeated mentions stay coreferent — a model
answering about ``EMAIL_ADDRESS_1`` is answering about one address, and every
occurrence restores to the same value.

The vault itself contains the secrets it protects. Keep it in memory, or
store the serialized form somewhere with the same care as the originals —
never commit it next to the redacted text.
"""

from __future__ import annotations

import json


class PlaceholderVault:
    """Maps sensitive original values to stable placeholders and back."""

    def __init__(self) -> None:
        self._placeholder_by_original: dict[tuple[str, str], str] = {}
        self._original_by_placeholder: dict[str, str] = {}
        self._next_number_by_prefix: dict[str, int] = {}

    def placeholder_for(self, placeholder_prefix: str, original_text: str) -> str:
        """Return the placeholder for a value, allocating a new one if needed."""
        key = (placeholder_prefix, original_text)
        existing_placeholder = self._placeholder_by_original.get(key)
        if existing_placeholder is not None:
            return existing_placeholder
        next_number = self._next_number_by_prefix.get(placeholder_prefix, 0) + 1
        placeholder = f"{placeholder_prefix}_{next_number}"
        # A placeholder string could collide with a literal in the source
        # text only if the source already used this exact scheme; numbering
        # per vault keeps collisions impossible within the vault itself.
        self._next_number_by_prefix[placeholder_prefix] = next_number
        self._placeholder_by_original[key] = placeholder
        self._original_by_placeholder[placeholder] = original_text
        return placeholder

    def original_for(self, placeholder: str) -> str | None:
        """Return the original value a placeholder stands for, if known."""
        return self._original_by_placeholder.get(placeholder)

    def known_placeholders(self) -> list[str]:
        """Return every placeholder allocated so far, longest first."""
        return sorted(self._original_by_placeholder, key=len, reverse=True)

    def restore_text(self, text: str) -> str:
        """Replace every known placeholder in *text* with its original value."""
        restored_text = text
        for placeholder in self.known_placeholders():
            restored_text = restored_text.replace(
                placeholder, self._original_by_placeholder[placeholder]
            )
        return restored_text

    def contains_placeholder_prefix(self, text: str) -> bool:
        """Return True when *text* is a proper prefix of a known placeholder."""
        return any(
            placeholder.startswith(text) and placeholder != text
            for placeholder in self._original_by_placeholder
        )

    def to_serializable_data(self) -> dict[str, object]:
        """Serialize the vault to plain data (contains the original secrets)."""
        entries = [
            {
                "placeholder": placeholder,
                "placeholder_prefix": prefix,
                "original_text": original_text,
            }
            for (prefix, original_text), placeholder in sorted(
                self._placeholder_by_original.items(), key=lambda item: item[1]
            )
        ]
        return {"format_version": 1, "entries": entries}

    def to_json(self) -> str:
        return json.dumps(self.to_serializable_data(), indent=2, sort_keys=True)

    @classmethod
    def from_serializable_data(cls, data: dict[str, object]) -> "PlaceholderVault":
        if data.get("format_version") != 1:
            raise ValueError(
                f"Unsupported vault format version: {data.get('format_version')!r}"
            )
        vault = cls()
        entries = data.get("entries")
        if not isinstance(entries, list):
            raise ValueError("Vault data is missing its entries list")
        for entry in entries:
            if not isinstance(entry, dict):
                raise ValueError("Vault entry is not an object")
            placeholder = vault.placeholder_for(
                str(entry["placeholder_prefix"]), str(entry["original_text"])
            )
            if placeholder != entry["placeholder"]:
                raise ValueError(
                    "Vault entries are not in allocation order; the file is corrupt"
                )
        return vault

    @classmethod
    def from_json(cls, serialized: str) -> "PlaceholderVault":
        return cls.from_serializable_data(json.loads(serialized))

    def __len__(self) -> int:
        return len(self._original_by_placeholder)
