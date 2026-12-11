"""Cross-language compatibility: a vault written by TypeScript restores in Python.

The fixture was produced by the TypeScript port (typescript/) redacting a
text with an email address and an OpenAI-style API key. Vault format
version 1 is shared, so the Python package must load it unchanged.
"""

import json
from pathlib import Path

from prompt_redactor import PlaceholderVault, PromptRedactor

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "typescript_written_vault.json"


def test_python_restores_a_typescript_written_vault() -> None:
    vault = PlaceholderVault.from_json(FIXTURE_PATH.read_text(encoding="utf-8"))
    restored = vault.restore_text("contact EMAIL_ADDRESS_1, key is API_KEY_1")
    assert restored.startswith("contact admin@example.org, key is sk-proj-")
    assert len(restored) == len("contact admin@example.org, key is ") + 32


def test_python_redaction_matches_the_typescript_vault_data() -> None:
    fixture_data = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    api_key_entry = next(
        entry for entry in fixture_data["entries"] if entry["placeholder"] == "API_KEY_1"
    )
    redactor = PromptRedactor()
    result = redactor.redact_text(
        f"contact admin@example.org, key is {api_key_entry['original_text']}"
    )
    assert result.redacted_text == "contact EMAIL_ADDRESS_1, key is API_KEY_1"
    assert redactor.vault.to_serializable_data() == fixture_data
