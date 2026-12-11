"""Runnable demo: redact a prompt, stream a response back, restore it.

Run from the repository root after `pip install -e .`:

    python examples/demo_redact_and_restore.py

The "model" in this demo is a stand-in function that answers using only the
redacted prompt — the placeholders are all it ever sees.
"""

from __future__ import annotations

from prompt_redactor import PromptRedactor, StreamingPlaceholderRestorer

PROMPT = (
    "Hi, I'm having trouble with the charge on my card 4111 1111 1111 1111. "
    "Please email the receipt to jane.doe@example.com or call (415) 555-0132. "
    "My app logs show the key sk-proj-abcdefghijklmnopqrstuvwx was used from 192.168.0.14."
)


def stand_in_model(redacted_prompt: str) -> str:
    """Pretend to be a model: answer using placeholders, in small chunks."""
    return (
        "I found the charge on CREDIT_CARD_1. I will email the receipt to "
        "EMAIL_ADDRESS_1 and note that API_KEY_1 was used from IP_ADDRESS_1."
    )


def main() -> None:
    redactor = PromptRedactor()
    result = redactor.redact_text(PROMPT)
    print("Original prompt (stays in your process):")
    print(f"  {PROMPT}")
    print("\nRedacted prompt (all the model ever sees):")
    print(f"  {result.redacted_text}")
    print(f"\nReplacements: {result.replacements}")

    response = stand_in_model(result.redacted_text)
    restorer = StreamingPlaceholderRestorer(redactor.vault)
    restored_response = ""
    chunk_size = 7  # deliberately awkward, to split placeholders across chunks
    for start in range(0, len(response), chunk_size):
        restored_response += restorer.feed(response[start : start + chunk_size])
    restored_response += restorer.flush()
    print("\nRestored response (placeholders rehydrated locally):")
    print(f"  {restored_response}")


CONFIGURATION_LINES = (
    "DATABASE_URL=postgres://db.internal:5432/app\n"
    "DATABASE_PASSWORD=hunter2secret\n"
    'api_key: "abcdef1234567890"\n'
    "token_count=4096\n"
    "password=${DATABASE_PASSWORD}\n"
)


def demo_configuration_lines() -> None:
    """Redact configuration/log lines: key=value secrets have no shape."""
    redactor = PromptRedactor()
    result = redactor.redact_text(CONFIGURATION_LINES)
    print("\nConfiguration lines, redacted (keys stay, secret values go):")
    print(result.redacted_text)
    print(f"Replacements: {result.replacements}")
    assert "hunter2secret" not in result.redacted_text
    assert "abcdef1234567890" not in result.redacted_text
    # Not secrets: the token count and the environment-variable reference.
    assert "token_count=4096" in result.redacted_text
    assert "password=${DATABASE_PASSWORD}" in result.redacted_text
    assert redactor.restore_text(result.redacted_text) == CONFIGURATION_LINES


if __name__ == "__main__":
    main()
    demo_configuration_lines()
