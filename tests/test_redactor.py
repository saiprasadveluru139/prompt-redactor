import pytest

from prompt_redactor import PlaceholderVault, PromptRedactor, StreamingPlaceholderRestorer


def test_redact_replaces_values_with_stable_placeholders():
    redactor = PromptRedactor()
    result = redactor.redact_text(
        "email jane@example.com, card 4111 1111 1111 1111, again jane@example.com"
    )
    assert result.redacted_text == (
        "email EMAIL_ADDRESS_1, card CREDIT_CARD_1, again EMAIL_ADDRESS_1"
    )
    assert result.replacements == [
        ("EMAIL_ADDRESS_1", "email_address"),
        ("CREDIT_CARD_1", "credit_card_number"),
        ("EMAIL_ADDRESS_1", "email_address"),
    ]


def test_restore_round_trips_the_original_text():
    redactor = PromptRedactor()
    original = "send the key sk-proj-abcdefghijklmnopqrstuvwx to jane@example.com"
    redacted = redactor.redact_text(original).redacted_text
    assert "sk-proj" not in redacted
    assert "jane@example.com" not in redacted
    assert redactor.restore_text(redacted) == original


def test_distinct_values_of_one_kind_get_distinct_placeholders():
    redactor = PromptRedactor()
    result = redactor.redact_text("a@example.com and b@example.com")
    assert result.redacted_text == "EMAIL_ADDRESS_1 and EMAIL_ADDRESS_2"


def test_vault_serialization_round_trips():
    redactor = PromptRedactor()
    redacted = redactor.redact_text("mail jane@example.com").redacted_text
    restored_vault = PlaceholderVault.from_json(redactor.vault.to_json())
    assert PromptRedactor(restored_vault).restore_text(redacted) == "mail jane@example.com"


def test_vault_rejects_unknown_format_version():
    with pytest.raises(ValueError):
        PlaceholderVault.from_serializable_data({"format_version": 99, "entries": []})


def test_redact_structured_payload_recurses_and_shares_the_vault():
    redactor = PromptRedactor()
    payload = {
        "messages": [
            {"role": "user", "content": "my email is jane@example.com"},
            {"role": "assistant", "content": "noted for jane@example.com"},
        ],
        "attempt": 3,
        "ok": True,
    }
    redacted = redactor.redact_structured_value(payload)
    assert redacted["messages"][0]["content"] == "my email is EMAIL_ADDRESS_1"
    assert redacted["messages"][1]["content"] == "noted for EMAIL_ADDRESS_1"
    assert redacted["attempt"] == 3 and redacted["ok"] is True
    assert redactor.restore_structured_value(redacted) == payload


def test_streaming_restorer_handles_placeholder_split_at_every_position():
    redactor = PromptRedactor()
    redactor.redact_text("contact jane@example.com")  # allocate EMAIL_ADDRESS_1
    full_response = "I wrote to EMAIL_ADDRESS_1 and copied EMAIL_ADDRESS_1 twice EMAIL_ADDRESS_1"
    expected = redactor.restore_text(full_response)
    for split_position in range(1, len(full_response)):
        restorer = StreamingPlaceholderRestorer(redactor.vault)
        emitted = restorer.feed(full_response[:split_position])
        emitted += restorer.feed(full_response[split_position:])
        emitted += restorer.flush()
        assert emitted == expected, f"split at {split_position}"


def test_streaming_restorer_emits_ordinary_text_without_holding_it_forever():
    redactor = PromptRedactor()
    redactor.redact_text("contact jane@example.com")
    restorer = StreamingPlaceholderRestorer(redactor.vault)
    assert restorer.feed("nothing sensitive in this chunk at all. ") != ""
    assert restorer.flush() in ("", "l", "ll")
    restorer_two = StreamingPlaceholderRestorer(redactor.vault)
    output = restorer_two.feed("plain answer, no placeholders") + restorer_two.flush()
    assert output == "plain answer, no placeholders"


def test_streaming_restorer_leaves_an_unfinished_placeholder_fragment_unchanged_on_flush():
    redactor = PromptRedactor()
    redactor.redact_text("contact jane@example.com")
    restorer = StreamingPlaceholderRestorer(redactor.vault)
    output = restorer.feed("the address starts EMAIL_ADD") + restorer.flush()
    assert output == "the address starts EMAIL_ADD"
