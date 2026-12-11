from prompt_redactor import PromptRedactor
from prompt_redactor.recognizers import find_recognized_values


def kinds_in(text):
    return [(value.kind, value.original_text) for value in find_recognized_values(text)]


def test_finds_env_file_password_assignment():
    assert kinds_in("DATABASE_PASSWORD=hunter2secret\nDATABASE_HOST=db.internal") == [
        ("key_value_secret", "hunter2secret")
    ]


def test_finds_colon_assignment_and_api_key_suffix():
    assert kinds_in("api_key: abcdef1234567890") == [
        ("key_value_secret", "abcdef1234567890")
    ]
    assert kinds_in("my_service_api_key=abcdef1234567890") == [
        ("key_value_secret", "abcdef1234567890")
    ]


def test_finds_json_style_quoted_key_and_value():
    values = find_recognized_values('{"client_secret": "s3cr3t-value-42"}')
    assert [(value.kind, value.original_text) for value in values] == [
        ("key_value_secret", "s3cr3t-value-42")
    ]


def test_quoted_value_with_spaces_redacts_inside_the_quotes():
    redactor = PromptRedactor()
    result = redactor.redact_text('password = "correct horse battery"')
    assert result.redacted_text == 'password = "PASSWORD_1"'
    assert redactor.restore_text(result.redacted_text) == 'password = "correct horse battery"'


def test_single_quoted_and_export_forms():
    assert kinds_in("export AWS_SECRET_ACCESS_KEY='wJalrXUtnFEMI/K7MDENG/bPxRfiCY'") == [
        ("key_value_secret", "wJalrXUtnFEMI/K7MDENG/bPxRfiCY")
    ]


def test_trailing_punctuation_is_not_part_of_the_value():
    assert kinds_in("login failed password=hunter2secret, retrying") == [
        ("key_value_secret", "hunter2secret")
    ]


def test_sensitive_word_must_be_the_trailing_segment():
    assert kinds_in("token_count=4096 and password_length=12") == []
    assert kinds_in("secret_santa_assignment=pick names") == []


def test_non_secret_keys_and_values_are_not_flagged():
    assert kinds_in("username=jane password_hint=her cat's name") == []
    assert kinds_in("password=${DATABASE_PASSWORD}") == []
    assert kinds_in("password=********") == []
    assert kinds_in("api_key=null") == []
    assert kinds_in("token=") == []
    # A three-character value is below the minimum length for a secret.
    assert kinds_in("password: see the onboarding doc") == []


def test_same_secret_under_two_keys_shares_nothing_but_restores():
    redactor = PromptRedactor()
    result = redactor.redact_text("password=shared-secret-1 backup_password=shared-secret-1")
    # Same prefix (PASSWORD) and same value: one stable placeholder.
    assert result.redacted_text == "password=PASSWORD_1 backup_password=PASSWORD_1"
    assert redactor.restore_text(result.redacted_text) == (
        "password=shared-secret-1 backup_password=shared-secret-1"
    )


def test_key_value_span_wins_over_shape_match_on_the_same_span():
    redactor = PromptRedactor()
    result = redactor.redact_text("password=4111111111111111")
    assert result.redacted_text == "password=PASSWORD_1"


def test_structured_payload_string_values_use_key_value_recognition():
    redactor = PromptRedactor()
    redacted = redactor.redact_structured_value({"log": "connecting password=dbpass1234 ok"})
    assert redacted == {"log": "connecting password=PASSWORD_1 ok"}
