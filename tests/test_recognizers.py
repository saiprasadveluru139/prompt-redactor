from prompt_redactor.recognizers import find_recognized_values


def kinds_in(text):
    return [(value.kind, value.original_text) for value in find_recognized_values(text)]


def test_finds_email_address():
    assert kinds_in("write to jane.doe@example.com please") == [
        ("email_address", "jane.doe@example.com")
    ]


def test_finds_credit_card_number_that_passes_luhn_checksum():
    assert kinds_in("card 4111 1111 1111 1111 on file") == [
        ("credit_card_number", "4111 1111 1111 1111")
    ]


def test_rejects_digit_sequence_that_fails_luhn_checksum():
    assert kinds_in("order 4111 1111 1111 1112 shipped") == []


def test_finds_social_security_number_that_follows_assignment_rules():
    assert kinds_in("ssn 123-45-6789 recorded") == [
        ("us_social_security_number", "123-45-6789")
    ]


def test_rejects_social_security_number_with_unassigned_area():
    assert kinds_in("ssn 900-45-6789 recorded") == []
    assert kinds_in("ssn 666-45-6789 recorded") == []
    assert kinds_in("ssn 123-00-6789 recorded") == []


def test_finds_phone_number_formats():
    assert ("phone_number", "(415) 555-0132") in kinds_in("call (415) 555-0132 today")
    assert ("phone_number", "+1 415-555-0132") in kinds_in("call +1 415-555-0132 today")


def test_finds_ipv4_address_and_rejects_out_of_range_octets():
    assert kinds_in("host 192.168.0.14 responded") == [("ipv4_address", "192.168.0.14")]
    assert kinds_in("version 999.168.0.14 is not an address") == []


def test_finds_ipv6_addresses_in_full_compressed_and_embedded_forms():
    assert kinds_in("host 2001:0db8:85a3:0000:0000:8a2e:0370:7334 responded") == [
        ("ipv6_address", "2001:0db8:85a3:0000:0000:8a2e:0370:7334")
    ]
    assert kinds_in("host 2001:db8::1 responded") == [("ipv6_address", "2001:db8::1")]
    assert kinds_in("loopback ::1 here") == [("ipv6_address", "::1")]
    assert kinds_in("mapped ::ffff:192.168.0.1 seen") == [
        ("ipv6_address", "::ffff:192.168.0.1")
    ]
    assert kinds_in("url http://[2001:db8::1]:8080/path end") == [
        ("ipv6_address", "2001:db8::1")
    ]


def test_rejects_colon_sequences_that_are_not_ipv6_addresses():
    assert kinds_in("time 12:34:56 elapsed") == []
    assert kinds_in("mac 00:1B:44:11:3A:B7 seen") == []
    assert kinds_in("bad 2001:db8::1::2 here") == []
    assert kinds_in("bad 1:2:3:4:5:6:7:8:9 here") == []


def test_finds_provider_api_keys_and_tokens():
    assert ("openai_style_api_key", "sk-proj-abcdefghijklmnopqrstuvwx") in kinds_in(
        "key sk-proj-abcdefghijklmnopqrstuvwx here"
    )
    assert ("aws_access_key_id", "AKIAIOSFODNN7EXAMPLE") in kinds_in(
        "id AKIAIOSFODNN7EXAMPLE here"
    )
    assert ("github_access_token", "ghp_" + "a" * 36) in kinds_in(
        "token ghp_" + "a" * 36 + " here"
    )
    assert ("slack_access_token", "xoxb-123456789012-abcdefghijkl") in kinds_in(
        "token xoxb-123456789012-abcdefghijkl here"
    )


def test_finds_json_web_token():
    token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart"
    assert ("json_web_token", token) in kinds_in(f"auth {token} end")


def test_bearer_header_redacts_only_the_token_value():
    values = find_recognized_values("Authorization: Bearer abcdefghijklmnopqrstuvwxyz")
    assert [(value.kind, value.original_text) for value in values] == [
        ("bearer_authorization_header", "abcdefghijklmnopqrstuvwxyz")
    ]


def test_url_with_password_span_covers_credentials_and_host():
    values = find_recognized_values("db postgres://appuser:s3cretpass@db.internal:5432/app end")
    assert len(values) == 1
    assert values[0].kind == "url_with_password"
    assert values[0].original_text == "postgres://appuser:s3cretpass@db.internal:5432"


def test_finds_private_key_block_as_one_value():
    text = (
        "key follows\n-----BEGIN PRIVATE KEY-----\n"
        "MIIEvwIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\nthanks"
    )
    values = find_recognized_values(text)
    assert len(values) == 1
    assert values[0].kind == "private_key_block"
    assert values[0].original_text.startswith("-----BEGIN PRIVATE KEY-----")


def test_plain_prose_and_code_identifiers_are_not_flagged():
    assert kinds_in("the function calculate_total_amount returns a number") == []
    assert kinds_in("version 1.2.3 was released on tuesday") == []
