import json
import subprocess
import sys


def run_cli(arguments, input_text=None):
    return subprocess.run(
        [sys.executable, "-m", "prompt_redactor.cli", *arguments],
        input=input_text,
        capture_output=True,
        text=True,
    )


def test_redact_then_restore_round_trips_through_files(tmp_path):
    vault_path = tmp_path / "vault.json"
    result = run_cli(
        ["redact", "--vault-out", str(vault_path)],
        input_text="email jane@example.com about card 4111 1111 1111 1111",
    )
    assert result.returncode == 0
    assert result.stdout == "email EMAIL_ADDRESS_1 about card CREDIT_CARD_1"
    assert "jane@example.com" in vault_path.read_text()

    restored = run_cli(["restore", "--vault", str(vault_path)], input_text=result.stdout)
    assert restored.returncode == 0
    assert restored.stdout == "email jane@example.com about card 4111 1111 1111 1111"


def test_structured_mode_redacts_json_string_values(tmp_path):
    vault_path = tmp_path / "vault.json"
    payload = {"messages": [{"content": "mail jane@example.com"}], "count": 2}
    result = run_cli(
        ["redact", "--structured", "--vault-out", str(vault_path)],
        input_text=json.dumps(payload),
    )
    assert result.returncode == 0
    redacted_payload = json.loads(result.stdout)
    assert redacted_payload == {
        "messages": [{"content": "mail EMAIL_ADDRESS_1"}],
        "count": 2,
    }
    restored = run_cli(
        ["restore", "--structured", "--vault", str(vault_path)],
        input_text=result.stdout,
    )
    assert json.loads(restored.stdout) == payload


def test_structured_mode_rejects_non_json_input(tmp_path):
    result = run_cli(
        ["redact", "--structured", "--vault-out", str(tmp_path / "v.json")],
        input_text="this is not json",
    )
    assert result.returncode == 2
    assert "not valid JSON" in result.stderr


def test_restore_with_missing_vault_file_is_a_setup_error():
    result = run_cli(["restore", "--vault", "/nonexistent/vault.json"], input_text="x")
    assert result.returncode == 2
    assert "Cannot load the vault file" in result.stderr
