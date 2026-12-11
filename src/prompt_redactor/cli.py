"""Command line interface: scrub logs, traces and fixtures; restore them back.

Examples:

    prompt-redactor redact --vault-out vault.json app.log > app.redacted.log
    cat prompt.txt | prompt-redactor redact --vault-out vault.json
    prompt-redactor restore --vault vault.json app.redacted.log
    prompt-redactor redact --structured --vault-out vault.json fixture.json

The vault file contains the original secrets — store it like a credential,
never next to the redacted output in a repository.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from prompt_redactor.placeholder_vault import PlaceholderVault
from prompt_redactor.redactor import PromptRedactor


def _read_input_text(input_file_argument: str | None) -> str:
    if input_file_argument is None:
        return sys.stdin.read()
    return Path(input_file_argument).read_text(encoding="utf-8")


def _write_output_text(output_file_argument: str | None, text: str) -> None:
    if output_file_argument is None:
        sys.stdout.write(text)
        return
    Path(output_file_argument).write_text(text, encoding="utf-8")


def _run_redact(arguments: argparse.Namespace) -> int:
    input_text = _read_input_text(arguments.input_file)
    redactor = PromptRedactor()
    if arguments.structured:
        try:
            payload = json.loads(input_text)
        except json.JSONDecodeError as error:
            print(f"Input is not valid JSON: {error}", file=sys.stderr)
            return 2
        output_text = json.dumps(redactor.redact_structured_value(payload), indent=2)
    else:
        output_text = redactor.redact_text(input_text).redacted_text
    Path(arguments.vault_out).write_text(redactor.vault.to_json(), encoding="utf-8")
    _write_output_text(arguments.output_file, output_text)
    return 0


def _run_restore(arguments: argparse.Namespace) -> int:
    try:
        vault = PlaceholderVault.from_json(
            Path(arguments.vault).read_text(encoding="utf-8")
        )
    except (OSError, ValueError, KeyError) as error:
        print(f"Cannot load the vault file: {error}", file=sys.stderr)
        return 2
    input_text = _read_input_text(arguments.input_file)
    redactor = PromptRedactor(vault)
    if arguments.structured:
        try:
            payload = json.loads(input_text)
        except json.JSONDecodeError as error:
            print(f"Input is not valid JSON: {error}", file=sys.stderr)
            return 2
        output_text = json.dumps(redactor.restore_structured_value(payload), indent=2)
    else:
        output_text = redactor.restore_text(input_text)
    _write_output_text(arguments.output_file, output_text)
    return 0


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="prompt-redactor",
        description=(
            "Replace personal data and secrets with stable placeholders "
            "before text leaves your process, and restore the originals "
            "when it comes back. Local only: no model, no network."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    redact_parser = subparsers.add_parser(
        "redact", help="Redact a text or JSON file (or standard input)"
    )
    redact_parser.add_argument(
        "--vault-out",
        required=True,
        help="Where to write the placeholder vault (contains the secrets — protect it)",
    )
    redact_parser.add_argument(
        "--structured",
        action="store_true",
        help="Treat the input as JSON and redact every string value in it",
    )
    redact_parser.add_argument(
        "--output-file", help="Write the redacted output here instead of standard output"
    )
    redact_parser.add_argument(
        "input_file", nargs="?", help="Input file; standard input when omitted"
    )
    redact_parser.set_defaults(handler=_run_redact)

    restore_parser = subparsers.add_parser(
        "restore", help="Restore original values using a vault from a redact run"
    )
    restore_parser.add_argument("--vault", required=True, help="The vault file to read")
    restore_parser.add_argument(
        "--structured",
        action="store_true",
        help="Treat the input as JSON and restore every string value in it",
    )
    restore_parser.add_argument(
        "--output-file", help="Write the restored output here instead of standard output"
    )
    restore_parser.add_argument(
        "input_file", nargs="?", help="Input file; standard input when omitted"
    )
    restore_parser.set_defaults(handler=_run_restore)
    return parser


def main(argv: list[str] | None = None) -> int:
    arguments = build_argument_parser().parse_args(argv)
    try:
        return arguments.handler(arguments)
    except OSError as error:
        print(f"File error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
