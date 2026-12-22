# prompt-redactor

Replace personal data and secrets with stable placeholders before a prompt,
log line, or test fixture leaves your process — and restore the originals in
the response. Local only: no model download, no network call.

```python
from prompt_redactor import PromptRedactor

redactor = PromptRedactor()
result = redactor.redact_text("email jane@example.com about card 4111 1111 1111 1111")
result.redacted_text
# 'email EMAIL_ADDRESS_1 about card CREDIT_CARD_1'

redactor.restore_text("I emailed EMAIL_ADDRESS_1 the receipt for CREDIT_CARD_1")
# 'I emailed jane@example.com the receipt for 4111 1111 1111 1111'
```

## Why

Every prompt you send is copied — provider logs, traces, eval sets, agent
memory. Redaction has to happen before the first copy, and it has to be
reversible: a masked prompt the model cannot reason about ("the customer at
[REDACTED] asked about [REDACTED]") produces useless answers. Stable
placeholders keep coreference — `EMAIL_ADDRESS_1` is one address everywhere
it appears — and the vault restores the real values when the answer comes
back, including when the answer streams in chunks.

Existing tools miss half the problem: NLP-based redactors are heavy, catch
personal data but not secrets, and offer no built-in restore; cloud DLP
services work by sending the sensitive text to another cloud. This package is
regex-and-checksum recognisers, a placeholder vault, and a streaming
restorer, in one dependency-free library plus a CLI for logs and fixtures.

## Install

```bash
pip install prompt-redactor
```

Requires Python 3.11+. No runtime dependencies.

## What it recognizes

High-precision patterns only — a value is redacted when its shape is
distinctive, and formats with checksums are validated before they match:

| Kind | Placeholder | Validation |
| --- | --- | --- |
| Email addresses | `EMAIL_ADDRESS_n` | shape |
| Credit/debit card numbers | `CREDIT_CARD_n` | Luhn checksum, 13–19 digits |
| US Social Security numbers | `SOCIAL_SECURITY_NUMBER_n` | SSA assignment rules |
| Phone numbers (US) | `PHONE_NUMBER_n` | shape |
| IPv4 addresses | `IP_ADDRESS_n` | octet range 0–255 |
| IPv6 addresses | `IP_ADDRESS_n` | full parser validation (full, `::`-compressed, and IPv4-embedded forms; times and MAC addresses are not flagged) |
| OpenAI-style API keys (`sk-…`) | `API_KEY_n` | shape |
| AWS access key ids (`AKIA…`/`ASIA…`) | `ACCESS_KEY_n` | shape |
| GitHub, Slack, JSON Web tokens | `ACCESS_TOKEN_n` | shape |
| `Bearer …` header values | `ACCESS_TOKEN_n` | only the token, not the word Bearer |
| URLs with embedded passwords | `CONNECTION_STRING_n` | credentials + host span |
| Private key blocks (PEM) | `PRIVATE_KEY_n` | whole block, one placeholder |
| Secrets in `key=value` / `key: value` assignments | `PASSWORD_n` / `API_KEY_n` / `SECRET_n` / `ACCESS_TOKEN_n` | key name |

The assignment recogniser covers the shape secrets take in `.env` files,
YAML/INI configuration, JSON members, and log lines — where the value itself
(a password, a shared secret) has no distinctive shape at all. A key matches
when its name is a known secret name or ends with one as a whole trailing
segment (`database_password`, `aws_secret_access_key` match; `token_count`
and `password_length` do not). Only the value is replaced; the key, the
separator, and any quotes stay. Environment-variable references
(`password=${DATABASE_PASSWORD}`), masked values (`********`), and literals
like `null` are left alone, as are values shorter than four characters.

Person and place **names are not recognized** — without a language model
they cannot be detected reliably, and guessing destroys the coreference the
vault exists to preserve. That is a deliberate limit, not an oversight.

## Library usage

One `PromptRedactor` owns one `PlaceholderVault`; reuse it for a request and
its response so placeholders stay stable across the exchange.

```python
# Structured payloads (chat messages, JSON fixtures): every string value is
# redacted recursively; keys and non-strings pass through untouched.
redacted_payload = redactor.redact_structured_value(payload)
restored_payload = redactor.restore_structured_value(response_payload)

# Streaming responses: placeholders split across chunks are held back until
# they complete, then restored.
from prompt_redactor import StreamingPlaceholderRestorer
restorer = StreamingPlaceholderRestorer(redactor.vault)
for chunk in response_chunks:
    emit(restorer.feed(chunk))
emit(restorer.flush())

# Persist a vault between processes (it contains the secrets — protect it
# like a credential, never commit it next to the redacted text).
vault_json = redactor.vault.to_json()
redactor = PromptRedactor(PlaceholderVault.from_json(vault_json))
```

## Command line

Scrub a log file, keeping the vault separate:

```bash
prompt-redactor redact --vault-out vault.json app.log > app.redacted.log
prompt-redactor restore --vault vault.json app.redacted.log > app.restored.log
```

Scrub a JSON fixture (every string value, recursively):

```bash
prompt-redactor redact --structured --vault-out vault.json fixture.json
```

Input comes from the file argument or standard input; output goes to
standard output or `--output-file`. Bad JSON in `--structured` mode and an
unreadable vault are setup errors: exit code 2 with a message on stderr.

## Runnable example

```bash
python examples/demo_redact_and_restore.py
```

Redacts a support prompt, answers it with a stand-in model that only ever
sees placeholders, and streams the answer back through the restorer in
7-character chunks.

## TypeScript

A TypeScript port lives in [`typescript/`](typescript/README.md) with the
same recognisers, placeholders, and vault format version 1 — redact in
Python and restore in TypeScript, or the other way around; cross-language
compatibility is covered by tests in both suites. It is not published to
npm yet.

## Stability (1.x)

Version 1.0.0 is a stability declaration — no behaviour change from
0.3.0. Within the 1.x line, the following will not change incompatibly:
vault format version 1 (shared byte-for-byte between the Python and
TypeScript packages), the Python API (`PromptRedactor`,
`PlaceholderVault`, `StreamingPlaceholderRestorer`,
`find_recognized_values`), the recogniser set, the `redact` / `restore`
CLI and its exit codes, and the TypeScript core that mirrors them.

## Honest limitations

- Pattern-based detection has false negatives: a secret in a novel format,
  or personal data with no distinctive shape (names, addresses), passes
  through. Treat this as one layer, not a guarantee.
- The vault is the sensitive artifact once redaction is done. In memory it
  is as safe as the originals were; serialized, it needs credential-grade
  storage. `*.vault.json` is gitignored in this repository for that reason.
- Placeholders reveal the *kind* and *count* of values (a reader can see
  there were two email addresses). That is the trade that keeps the text
  usable by a model.

## Development

```bash
pip install -e ".[dev]"
pytest
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).
MIT licensed — see [LICENSE](LICENSE).
