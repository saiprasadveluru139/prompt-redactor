# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- IPv6 address recogniser in both the Python and TypeScript
  implementations, sharing the `IP_ADDRESS_n` placeholder with IPv4:
  the full eight-group form, `::`-compressed forms, and the
  IPv4-embedded form (`::ffff:192.168.0.1`) are redacted, and every
  candidate is parser-validated, so colon sequences that are not
  addresses — times of day (`12:34:56`), MAC addresses, doubled `::`
  compression — are left alone.

### Fixed

- README install section no longer says the package is awaiting PyPI
  publication; `prompt-redactor` 1.0.0 is live on PyPI.

## [1.0.0] - 2026-12-11

### Changed

- Stability declaration — no behaviour change from 0.3.0. The following
  are the stable 1.x surface and will not change incompatibly within the
  1.x line:
  - Vault format version 1 (the serialized placeholder vault shared by
    the Python and TypeScript packages — redact in one language, restore
    in the other).
  - The Python API: `PromptRedactor` (text and structured redaction and
    restore), `PlaceholderVault`, `StreamingPlaceholderRestorer`, and
    `find_recognized_values` with the recogniser set shipped in 0.1.0
    and 0.2.0 (shape recognisers with checksum/assignment-rule
    validation, plus the key=value secret recogniser).
  - The `redact` / `restore` command line interface and its exit codes.
  - The TypeScript core in `typescript/` mirroring the same API and
    vault format.
- Development Status classifier moves from Alpha to Beta.

The Python package is not on PyPI yet (publication is pending a
trusted-publisher setup step) and the TypeScript package is not on npm
yet; both install from the GitHub repository.

## [0.3.0] - 2026-12-11

### Added

- TypeScript port in `typescript/`: the same recognisers (patterns,
  Luhn / SSA / IPv4 validators, and the key=value secret recogniser),
  the same `PlaceholderVault`, text and structured redaction, and the
  streaming placeholder restorer, following the Python package's rules
  exactly with full descriptive names. The TypeScript demo reproduces
  the Python demo's round trip.
- Cross-language vault compatibility, proven in both directions by
  tests: the TypeScript suite restores from a committed Python-written
  vault fixture and asserts its redaction serializes to the same vault
  data; the Python suite restores from a committed TypeScript-written
  vault fixture. Vault format version 1 is unchanged, so "redact in one
  language, restore in the other" is a tested claim.
- The CI tests workflow now also runs the TypeScript suite.

The TypeScript package is not published to npm yet.

## [0.2.0] - 2026-12-11

### Added

- Key=value secret recogniser for configuration and log lines: in an
  assignment (`key=value`, `key: value`, JSON `"key": "value"`, optionally
  quoted values), the value is redacted when the key name is a known secret
  name (`password`, `api_key`, `client_secret`, `access_token`, …) or ends
  with one as a whole trailing segment (`database_password`,
  `aws_secret_access_key`). Only the value is replaced — the key, separator,
  and quotes stay. Precision guards: `token_count` and `password_length`
  are not flagged (the sensitive word is not the trailing segment), values
  shorter than four characters are skipped, and environment-variable
  references (`${...}`), masked values (`********`), and literals such as
  `null` are left alone. On an exact span tie with a shape recogniser, the
  assignment wins (`password=<card-shaped digits>` is a password).

## [0.1.0] - 2026-12-11

### Added

- High-precision recognisers (`find_recognized_values`) for email addresses,
  credit card numbers (Luhn-validated), US Social Security numbers
  (SSA assignment rules), US phone numbers, IPv4 addresses (octet-validated),
  OpenAI-style API keys, AWS access key ids, GitHub / Slack / JSON Web
  tokens, Bearer header values, URLs with embedded passwords, and PEM
  private key blocks. Local and deterministic — no model download.
- `PlaceholderVault`: stable, coreferent placeholders (`EMAIL_ADDRESS_1`)
  with JSON serialization (format version 1) for carrying a vault between
  processes.
- `PromptRedactor`: text redaction/restore plus recursive redaction of
  JSON-shaped payloads, sharing one vault across prose and payloads.
- `StreamingPlaceholderRestorer`: restores placeholders in chunked
  responses, holding back only a trailing fragment that could be a
  placeholder split across chunks.
- Command line interface: `redact` and `restore` over files or standard
  input, with a `--structured` JSON mode; the vault is written to a
  separate file, never into the redacted output.
- Runnable demo (`examples/demo_redact_and_restore.py`) showing a full
  redact → answer → streaming-restore round trip.
