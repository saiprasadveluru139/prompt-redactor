# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
