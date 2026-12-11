# Contributing

Thanks for considering a contribution.

## Setup

```bash
pip install -e ".[dev]"
pytest
```

All tests must pass before a change is merged. New behaviour needs new
tests, and names in the code are full descriptive words — no abbreviations
a new reader would need a glossary for.

## What is most useful right now

- New recognisers with the same precision bar as the existing ones: a
  distinctive shape, plus a checksum or structural validator where the
  format defines one. Please include a false-positive test (ordinary text
  or a code identifier that must NOT match) with every recogniser.
- Reports of sensitive values the recognisers missed, with the format —
  not the real value — described.
- A TypeScript port sharing the vault format, mirroring the other tools
  in this family.

## Pull requests

Keep each pull request to one logical change, describe the behaviour
before and after, and update the CHANGELOG under an "Unreleased" heading
when the change is user-visible.
