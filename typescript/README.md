# prompt-redactor — TypeScript

TypeScript port of the Python `prompt-redactor` package, in `../`. It
redacts the same values (high-precision recognisers with checksum
validation, plus the key=value secret recogniser), allocates the same
stable placeholders, and reads and writes the same vault format
(version 1), so a vault written by the Python package restores in
TypeScript and the other way around — proven by cross-language tests in
both test suites.

```ts
import { PromptRedactor } from "prompt-redactor";

const redactor = new PromptRedactor();
const result = redactor.redactText("email jane@example.com about card 4111 1111 1111 1111");
result.redactedText;
// 'email EMAIL_ADDRESS_1 about card CREDIT_CARD_1'

redactor.restoreText("I emailed EMAIL_ADDRESS_1 the receipt for CREDIT_CARD_1");
// 'I emailed jane@example.com the receipt for 4111 1111 1111 1111'
```

## Develop

```bash
npm install
npm test   # builds with tsc, then runs the node:test suite
npm run demo
```

The package is not published to npm yet; use it from this repository.
Person and place names are not recognized — see the main README for the
deliberate limits.
