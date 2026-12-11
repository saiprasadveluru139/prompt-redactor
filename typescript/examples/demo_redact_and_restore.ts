/**
 * Runnable demo: redact a prompt, stream a response back, restore it.
 *
 * Run from the typescript/ directory: npm run demo
 *
 * The "model" in this demo is a stand-in function that answers using only
 * the redacted prompt — the placeholders are all it ever sees.
 */

import { PromptRedactor, StreamingPlaceholderRestorer } from "../src/index";

const ORIGINAL_PROMPT =
  "Hi, I'm having trouble with the charge on my card 4111 1111 1111 1111. " +
  "Please email the receipt to jane.doe@example.com or call (415) 555-0132.";

function standInModel(): string {
  return (
    "I found the charge on CREDIT_CARD_1. I will email the receipt to " +
    "EMAIL_ADDRESS_1 and call PHONE_NUMBER_1 back."
  );
}

function main(): void {
  const redactor = new PromptRedactor();
  const result = redactor.redactText(ORIGINAL_PROMPT);
  console.log("Original prompt (stays in your process):");
  console.log(`  ${ORIGINAL_PROMPT}`);
  console.log("\nRedacted prompt (all the model ever sees):");
  console.log(`  ${result.redactedText}`);
  console.log(`\nReplacements: ${JSON.stringify(result.replacements)}`);

  const response = standInModel();
  const restorer = new StreamingPlaceholderRestorer(redactor.vault);
  let restoredResponse = "";
  const chunkSize = 7; // deliberately awkward, to split placeholders across chunks
  for (let start = 0; start < response.length; start += chunkSize) {
    restoredResponse += restorer.feed(response.slice(start, start + chunkSize));
  }
  restoredResponse += restorer.flush();
  console.log("\nRestored response (placeholders rehydrated locally):");
  console.log(`  ${restoredResponse}`);
}

main();
