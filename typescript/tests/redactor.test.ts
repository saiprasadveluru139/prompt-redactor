import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, test } from "node:test";

import {
  PlaceholderVault,
  PromptRedactor,
  StreamingPlaceholderRestorer,
  findRecognizedValues,
} from "../src/index";

// Tests run from dist/tests/, so the committed fixtures live two levels up.
const FIXTURE_DIRECTORY = join(__dirname, "..", "..", "tests", "fixtures");

describe("recognizers", () => {
  test("recognizes email, a Luhn-valid card, phone, and an IPv4 address", () => {
    const redactor = new PromptRedactor();
    const result = redactor.redactText(
      "email jane.doe@example.com about card 4111 1111 1111 1111, call (415) 555-0132 from 192.168.0.14",
    );
    assert.equal(
      result.redactedText,
      "email EMAIL_ADDRESS_1 about card CREDIT_CARD_1, call PHONE_NUMBER_1 from IP_ADDRESS_1",
    );
    assert.equal(redactor.restoreText(result.redactedText).includes("jane.doe@example.com"), true);
  });

  test("recognizes IPv6 addresses and rejects colon sequences that are not addresses", () => {
    const kindsIn = (text: string) =>
      findRecognizedValues(text).map((value) => [value.kind, value.originalText]);
    assert.deepEqual(kindsIn("host 2001:db8::1 responded"), [["ipv6_address", "2001:db8::1"]]);
    assert.deepEqual(kindsIn("loopback ::1 here"), [["ipv6_address", "::1"]]);
    assert.deepEqual(kindsIn("mapped ::ffff:192.168.0.1 seen"), [
      ["ipv6_address", "::ffff:192.168.0.1"],
    ]);
    assert.deepEqual(kindsIn("time 12:34:56 elapsed"), []);
    assert.deepEqual(kindsIn("mac 00:1B:44:11:3A:B7 seen"), []);
    assert.deepEqual(kindsIn("bad 2001:db8::1::2 here"), []);
  });

  test("rejects a card number that fails the Luhn checksum", () => {
    assert.deepEqual(findRecognizedValues("card 4111 1111 1111 1112"), []);
  });

  test("redacts key=value secrets and leaves non-secrets alone", () => {
    const redactor = new PromptRedactor();
    const result = redactor.redactText(
      "database_password=hunter2secret\ntoken_count=4096\napi_key: \"abcdef1234567890\"",
    );
    assert.ok(result.redactedText.includes("database_password=PASSWORD_1"));
    assert.ok(result.redactedText.includes("token_count=4096"));
    assert.ok(!result.redactedText.includes("abcdef1234567890"));
    assert.equal(redactor.restoreText(result.redactedText).includes("hunter2secret"), true);
  });

  test("the same value always receives the same placeholder", () => {
    const redactor = new PromptRedactor();
    const result = redactor.redactText("jane.doe@example.com and again jane.doe@example.com");
    assert.equal(result.redactedText, "EMAIL_ADDRESS_1 and again EMAIL_ADDRESS_1");
    assert.equal(redactor.vault.size, 1);
  });
});

describe("structured payloads and streaming restore", () => {
  test("redacts and restores nested structured values with one vault", () => {
    const redactor = new PromptRedactor();
    const payload = { user: { email: "jane.doe@example.com" }, notes: ["call (415) 555-0132"] };
    const redactedPayload = redactor.redactStructuredValue(payload);
    assert.deepEqual(redactedPayload, {
      user: { email: "EMAIL_ADDRESS_1" },
      notes: ["call PHONE_NUMBER_1"],
    });
    assert.deepEqual(redactor.restoreStructuredValue(redactedPayload), payload);
  });

  test("restores a placeholder split across chunks at every split position", () => {
    const redactor = new PromptRedactor();
    redactor.redactText("jane.doe@example.com");
    const response = "I emailed EMAIL_ADDRESS_1 the receipt";
    for (let splitPosition = 0; splitPosition <= response.length; splitPosition += 1) {
      const restorer = new StreamingPlaceholderRestorer(redactor.vault);
      const restored =
        restorer.feed(response.slice(0, splitPosition)) +
        restorer.feed(response.slice(splitPosition)) +
        restorer.flush();
      assert.equal(restored, "I emailed jane.doe@example.com the receipt");
    }
  });
});

describe("cross-language vault compatibility", () => {
  test("reads a vault written by the Python package and restores with it", () => {
    const vault = PlaceholderVault.fromJson(
      readFileSync(join(FIXTURE_DIRECTORY, "python_written_vault.json"), "utf-8"),
    );
    assert.equal(
      vault.restoreText("email EMAIL_ADDRESS_1 about card CREDIT_CARD_1 or call PHONE_NUMBER_1"),
      "email jane.doe@example.com about card 4111 1111 1111 1111 or call (415) 555-0132",
    );
  });

  test("redaction in TypeScript produces the same placeholders as Python", () => {
    const redactor = new PromptRedactor();
    const result = redactor.redactText(
      "email jane.doe@example.com about card 4111 1111 1111 1111 or call (415) 555-0132",
    );
    assert.equal(
      result.redactedText,
      "email EMAIL_ADDRESS_1 about card CREDIT_CARD_1 or call PHONE_NUMBER_1",
    );
    assert.deepEqual(
      redactor.vault.toSerializableData(),
      JSON.parse(readFileSync(join(FIXTURE_DIRECTORY, "python_written_vault.json"), "utf-8")),
    );
  });

  test("a serialized vault round-trips through JSON", () => {
    const redactor = new PromptRedactor();
    redactor.redactText("email jane.doe@example.com");
    const restoredVault = PlaceholderVault.fromJson(redactor.vault.toJson());
    assert.equal(restoredVault.restoreText("EMAIL_ADDRESS_1"), "jane.doe@example.com");
  });
});
