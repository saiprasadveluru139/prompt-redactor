/** The redactor: text in, redacted text plus a vault out; and back again. */

import { PlaceholderVault } from "./placeholder_vault";
import { findRecognizedValues } from "./recognizers";

export interface RedactionResult {
  redactedText: string;
  /** (placeholder, kind) pairs, in the order the values appear in the text. */
  replacements: Array<[string, string]>;
}

export class PromptRedactor {
  readonly vault: PlaceholderVault;

  constructor(vault?: PlaceholderVault) {
    this.vault = vault ?? new PlaceholderVault();
  }

  redactText(text: string): RedactionResult {
    const recognizedValues = findRecognizedValues(text);
    if (recognizedValues.length === 0) {
      return { redactedText: text, replacements: [] };
    }
    const redactedParts: string[] = [];
    const replacements: Array<[string, string]> = [];
    let cursor = 0;
    for (const value of recognizedValues) {
      const placeholder = this.vault.placeholderFor(value.placeholderPrefix, value.originalText);
      redactedParts.push(text.slice(cursor, value.startOffset));
      redactedParts.push(placeholder);
      replacements.push([placeholder, value.kind]);
      cursor = value.endOffset;
    }
    redactedParts.push(text.slice(cursor));
    return { redactedText: redactedParts.join(""), replacements };
  }

  restoreText(text: string): string {
    return this.vault.restoreText(text);
  }

  redactStructuredValue(value: unknown): unknown {
    if (typeof value === "string") {
      return this.redactText(value).redactedText;
    }
    if (Array.isArray(value)) {
      return value.map((item) => this.redactStructuredValue(item));
    }
    if (value !== null && typeof value === "object") {
      const redactedObject: Record<string, unknown> = {};
      for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
        redactedObject[key] = this.redactStructuredValue(item);
      }
      return redactedObject;
    }
    return value;
  }

  restoreStructuredValue(value: unknown): unknown {
    if (typeof value === "string") {
      return this.restoreText(value);
    }
    if (Array.isArray(value)) {
      return value.map((item) => this.restoreStructuredValue(item));
    }
    if (value !== null && typeof value === "object") {
      const restoredObject: Record<string, unknown> = {};
      for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
        restoredObject[key] = this.restoreStructuredValue(item);
      }
      return restoredObject;
    }
    return value;
  }
}

/**
 * Restores placeholders in a response that arrives in chunks, holding back
 * only the trailing fragment that could still grow into a placeholder.
 */
export class StreamingPlaceholderRestorer {
  private readonly vault: PlaceholderVault;
  private heldBackText = "";

  constructor(vault: PlaceholderVault) {
    this.vault = vault;
  }

  feed(chunk: string): string {
    const combinedText = this.heldBackText + chunk;
    const holdBackLength = this.trailingPlaceholderFragmentLength(combinedText);
    const emitNow = combinedText.slice(0, combinedText.length - holdBackLength);
    this.heldBackText = combinedText.slice(combinedText.length - holdBackLength);
    return this.vault.restoreText(emitNow);
  }

  flush(): string {
    const remainder = this.vault.restoreText(this.heldBackText);
    this.heldBackText = "";
    return remainder;
  }

  private trailingPlaceholderFragmentLength(text: string): number {
    let longestFragment = 0;
    for (let fragmentStart = 0; fragmentStart < text.length; fragmentStart += 1) {
      const fragment = text.slice(fragmentStart);
      if (fragment.length > 64) {
        continue;
      }
      if (this.vault.containsPlaceholderPrefix(fragment)) {
        longestFragment = Math.max(longestFragment, fragment.length);
      }
    }
    return longestFragment;
  }
}
