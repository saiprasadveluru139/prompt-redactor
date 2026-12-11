/**
 * prompt-redactor (TypeScript): reversible redaction for prompts, logs and
 * test fixtures — replace personal data and secrets with stable
 * placeholders before text leaves your process, and restore the originals
 * in the response. TypeScript port of the Python package, sharing vault
 * format version 1.
 */

export { PlaceholderVault } from "./placeholder_vault";
export type { PlaceholderVaultData, PlaceholderVaultEntry } from "./placeholder_vault";
export { findRecognizedValues } from "./recognizers";
export type { RecognizedValue } from "./recognizers";
export { PromptRedactor, StreamingPlaceholderRestorer } from "./redactor";
export type { RedactionResult } from "./redactor";
