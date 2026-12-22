/**
 * High-precision recognisers for personal data and secrets in plain text.
 *
 * TypeScript port of the Python package's recognisers: the same patterns,
 * the same validators (Luhn for payment card numbers, the Social Security
 * Administration's assignment rules, IPv4 octet ranges), and the same
 * key=value secret recogniser, so both implementations redact the same
 * text to the same placeholders. No model is downloaded or run. Person and
 * place names are deliberately NOT recognised.
 */

export interface RecognizedValue {
  kind: string;
  placeholderPrefix: string;
  startOffset: number;
  endOffset: number;
  originalText: string;
}

function passesLuhnChecksum(digits: string): boolean {
  let checksumTotal = 0;
  const reversedDigits = [...digits].reverse();
  for (let positionFromRight = 0; positionFromRight < reversedDigits.length; positionFromRight += 1) {
    let digit = Number(reversedDigits[positionFromRight]);
    if (positionFromRight % 2 === 1) {
      digit *= 2;
      if (digit > 9) {
        digit -= 9;
      }
    }
    checksumTotal += digit;
  }
  return checksumTotal % 10 === 0;
}

function isPlausibleSocialSecurityNumber(digits: string): boolean {
  const areaNumber = Number(digits.slice(0, 3));
  const groupNumber = Number(digits.slice(3, 5));
  const serialNumber = Number(digits.slice(5, 9));
  if (areaNumber === 0 || areaNumber === 666 || (areaNumber >= 900 && areaNumber <= 999)) {
    return false;
  }
  return groupNumber !== 0 && serialNumber !== 0;
}

function isValidIpv6Address(candidateText: string): boolean {
  // Mirrors the Python package's parser check: the candidate pattern is
  // deliberately broad, so this validation is what keeps precision —
  // times of day (12:34:56) and MAC addresses (six groups, no
  // compression) are rejected because neither is a valid IPv6 address.
  if (candidateText.includes("%")) {
    // Zone identifiers (fe80::1%eth0) name an interface, not the address.
    return false;
  }
  let addressText = candidateText;
  let ipv4TailGroupCount = 0;
  const lastColonIndex = addressText.lastIndexOf(":");
  const possibleIpv4Tail = addressText.slice(lastColonIndex + 1);
  if (possibleIpv4Tail.includes(".")) {
    const octets = possibleIpv4Tail.split(".");
    const isValidIpv4Tail =
      octets.length === 4 &&
      octets.every((octet) => /^\d{1,3}$/.test(octet) && Number(octet) <= 255);
    if (!isValidIpv4Tail) {
      return false;
    }
    ipv4TailGroupCount = 2;
    addressText = addressText.slice(0, lastColonIndex);
    if (addressText.endsWith(":")) {
      // The removed colon was the second half of a "::" compression.
      addressText += ":";
    }
  }
  const compressionParts = addressText.split("::");
  if (compressionParts.length > 2) {
    return false;
  }
  const hasCompressionMarker = compressionParts.length === 2;
  const groupTexts = compressionParts.flatMap((part) =>
    part === "" ? [] : part.split(":"),
  );
  if (!groupTexts.every((groupText) => /^[0-9A-Fa-f]{1,4}$/.test(groupText))) {
    return false;
  }
  const totalGroupCount = groupTexts.length + ipv4TailGroupCount;
  // With "::", at least one group is compressed away, so the explicit
  // groups number at most seven; without it, exactly eight are required.
  return hasCompressionMarker ? totalGroupCount <= 7 : totalGroupCount === 8;
}

type ValidatorName = "none" | "bearer_value_only" | "luhn" | "social_security" | "ipv4" | "ipv6";

interface PatternRecognizer {
  kind: string;
  placeholderPrefix: string;
  pattern: RegExp;
  validatorName: ValidatorName;
}

const PATTERN_RECOGNIZERS: PatternRecognizer[] = [
  {
    kind: "private_key_block",
    placeholderPrefix: "PRIVATE_KEY",
    pattern: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g,
    validatorName: "none",
  },
  {
    kind: "email_address",
    placeholderPrefix: "EMAIL_ADDRESS",
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    validatorName: "none",
  },
  {
    kind: "openai_style_api_key",
    placeholderPrefix: "API_KEY",
    pattern: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g,
    validatorName: "none",
  },
  {
    kind: "aws_access_key_id",
    placeholderPrefix: "ACCESS_KEY",
    pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    validatorName: "none",
  },
  {
    kind: "github_access_token",
    placeholderPrefix: "ACCESS_TOKEN",
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b/g,
    validatorName: "none",
  },
  {
    kind: "slack_access_token",
    placeholderPrefix: "ACCESS_TOKEN",
    pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
    validatorName: "none",
  },
  {
    kind: "json_web_token",
    placeholderPrefix: "ACCESS_TOKEN",
    pattern: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    validatorName: "none",
  },
  {
    kind: "bearer_authorization_header",
    placeholderPrefix: "ACCESS_TOKEN",
    pattern: /\bBearer\s+[A-Za-z0-9._~+/=-]{16,}/gi,
    validatorName: "bearer_value_only",
  },
  {
    kind: "url_with_password",
    placeholderPrefix: "CONNECTION_STRING",
    pattern: /\b[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^\s:/@]+:[^\s:/@]+@[^\s/]+/g,
    validatorName: "none",
  },
  {
    kind: "credit_card_number",
    placeholderPrefix: "CREDIT_CARD",
    pattern: /\b(?:\d[ -]?){12,18}\d\b/g,
    validatorName: "luhn",
  },
  {
    kind: "us_social_security_number",
    placeholderPrefix: "SOCIAL_SECURITY_NUMBER",
    pattern: /\b\d{3}-\d{2}-\d{4}\b/g,
    validatorName: "social_security",
  },
  {
    kind: "phone_number",
    placeholderPrefix: "PHONE_NUMBER",
    pattern: /(?<!\d)(?:\+1[ .-]?)?(?:\(\d{3}\)|\d{3})[ .-]\d{3}[ .-]\d{4}(?!\d)/g,
    validatorName: "none",
  },
  {
    kind: "ipv4_address",
    placeholderPrefix: "IP_ADDRESS",
    pattern: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g,
    validatorName: "ipv4",
  },
  {
    kind: "ipv6_address",
    placeholderPrefix: "IP_ADDRESS",
    // Broad candidate shape (at least two colons, ending in a hex
    // digit); the parser validator rejects anything that is not a
    // real IPv6 address. Covers the full eight-group form, the
    // "::"-compressed forms, and the IPv4-embedded form
    // (::ffff:192.168.0.1).
    pattern: /(?:[0-9A-Fa-f:.]*:){2,}[0-9A-Fa-f:.]*[0-9A-Fa-f]/g,
    validatorName: "ipv6",
  },
];

const KEY_VALUE_SECRET_PLACEHOLDER_PREFIXES: Record<string, string> = {
  password: "PASSWORD",
  passwd: "PASSWORD",
  pwd: "PASSWORD",
  api_key: "API_KEY",
  apikey: "API_KEY",
  secret_key: "SECRET",
  client_secret: "SECRET",
  secret: "SECRET",
  access_token: "ACCESS_TOKEN",
  auth_token: "ACCESS_TOKEN",
  refresh_token: "ACCESS_TOKEN",
  session_token: "ACCESS_TOKEN",
  token: "ACCESS_TOKEN",
  access_key: "ACCESS_KEY",
  private_key: "PRIVATE_KEY",
  credential: "SECRET",
  credentials: "SECRET",
};

const NON_SECRET_ASSIGNED_VALUES = new Set([
  "", "none", "null", "true", "false", "undefined", "redacted", "[redacted]",
  "changeme", "change-me", "example", "placeholder", "masked", "hidden", "todo",
]);

const KEY_VALUE_ASSIGNMENT_PATTERN =
  /(["']?)([A-Za-z][A-Za-z0-9_.\-]*)\1\s*[:=]\s*("[^"\n]+"|'[^'\n]+'|[^\s,;\]]+)/g;

function placeholderPrefixForKeyName(keyName: string): string | undefined {
  const normalizedKeyName = keyName.toLowerCase().replace(/[.\-]+/g, "_").replace(/^_+|_+$/g, "");
  if (normalizedKeyName in KEY_VALUE_SECRET_PLACEHOLDER_PREFIXES) {
    return KEY_VALUE_SECRET_PLACEHOLDER_PREFIXES[normalizedKeyName];
  }
  const keySegments = normalizedKeyName.split("_");
  for (let candidateLength = keySegments.length - 1; candidateLength >= 1; candidateLength -= 1) {
    const trailingName = keySegments.slice(keySegments.length - candidateLength).join("_");
    if (trailingName in KEY_VALUE_SECRET_PLACEHOLDER_PREFIXES) {
      return KEY_VALUE_SECRET_PLACEHOLDER_PREFIXES[trailingName];
    }
  }
  return undefined;
}

function isPlausibleAssignedSecretValue(valueText: string): boolean {
  if (valueText.length < 4) {
    return false;
  }
  if (NON_SECRET_ASSIGNED_VALUES.has(valueText.toLowerCase())) {
    return false;
  }
  if (
    valueText.startsWith("${") || valueText.startsWith("$") || valueText.startsWith("<") ||
    valueText.startsWith("{{") || valueText.startsWith("%(")
  ) {
    return false;
  }
  if ([...valueText].every((character) => ["*", "x", "X", ".", "-"].includes(character))) {
    return false;
  }
  if (/^[A-Z][A-Z0-9_]*_\d+$/.test(valueText)) {
    return false;
  }
  return true;
}

function findKeyValueSecretValues(text: string): RecognizedValue[] {
  const recognizedValues: RecognizedValue[] = [];
  for (const match of text.matchAll(KEY_VALUE_ASSIGNMENT_PATTERN)) {
    const keyName = match[2];
    const placeholderPrefix = placeholderPrefixForKeyName(keyName);
    if (placeholderPrefix === undefined) {
      continue;
    }
    const rawAssignedValue = match[3];
    const matchStart = match.index as number;
    // The assigned value is the last part of the match; locate it exactly.
    let valueStartOffset = matchStart + match[0].length - rawAssignedValue.length;
    let valueEndOffset = matchStart + match[0].length;
    let valueText = rawAssignedValue;
    if (
      rawAssignedValue.length >= 2 &&
      (rawAssignedValue.startsWith('"') || rawAssignedValue.startsWith("'")) &&
      rawAssignedValue.endsWith(rawAssignedValue[0])
    ) {
      valueText = rawAssignedValue.slice(1, -1);
      valueStartOffset += 1;
      valueEndOffset -= 1;
    }
    if (!isPlausibleAssignedSecretValue(valueText)) {
      continue;
    }
    recognizedValues.push({
      kind: "key_value_secret",
      placeholderPrefix,
      startOffset: valueStartOffset,
      endOffset: valueEndOffset,
      originalText: valueText,
    });
  }
  return recognizedValues;
}

function validatorAccepts(validatorName: ValidatorName, matchedText: string): boolean {
  if (validatorName === "none" || validatorName === "bearer_value_only") {
    return true;
  }
  if (validatorName === "luhn") {
    const digitsOnly = matchedText.replace(/\D/g, "");
    return digitsOnly.length >= 13 && digitsOnly.length <= 19 && passesLuhnChecksum(digitsOnly);
  }
  if (validatorName === "social_security") {
    return isPlausibleSocialSecurityNumber(matchedText.replace(/-/g, ""));
  }
  if (validatorName === "ipv4") {
    return matchedText.split(".").every((octet) => {
      const value = Number(octet);
      return value >= 0 && value <= 255;
    });
  }
  if (validatorName === "ipv6") {
    return isValidIpv6Address(matchedText);
  }
  return false;
}

/** Find every recognized sensitive value in `text`, overlaps resolved as in Python. */
export function findRecognizedValues(text: string): RecognizedValue[] {
  const candidates: RecognizedValue[] = [];
  for (const recognizer of PATTERN_RECOGNIZERS) {
    for (const match of text.matchAll(recognizer.pattern)) {
      const matchedText = match[0];
      if (!validatorAccepts(recognizer.validatorName, matchedText)) {
        continue;
      }
      let startOffset = match.index as number;
      let endOffset = startOffset + matchedText.length;
      let originalText = matchedText;
      if (recognizer.validatorName === "bearer_value_only") {
        const tokenMatch = /[A-Za-z0-9._~+/=-]{16,}$/.exec(matchedText);
        if (tokenMatch === null) {
          continue;
        }
        startOffset = (match.index as number) + tokenMatch.index;
        endOffset = startOffset + tokenMatch[0].length;
        originalText = tokenMatch[0];
      }
      candidates.push({
        kind: recognizer.kind,
        placeholderPrefix: recognizer.placeholderPrefix,
        startOffset,
        endOffset,
        originalText,
      });
    }
  }
  candidates.push(...findKeyValueSecretValues(text));
  candidates.sort((first, second) => {
    if (first.startOffset !== second.startOffset) {
      return first.startOffset - second.startOffset;
    }
    const lengthDifference =
      second.endOffset - second.startOffset - (first.endOffset - first.startOffset);
    if (lengthDifference !== 0) {
      return lengthDifference;
    }
    if (first.kind === "key_value_secret" && second.kind !== "key_value_secret") {
      return -1;
    }
    if (second.kind === "key_value_secret" && first.kind !== "key_value_secret") {
      return 1;
    }
    return 0;
  });
  const accepted: RecognizedValue[] = [];
  let occupiedUntil = -1;
  for (const candidate of candidates) {
    if (candidate.startOffset < occupiedUntil) {
      continue;
    }
    accepted.push(candidate);
    occupiedUntil = candidate.endOffset;
  }
  return accepted;
}
