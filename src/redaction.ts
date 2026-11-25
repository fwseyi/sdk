/** Value used whenever a diagnostic value may contain secret material. */
export const REDACTED = '[REDACTED]';

const SENSITIVE_KEY =
  /(?:api[-_]?key|authorization|bearer|cookie|credential|encrypted|envelope|mnemonic|passphrase|password|private[-_]?key|secret|seed|signature|signing|spending[-_]?key|token|viewing[-_]?key|ciphertext|metadata)/i;
const SECRET_TEXT = /\bBearer\s+[^\s,;]+/gi;
const LONG_HEX = /\b0x[0-9a-f]{64,}\b/gi;
const URL_CREDENTIALS = /([a-z][a-z\d+.-]*:\/\/)([^/@\s]+)@/gi;
const URL_SECRET_QUERY =
  /([?&](?:api[-_]?key|access[-_]?token|auth|authorization|token|signature|secret|password|key)=)[^&#\s]*/gi;

/** Redacts credentials and secret-bearing query parameters while retaining URL context. */
export function redactText(value: string): string {
  return value
    .replace(SECRET_TEXT, `Bearer ${REDACTED}`)
    .replace(LONG_HEX, REDACTED)
    .replace(URL_CREDENTIALS, `$1${REDACTED}@`)
    .replace(URL_SECRET_QUERY, `$1${REDACTED}`);
}

/**
 * Returns a deterministic, JSON-safe diagnostic copy. Secret fields are removed from values but
 * their field names remain so operation context and error locations are still useful.
 */
export function redact(value: unknown, key?: string, seen = new WeakSet<object>()): unknown {
  if (key && SENSITIVE_KEY.test(key)) return REDACTED;
  if (typeof value === 'string') return redactText(value);
  if (value === null || typeof value !== 'object') return value;
  if (seen.has(value)) return '[Circular]';
  seen.add(value);

  if (value instanceof Error) {
    return {
      name: value.name,
      message: redactText(value.message),
      ...(value instanceof Error && 'code' in value ? { code: redact(value.code) } : {}),
    };
  }
  if (value instanceof Uint8Array || value instanceof ArrayBuffer) return REDACTED;
  if (Array.isArray(value)) return value.map((item) => redact(item, undefined, seen));

  const output: Record<string, unknown> = {};
  for (const [entryKey, entryValue] of Object.entries(value)) {
    output[entryKey] = redact(entryValue, entryKey, seen);
  }
  return output;
}

export interface SafeTelemetryException {
  name: string;
  message: string;
  code?: string;
  context?: unknown;
}

/** Converts an exception into the only shape exposed to user telemetry hooks. */
export function redactException(error: unknown): SafeTelemetryException {
  if (error instanceof Error) {
    const safe = redact(error) as { name: string; message: string; code?: string };
    const context =
      'context' in error ? redact((error as { context?: unknown }).context) : undefined;
    return { ...safe, ...(context === undefined ? {} : { context }) };
  }
  return { name: 'Error', message: redactText(String(error)) };
}

export function redactAttributes(
  attributes: Record<string, string | number | boolean> | undefined,
): Record<string, string | number | boolean> | undefined {
  if (!attributes) return undefined;
  return redact(attributes) as Record<string, string | number | boolean>;
}
