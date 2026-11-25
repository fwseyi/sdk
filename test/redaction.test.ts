import { describe, expect, test } from 'vitest';
import { InvalidSignatureError, RPCRequestError } from '../src/errors';
import { REDACTED, redact, redactText } from '../src/redaction';
import { setTracer, withSpan, type Span, type Tracer } from '../src/telemetry';

const corpus = {
  privateKey: '0xprivate-key',
  seed: 'seed phrase never leaves the process',
  signature: '0x' + 'ab'.repeat(65),
  authorization: 'Bearer super-secret-token',
  rpcUrl: 'https://user:password@rpc.example.test/call?apiKey=secret',
  encryptedEnvelope: { ciphertext: 'encrypted bytes', iv: 'iv' },
  metadata: { plaintext: 'decrypted metadata' },
  operation: 'scan-announcements',
};

describe('central redaction policy', () => {
  test('covers the secret corpus deterministically while retaining operation context', () => {
    const first = redact(corpus);
    expect(first).toEqual(redact(corpus));
    expect(first).toMatchObject({
      privateKey: REDACTED,
      seed: REDACTED,
      signature: REDACTED,
      authorization: REDACTED,
      rpcUrl: `https://${REDACTED}@rpc.example.test/call?apiKey=${REDACTED}`,
      encryptedEnvelope: REDACTED,
      metadata: REDACTED,
      operation: 'scan-announcements',
    });
  });

  test('redacts credentials embedded in free-form text and URLs', () => {
    expect(redactText('Bearer abc https://u:p@example.test?a=1&token=secret')).toBe(
      `Bearer ${REDACTED} https://${REDACTED}@example.test?a=1&token=${REDACTED}`,
    );
  });

  test('error serialization never exposes sensitive constructor inputs', () => {
    const error = new InvalidSignatureError(corpus.signature);
    const serialized = JSON.stringify(error);
    expect(serialized).not.toContain(corpus.signature);
    expect(error.message).toContain(REDACTED);
    expect(JSON.parse(serialized).context.signature).toBe(REDACTED);

    const rpc = new RPCRequestError(corpus.rpcUrl, 401, corpus.authorization);
    expect(JSON.stringify(rpc)).not.toContain('password');
    expect(JSON.stringify(rpc)).not.toContain('super-secret-token');
  });

  test('telemetry hooks receive only the safe exception shape', () => {
    let recorded: unknown;
    const tracer: Tracer = {
      startSpan(): Span {
        return {
          setAttribute() {},
          recordException(value) {
            recorded = value;
          },
          end() {},
        };
      },
    };
    expect(() =>
      withSpan(
        'scan',
        { operation: 'scan', token: 'secret' },
        () => {
          throw new InvalidSignatureError(corpus.signature);
        },
        tracer,
      ),
    ).toThrow(InvalidSignatureError);
    expect(recorded).toEqual({
      name: 'InvalidSignatureError',
      message: expect.stringContaining(REDACTED),
      code: 'WRAITH/INPUT/INVALID_SIGNATURE',
      context: expect.objectContaining({ signature: REDACTED }),
    });
    setTracer(null);
  });
});
