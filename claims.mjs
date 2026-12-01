import { jwtVerify } from 'jose';

// Bounded synthetic demonstration: the clock and trust policy are deliberately fixed.
export async function verifyLocalClaims(token, key) {
  try {
    if (!(key instanceof Uint8Array) || key.byteLength !== 32) throw new Error();
    const { payload, protectedHeader } = await jwtVerify(token, key, {
      algorithms: ['HS256'],
      issuer: 'test-issuer',
      audience: 'test-app',
      currentDate: new Date('2026-01-01T00:00:00Z'),
      clockTolerance: 0,
      requiredClaims: ['iss', 'aud', 'sub', 'exp'],
    });
    if (protectedHeader.alg !== 'HS256') throw new Error();
    if (Object.keys(payload).some((name) => !['iss', 'aud', 'sub', 'exp'].includes(name))) {
      throw new Error();
    }
    if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) throw new Error();
    // Printable ASCII excludes control characters, including trailing line terminators.
    if (typeof payload.sub !== 'string' || payload.sub.length < 1 || payload.sub.length > 32 ||
        /[^\x20-\x7e]/.test(payload.sub)) throw new Error();
    return { ok: true, subject: payload.sub };
  } catch {
    return { ok: false, error: 'INVALID_TOKEN' };
  }
}
