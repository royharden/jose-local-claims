# JOSE local claims

A synthetic Node.js example of verifying signed claims with the public JOSE API.
It uses HS256, an in-memory 32-byte key supplied by the test, a fixed test issuer
and audience, and a clock fixed to 2026-01-01T00:00:00Z. The verifier checks the
signature and required claims before returning a subject. Invalid input returns
the fixed result { ok: false, error: 'INVALID_TOKEN' } without logging input.

Run from the repository root with Node.js 24 and npm.

    npm ci --ignore-scripts --no-audit --no-fund
    npm run check
    npm test

The install fetches the one pinned npm dependency. The five baseline test groups
use only synthetic inputs and an in-memory key. They exercise successful
verification, expiration boundaries, issuer and audience checks, malformed
claims, and the fixed redacted failure response. The test guard detects
accidental fetch calls in process. No service or identity system is used.

The study depends on [JOSE v6.2.14](https://github.com/panva/jose/tree/5a6a5b63bf970bea89f0aa2e5f7eb322e6962ae1).
The dependency is MIT-licensed by Filip Skokan. See [LICENSE-JOSE](LICENSE-JOSE)
for the upstream notice.
