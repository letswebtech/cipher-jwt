# cipher-jwt: A Zero-Dependency JWT Library for Node.js

JSON Web Tokens are the default way to handle auth in Node.js. Most projects reach for `jsonwebtoken`. It works, but it leaves you to build refresh tokens, blacklists, and JWKS lookups yourself. It also pulls in several dependencies.

`cipher-jwt` is a zero-dependency JWT library for Node.js. It ships TypeScript types, supports HS/RS/ES/EdDSA, and adds the features teams usually build by hand: refresh, blacklist, required claims, persistent claims, lock subject, JWKS helpers, middleware, and a CLI key generator.

This article shows what it does and how to use it.

## Install

```bash
npm install cipher-jwt
```

Node 18 or newer. No runtime dependencies.

## Quick start

```js
const { sign, verify, decode, refresh } = require('cipher-jwt');

const token = sign({ sub: '123', role: 'admin' }, 'secret', { expiresIn: '1h' });
const payload = verify(token, 'secret');
console.log(payload);

// decode without verifying
const decoded = decode(token, { complete: true });
console.log(decoded.header, decoded.payload);
```

`sign`, `verify`, `decode`, and `refresh` are the four core calls. Each has sync and async variants (append `Async`).

## Algorithms

HS256, HS384, HS512, RS256, RS384, RS512, ES256, ES384, ES512, and EdDSA are supported.

```js
const crypto = require('crypto');
const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });

const token = sign({ sub: 'user' }, privateKey, { algorithm: 'RS256', expiresIn: '2h' });
const payload = verify(token, publicKey);
```

## Signing options

`sign(payload, secretOrKey, options)`:

- `algorithm`: default `HS256`.
- `expiresIn`: seconds or a string like `'1h'`, `'30m'`, `'7d'`.
- `notBefore`: seconds or string offset.
- `issuer`, `subject`, `audience`, `jwtid`.
- `header`: extra header fields.
- `keyid`.
- `lockSubject`: add a `prv` claim to lock the subject model.
- `subjectModel`: subject model name used for `prv`.
- `autoJwtid`: auto-generate `jti` (default true).
- `customClaims`: extra claims merged into the payload.

A `jti` is generated automatically when not provided.

## Verifying options

`verify(token, secretOrKey, options)`:

- `algorithms`: allowed algorithms.
- `issuer`, `subject`, `audience`.
- `clockTolerance`: seconds of leeway.
- `ignoreExpiration`, `ignoreNotBefore`.
- `clockTimestamp`: override "now".
- `complete`: return `{ header, payload, signature }`.
- `requiredClaims`: array of claim names that must exist.
- `blacklist`: enable blacklist check (default true).
- `blacklistGracePeriod`: seconds a blacklisted token still works.
- `subjectModel`: check the `prv` claim.

## Refresh tokens

`refresh(token, secretOrKey, options)` verifies the token and issues a new one.

Extra options:

- `forceForever`: blacklist the old token forever.
- `resetClaims`: drop persisted custom claims on refresh.
- `persistentClaims`: claim names to carry over (default none, plus `sub`).
- `refreshTtl`: seconds during which a token can be refreshed (default 1209600 = 14 days). Use `null` for no limit.
- `ignoreExpiration`: allow refreshing expired tokens (default true).

The old token is blacklisted when the blacklist is enabled.

```js
const newToken = refresh(oldToken, 'secret', { persistentClaims: ['role'] });
```

## Blacklist

```js
const { invalidate, isBlacklisted } = require('cipher-jwt');

invalidate(token, 'secret', { forceForever: true });
console.log(isBlacklisted(token, 'secret')); // true
```

Blacklist settings:

```js
const { setBlacklistEnabled, setDefaultGracePeriod } = require('cipher-jwt');
setBlacklistEnabled(true);
setDefaultGracePeriod(5);
```

## Helpers

- `check(token, secretOrKey, options)` returns `true` or `false`.
- `checkOrFail(token, secretOrKey, options)` returns the payload or throws.
- `getClaim(token, claim, secretOrKey, options)` returns one claim value.
- `isBlacklisted(token, secretOrKey, options)` checks blacklist membership.

## JWKS and middleware

Fetch keys from a JWKS endpoint and use the built-in middleware in Express-style apps. See the README for the exact API.

## CLI key generator

```bash
npx cipher-jwt-keygen
```

The CLI creates output directories for you.

## Compared to jsonwebtoken

| Feature | cipher-jwt | jsonwebtoken |
|---|---|---|
| Runtime dependencies | 0 | several |
| TypeScript types | built in | @types |
| Refresh + blacklist | built in | no |
| JWKS helpers | built in | no |
| Middleware | built in | separate |
| CLI keygen | built in | no |

## Errors

All errors are instances of `AhJwtError` with a `code` property: `INVALID_TOKEN`, `INVALID_SIGNATURE`, `TOKEN_EXPIRED`, `TOKEN_NOT_BEFORE`, `INVALID_ALGORITHM`, `INVALID_SECRET`, `MISSING_SECRET`, `INVALID_PAYLOAD`, `INVALID_CLAIM`, `TOKEN_BLACKLISTED`.

## License

MIT.

## Links

- npm: https://www.npmjs.com/package/cipher-jwt
- GitHub: https://github.com/letswebtech/cipher-jwt
- Issues: https://github.com/letswebtech/cipher-jwt/issues
