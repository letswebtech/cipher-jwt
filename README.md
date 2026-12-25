# cipher-jwt

[![npm version](https://img.shields.io/npm/v/cipher-jwt.svg)](https://www.npmjs.com/package/cipher-jwt)
[![downloads](https://img.shields.io/npm/dm/cipher-jwt.svg)](https://www.npmjs.com/package/cipher-jwt)
[![license](https://img.shields.io/npm/l/cipher-jwt.svg)](https://www.npmjs.com/package/cipher-jwt)

A zero-dependency JSON Web Token (JWT) library for Node.js with TypeScript types.

Inspired by [Tymon's jwt-auth](https://github.com/tymondesigns/jwt-auth).

## Why cipher-jwt

- Zero runtime dependencies. Only Node.js built-ins.
- TypeScript types included.
- HS256/384/512, RS256/384/512, ES256/384/512, and EdDSA.
- Refresh tokens, blacklist, required claims, persistent claims, lock subject.
- JWKS fetching helpers and Express-style middleware.
- CLI key generator: `npx cipher-jwt-keygen`.
- Sync and async APIs.

## Compared to jsonwebtoken

| Feature | cipher-jwt | jsonwebtoken |
|---|---|---|
| Runtime dependencies | 0 | several |
| TypeScript types | built in | @types |
| Refresh + blacklist | built in | no |
| JWKS helpers | built in | no |
| Middleware | built in | separate |
| CLI keygen | built in | no |

## Install

```bash
npm install cipher-jwt
```

## Usage

```js
const { sign, verify, decode, refresh } = require('cipher-jwt');

const token = sign({ sub: '123', role: 'admin' }, 'secret', { expiresIn: '1h' });
const payload = verify(token, 'secret');
console.log(payload);

// decode without verifying
const decoded = decode(token, { complete: true });
console.log(decoded.header, decoded.payload);
```

### Asymmetric keys (RS256 / ES256 / EdDSA)

```js
const crypto = require('crypto');
const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });

const token = sign({ sub: 'user' }, privateKey, { algorithm: 'RS256', expiresIn: '2h' });
const payload = verify(token, publicKey);
```

## Signing options

`sign(payload, secretOrKey, options)`:

- `algorithm`: `HS256` (default), `HS384`, `HS512`, `RS256`, `RS384`, `RS512`, `ES256`, `ES384`, `ES512`, `EdDSA`
- `expiresIn`: seconds or string like `'1h'`, `'30m'`, `'7d'`
- `notBefore`: seconds or string offset
- `issuer`, `subject`, `audience`, `jwtid`
- `header`: extra header fields
- `keyid`
- `lockSubject`: add a `prv` claim to lock the subject model
- `subjectModel`: subject model name used for `prv`
- `autoJwtid`: auto-generate `jti` (default true)
- `customClaims`: extra claims merged into the payload

A `jti` is generated automatically when not provided.

## Verifying options

`verify(token, secretOrKey, options)`:

- `algorithms`: allowed algorithms
- `issuer`, `subject`, `audience`
- `clockTolerance`: seconds of leeway
- `ignoreExpiration`, `ignoreNotBefore`
- `clockTimestamp`: override "now"
- `complete`: return `{ header, payload, signature }`
- `requiredClaims`: array of claim names that must exist
- `blacklist`: enable blacklist check (default true)
- `blacklistGracePeriod`: seconds a blacklisted token still works
- `subjectModel`: check the `prv` claim

## Refresh

`refresh(token, secretOrKey, options)` verifies the token and issues a new one.

Extra options:

- `forceForever`: blacklist the old token forever
- `resetClaims`: drop persisted custom claims on refresh
- `persistentClaims`: claim names to carry over (default none, plus `sub`)
- `refreshTtl`: seconds during which a token can be refreshed (default 1209600 = 14 days). Use `null` for no limit.
- `ignoreExpiration`: allow refreshing expired tokens (default true)

The old token is blacklisted when the blacklist is enabled.

## Blacklist

```js
const { invalidate, isBlacklisted } = require('cipher-jwt');

invalidate(token, secret, { forceForever: true });
console.log(isBlacklisted(token, secret)); // true
```

## Helpers

- `check(token, secretOrKey, options)` returns `true`/`false`.
- `checkOrFail(token, secretOrKey, options)` returns the payload or throws.
- `getClaim(token, claim, secretOrKey, options)` returns one claim value.
- `isBlacklisted(token, secretOrKey, options)` checks blacklist membership.

## Blacklist settings

```js
const { setBlacklistEnabled, setDefaultGracePeriod } = require('cipher-jwt');
setBlacklistEnabled(true);
setDefaultGracePeriod(5);
```

## Errors

All errors are instances of `AhJwtError` with a `code` property:
`INVALID_TOKEN`, `INVALID_SIGNATURE`, `TOKEN_EXPIRED`, `TOKEN_NOT_BEFORE`, `INVALID_ALGORITHM`, `INVALID_SECRET`, `MISSING_SECRET`, `INVALID_PAYLOAD`, `INVALID_CLAIM`, `TOKEN_BLACKLISTED`.

## Support

Found a bug or have an idea? Open an issue at
https://github.com/letswebtech/cipher-jwt/issues. A star on GitHub helps others find the package.

## License

MIT