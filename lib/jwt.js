"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.getDefaultBlacklist = exports.setDefaultGracePeriod = exports.setBlacklistEnabled = void 0;
exports.sign = sign;
exports.decode = decode;
exports.verify = verify;
exports.refresh = refresh;
exports.invalidate = invalidate;
exports.isBlacklisted = isBlacklisted;
exports.check = check;
exports.checkOrFail = checkOrFail;
exports.getClaim = getClaim;
exports.setBlacklistEnabledExport = setBlacklistEnabledExport;
exports.signAsync = signAsync;
exports.verifyAsync = verifyAsync;
exports.decodeAsync = decodeAsync;
exports.refreshAsync = refreshAsync;
exports.invalidateAsync = invalidateAsync;
const crypto = __importStar(require("crypto"));
const errors_1 = require("./errors");
const utils_1 = require("./utils");
const blacklist_1 = require("./blacklist");
Object.defineProperty(exports, "getDefaultBlacklist", { enumerable: true, get: function () { return blacklist_1.getDefaultBlacklist; } });
Object.defineProperty(exports, "setBlacklistEnabled", { enumerable: true, get: function () { return blacklist_1.setBlacklistEnabled; } });
Object.defineProperty(exports, "setDefaultGracePeriod", { enumerable: true, get: function () { return blacklist_1.setDefaultGracePeriod; } });
const HMAC_ALGS = {
    HS256: 'sha256',
    HS384: 'sha384',
    HS512: 'sha512',
};
const RSA_ALGS = {
    RS256: 'RSA-SHA256',
    RS384: 'RSA-SHA384',
    RS512: 'RSA-SHA512',
};
const EC_ALGS = {
    ES256: 'SHA256',
    ES384: 'SHA384',
    ES512: 'SHA512',
};
function isHmac(alg) { return alg in HMAC_ALGS; }
function isRsa(alg) { return alg in RSA_ALGS; }
function isEc(alg) { return alg in EC_ALGS; }
function isEd(alg) { return alg === 'EdDSA'; }
function validateAlgorithm(alg) {
    if (!HMAC_ALGS[alg] && !RSA_ALGS[alg] && !EC_ALGS[alg] && alg !== 'EdDSA') {
        throw new errors_1.AhJwtError(errors_1.Errors.INVALID_ALGORITHM, `Unsupported algorithm: ${alg}`);
    }
    if (alg === 'none') {
        throw new errors_1.AhJwtError(errors_1.Errors.INVALID_ALGORITHM, 'none algorithm is not allowed');
    }
}
function encodeSegment(obj) {
    return (0, utils_1.base64UrlEncode)(Buffer.from(JSON.stringify(obj), 'utf8'));
}
function decodeSegment(str) {
    try {
        const buf = (0, utils_1.base64UrlDecode)(str);
        return JSON.parse(buf.toString('utf8'));
    }
    catch {
        throw new errors_1.AhJwtError(errors_1.Errors.INVALID_TOKEN, 'Malformed token segment');
    }
}
function toArray(v) {
    if (v == null)
        return undefined;
    return Array.isArray(v) ? v : [v];
}
function signHmac(secret, data, alg) {
    if (secret == null)
        throw new errors_1.AhJwtError(errors_1.Errors.MISSING_SECRET, 'Secret is required');
    const key = typeof secret === 'string' ? Buffer.from(secret, 'utf8') : (Buffer.isBuffer(secret) ? secret : Buffer.from(String(secret)));
    return crypto.createHmac(HMAC_ALGS[alg], key).update(data).digest();
}
function signRsa(privateKey, data, alg) {
    const key = toPrivateKey(privateKey);
    const signer = crypto.createSign(RSA_ALGS[alg]);
    signer.update(data);
    signer.end();
    return signer.sign(key);
}
function signEc(privateKey, data, alg) {
    const key = toPrivateKey(privateKey);
    const signer = crypto.createSign(EC_ALGS[alg]);
    signer.update(data);
    signer.end();
    const der = signer.sign(key);
    return derToJose(der, alg);
}
function signEd(privateKey, data) {
    const key = toPrivateKey(privateKey);
    return crypto.sign(null, Buffer.from(data, 'utf8'), key);
}
function toPrivateKey(input) {
    if (input && typeof input === 'object' && 'type' in input && input.type === 'private')
        return input;
    try {
        if (typeof input === 'string' || Buffer.isBuffer(input)) {
            return crypto.createPrivateKey(input);
        }
    }
    catch { }
    throw new errors_1.AhJwtError(errors_1.Errors.INVALID_SECRET, 'Invalid private key');
}
function toPublicKey(input) {
    if (input && typeof input === 'object' && 'type' in input && input.type === 'public')
        return input;
    try {
        if (typeof input === 'string' || Buffer.isBuffer(input)) {
            try {
                return crypto.createPublicKey(input);
            }
            catch { }
            try {
                const priv = crypto.createPrivateKey(input);
                return crypto.createPublicKey(priv);
            }
            catch { }
        }
    }
    catch { }
    throw new errors_1.AhJwtError(errors_1.Errors.INVALID_SECRET, 'Invalid public key');
}
function derToJose(der, alg) {
    const size = alg === 'ES256' ? 32 : alg === 'ES384' ? 48 : 66;
    let offset = 0;
    if (der[offset++] !== 0x30)
        throw new errors_1.AhJwtError(errors_1.Errors.INVALID_SIGNATURE, 'bad der');
    let len = der[offset++];
    if (len & 0x80) {
        const n = len & 0x7f;
        len = 0;
        for (let i = 0; i < n; i++)
            len = (len << 8) | der[offset++];
    }
    if (der[offset++] !== 0x02)
        throw new errors_1.AhJwtError(errors_1.Errors.INVALID_SIGNATURE, 'bad der r');
    let rlen = der[offset++];
    let r = der.subarray(offset, offset + rlen);
    offset += rlen;
    if (der[offset++] !== 0x02)
        throw new errors_1.AhJwtError(errors_1.Errors.INVALID_SIGNATURE, 'bad der s');
    let slen = der[offset++];
    let s = der.subarray(offset, offset + slen);
    while (r.length > size && r[0] === 0)
        r = r.subarray(1);
    while (s.length > size && s[0] === 0)
        s = s.subarray(1);
    const out = Buffer.alloc(size * 2);
    r.copy(out, size - r.length);
    s.copy(out, size * 2 - s.length);
    return out;
}
function joseToDer(sig, alg) {
    const size = alg === 'ES256' ? 32 : alg === 'ES384' ? 48 : 66;
    let r = sig.subarray(0, size);
    let s = sig.subarray(size);
    if (r[0] & 0x80)
        r = Buffer.concat([Buffer.from([0]), r]);
    if (s[0] & 0x80)
        s = Buffer.concat([Buffer.from([0]), s]);
    while (r.length > 1 && r[0] === 0 && !(r[1] & 0x80))
        r = r.subarray(1);
    while (s.length > 1 && s[0] === 0 && !(s[1] & 0x80))
        s = s.subarray(1);
    const total = 4 + r.length + s.length;
    let lenBytes;
    if (total < 128)
        lenBytes = [total];
    else {
        const b = [];
        let v = total;
        while (v > 0) {
            b.unshift(v & 0xff);
            v >>= 8;
        }
        lenBytes = [0x80 | b.length, ...b];
    }
    const der = Buffer.alloc(2 + lenBytes.length + 4 + r.length + s.length);
    let i = 0;
    der[i++] = 0x30;
    for (const lb of lenBytes)
        der[i++] = lb;
    der[i++] = 0x02;
    der[i++] = r.length;
    r.copy(der, i);
    i += r.length;
    der[i++] = 0x02;
    der[i++] = s.length;
    s.copy(der, i);
    i += s.length;
    return der.subarray(0, i);
}
function verifyHmac(secret, data, sig, alg) {
    const expected = signHmac(secret, data, alg);
    return (0, utils_1.safeEqual)(expected, sig);
}
function verifyRsa(publicKey, data, sig, alg) {
    const key = toPublicKey(publicKey);
    const verifier = crypto.createVerify(RSA_ALGS[alg]);
    verifier.update(data);
    verifier.end();
    try {
        return verifier.verify(key, sig);
    }
    catch {
        return false;
    }
}
function verifyEc(publicKey, data, sig, alg) {
    const key = toPublicKey(publicKey);
    const der = joseToDer(sig, alg);
    const verifier = crypto.createVerify(EC_ALGS[alg]);
    verifier.update(data);
    verifier.end();
    try {
        return verifier.verify(key, der);
    }
    catch {
        return false;
    }
}
function verifyEd(publicKey, data, sig) {
    const key = toPublicKey(publicKey);
    try {
        return crypto.verify(null, Buffer.from(data, 'utf8'), key, sig);
    }
    catch {
        return false;
    }
}
function sign(payload, secretOrKey, options = {}) {
    if (payload == null || typeof payload !== 'object' || Array.isArray(payload)) {
        throw new errors_1.AhJwtError(errors_1.Errors.INVALID_PAYLOAD, 'Payload must be a non-array object');
    }
    let chosenAlg = options.algorithm;
    if (!chosenAlg) {
        if (secretOrKey && typeof secretOrKey === 'object' && secretOrKey.type === 'private') {
            const t = secretOrKey.asymmetricKeyType;
            if (t === 'rsa' || t === 'rsa-pss')
                chosenAlg = 'RS256';
            else if (t === 'ec')
                chosenAlg = 'ES256';
            else if (t === 'ed25519' || t === 'ed448')
                chosenAlg = 'EdDSA';
            else
                chosenAlg = 'RS256';
        }
        else {
            chosenAlg = 'HS256';
        }
    }
    validateAlgorithm(chosenAlg);
    const header = { alg: chosenAlg, typ: 'JWT', ...(options.header || {}) };
    if (options.keyid)
        header.kid = options.keyid;
    const now = (0, utils_1.nowSeconds)();
    const claims = { ...payload, ...(options.customClaims || {}) };
    if (options.issuer != null)
        claims.iss = options.issuer;
    if (options.subject != null)
        claims.sub = options.subject;
    if (options.audience != null)
        claims.aud = options.audience;
    if (options.jwtid != null)
        claims.jti = options.jwtid;
    if (options.expiresIn != null) {
        claims.exp = now + (0, utils_1.parseExpiresIn)(options.expiresIn);
    }
    if (options.notBefore != null) {
        claims.nbf = now + (0, utils_1.parseExpiresIn)(options.notBefore);
    }
    if (claims.iat == null)
        claims.iat = now;
    // auto jti
    const autoJwtid = options.autoJwtid !== false;
    if (autoJwtid && claims.jti == null) {
        claims.jti = (0, utils_1.generateJwtId)();
    }
    // lock subject (prv claim)
    if (options.lockSubject) {
        const model = options.subjectModel || 'default';
        claims.prv = (0, utils_1.sha1)(model);
    }
    const headerSeg = encodeSegment(header);
    const payloadSeg = encodeSegment(claims);
    const data = `${headerSeg}.${payloadSeg}`;
    let sigBuf;
    if (isHmac(chosenAlg))
        sigBuf = signHmac(secretOrKey, data, chosenAlg);
    else if (isRsa(chosenAlg))
        sigBuf = signRsa(secretOrKey, data, chosenAlg);
    else if (isEc(chosenAlg))
        sigBuf = signEc(secretOrKey, data, chosenAlg);
    else if (isEd(chosenAlg))
        sigBuf = signEd(secretOrKey, data);
    else
        throw new errors_1.AhJwtError(errors_1.Errors.INVALID_ALGORITHM, 'Unsupported algorithm');
    return `${data}.${(0, utils_1.base64UrlEncode)(sigBuf)}`;
}
function splitToken(token) {
    if (typeof token !== 'string')
        throw new errors_1.AhJwtError(errors_1.Errors.INVALID_TOKEN, 'Token must be a string');
    const parts = token.split('.');
    if (parts.length !== 3)
        throw new errors_1.AhJwtError(errors_1.Errors.INVALID_TOKEN, 'Malformed token');
    const [h, p, s] = parts;
    const header = decodeSegment(h);
    const payload = decodeSegment(p);
    if (!header || typeof header !== 'object' || !header.alg) {
        throw new errors_1.AhJwtError(errors_1.Errors.INVALID_TOKEN, 'Invalid header');
    }
    validateAlgorithm(header.alg);
    if (header.alg === 'none')
        throw new errors_1.AhJwtError(errors_1.Errors.INVALID_ALGORITHM, 'none not allowed');
    return { headerSeg: h, payloadSeg: p, sigSeg: s, header, payload };
}
function decode(token, options = {}) {
    const { header, payload, sigSeg } = splitToken(token);
    if (options.complete) {
        return { header, payload, signature: sigSeg };
    }
    return payload;
}
function verify(token, secretOrKey, options = {}) {
    const { headerSeg, payloadSeg, sigSeg, header, payload } = splitToken(token);
    const alg = header.alg;
    // key resolution for rotation / JWKS
    if (typeof secretOrKey === 'function') {
        secretOrKey = secretOrKey(header.kid);
    }
    if (options.keyResolver) {
        secretOrKey = options.keyResolver(header.kid);
    }
    let detectionKey = secretOrKey;
    if (typeof secretOrKey === 'string' || Buffer.isBuffer(secretOrKey)) {
        const s = String(secretOrKey);
        if (s.includes('KEY')) {
            try {
                detectionKey = crypto.createPublicKey(secretOrKey);
            }
            catch {
                try {
                    detectionKey = crypto.createPublicKey(crypto.createPrivateKey(secretOrKey));
                }
                catch { }
            }
        }
    }
    let allowed = options.algorithms;
    if (!allowed || allowed.length === 0) {
        if (typeof secretOrKey === 'string' || Buffer.isBuffer(secretOrKey)) {
            if (detectionKey && detectionKey.type === 'public') {
                const t = detectionKey.asymmetricKeyType;
                if (t === 'rsa' || t === 'rsa-pss')
                    allowed = ['RS256', 'RS384', 'RS512'];
                else if (t === 'ec')
                    allowed = ['ES256', 'ES384', 'ES512'];
                else if (t === 'ed25519' || t === 'ed448')
                    allowed = ['EdDSA'];
                else
                    allowed = ['HS256', 'HS384', 'HS512'];
            }
            else {
                allowed = ['HS256', 'HS384', 'HS512'];
            }
        }
        else if (detectionKey && detectionKey.type === 'public') {
            const t = detectionKey.asymmetricKeyType;
            if (t === 'rsa' || t === 'rsa-pss')
                allowed = ['RS256', 'RS384', 'RS512'];
            else if (t === 'ec')
                allowed = ['ES256', 'ES384', 'ES512'];
            else if (t === 'ed25519' || t === 'ed448')
                allowed = ['EdDSA'];
            else
                allowed = [alg];
        }
        else {
            allowed = [alg];
        }
    }
    if (!allowed.includes(alg)) {
        throw new errors_1.AhJwtError(errors_1.Errors.INVALID_ALGORITHM, `Algorithm ${alg} not allowed`);
    }
    validateAlgorithm(alg);
    const sig = (0, utils_1.base64UrlDecode)(sigSeg);
    const data = `${headerSeg}.${payloadSeg}`;
    let ok = false;
    if (isHmac(alg))
        ok = verifyHmac(secretOrKey, data, sig, alg);
    else if (isRsa(alg))
        ok = verifyRsa(secretOrKey, data, sig, alg);
    else if (isEc(alg))
        ok = verifyEc(secretOrKey, data, sig, alg);
    else if (isEd(alg))
        ok = verifyEd(secretOrKey, data, sig);
    if (!ok)
        throw new errors_1.AhJwtError(errors_1.Errors.INVALID_SIGNATURE, 'Invalid signature');
    const clock = options.clockTimestamp != null ? options.clockTimestamp : (0, utils_1.nowSeconds)();
    const tol = options.clockTolerance || 0;
    if (!options.ignoreExpiration && payload && typeof payload === 'object' && payload.exp != null) {
        if (typeof payload.exp !== 'number')
            throw new errors_1.AhJwtError(errors_1.Errors.INVALID_CLAIM, 'exp must be number');
        if (clock > payload.exp + tol) {
            throw new errors_1.AhJwtError(errors_1.Errors.TOKEN_EXPIRED, 'Token expired');
        }
    }
    if (!options.ignoreNotBefore && payload && typeof payload === 'object' && payload.nbf != null) {
        if (typeof payload.nbf !== 'number')
            throw new errors_1.AhJwtError(errors_1.Errors.INVALID_CLAIM, 'nbf must be number');
        if (clock < payload.nbf - tol) {
            throw new errors_1.AhJwtError(errors_1.Errors.TOKEN_NOT_BEFORE, 'Token not active yet');
        }
    }
    if (payload && typeof payload === 'object' && payload.iat != null) {
        if (typeof payload.iat !== 'number')
            throw new errors_1.AhJwtError(errors_1.Errors.INVALID_CLAIM, 'iat must be number');
        // iat should not be in the future (with leeway)
        if (!options.ignoreNotBefore && clock + tol < payload.iat) {
            throw new errors_1.AhJwtError(errors_1.Errors.TOKEN_NOT_BEFORE, 'Token issued in the future');
        }
    }
    // issuer
    if (options.issuer != null) {
        const allowedIss = toArray(options.issuer);
        if (!allowedIss.includes(payload.iss)) {
            throw new errors_1.AhJwtError(errors_1.Errors.INVALID_CLAIM, 'Invalid issuer');
        }
    }
    // subject
    if (options.subject != null && payload.sub !== options.subject) {
        throw new errors_1.AhJwtError(errors_1.Errors.INVALID_CLAIM, 'Invalid subject');
    }
    // audience
    if (options.audience != null) {
        const want = toArray(options.audience);
        const got = toArray(payload.aud);
        if (!got || !got.some((a) => want.includes(a))) {
            throw new errors_1.AhJwtError(errors_1.Errors.INVALID_CLAIM, 'Invalid audience');
        }
    }
    // required claims
    const required = options.requiredClaims;
    if (Array.isArray(required)) {
        for (const c of required) {
            if (payload == null || typeof payload !== 'object' || !Object.prototype.hasOwnProperty.call(payload, c) || payload[c] === undefined) {
                throw new errors_1.AhJwtError(errors_1.Errors.INVALID_CLAIM, `Missing required claim: ${c}`);
            }
        }
    }
    // lock subject check
    if (options.subjectModel && payload && typeof payload === 'object' && payload.prv != null) {
        const expected = (0, utils_1.sha1)(options.subjectModel);
        if (payload.prv !== expected) {
            throw new errors_1.AhJwtError(errors_1.Errors.INVALID_CLAIM, 'Subject model mismatch');
        }
    }
    // blacklist check
    const checkBlacklist = options.blacklist !== false && (0, blacklist_1.isBlacklistEnabled)();
    if (checkBlacklist) {
        const key = (0, blacklist_1.blacklistKey)(payload, token);
        const entry = (0, blacklist_1.getDefaultBlacklist)().get(key);
        if (entry) {
            const grace = options.blacklistGracePeriod != null ? options.blacklistGracePeriod : (0, blacklist_1.getDefaultGracePeriod)();
            const now = (0, utils_1.nowSeconds)();
            if (entry.forever) {
                throw new errors_1.AhJwtError(errors_1.Errors.TOKEN_BLACKLISTED, 'Token has been blacklisted');
            }
            if (now - entry.at >= grace) {
                throw new errors_1.AhJwtError(errors_1.Errors.TOKEN_BLACKLISTED, 'Token has been blacklisted');
            }
        }
    }
    if (options.complete) {
        return { header, payload, signature: sigSeg };
    }
    return payload;
}
function refresh(token, secretOrKey, options = {}) {
    const verifyOpts = {
        algorithms: options.algorithms,
        issuer: options.issuer,
        subject: options.subject,
        audience: options.audience,
        clockTolerance: options.clockTolerance,
        ignoreExpiration: options.ignoreExpiration !== false, // default true
        ignoreNotBefore: options.ignoreNotBefore,
        clockTimestamp: options.clockTimestamp,
        blacklist: options.blacklist,
        blacklistGracePeriod: options.blacklistGracePeriod,
        requiredClaims: options.requiredClaims,
    };
    const payload = verify(token, secretOrKey, verifyOpts);
    // refresh ttl window
    const refreshTtl = options.refreshTtl === undefined ? 1209600 : options.refreshTtl; // 14 days default
    if (refreshTtl != null && payload && typeof payload === 'object' && typeof payload.iat === 'number') {
        const now = (0, utils_1.nowSeconds)();
        if (now - payload.iat > refreshTtl) {
            throw new errors_1.AhJwtError(errors_1.Errors.TOKEN_EXPIRED, 'Refresh window expired');
        }
    }
    // blacklist old token
    const blacklistEnabled = options.blacklist !== false && (0, blacklist_1.isBlacklistEnabled)();
    if (blacklistEnabled) {
        const forceForever = options.forceForever === true;
        const key = (0, blacklist_1.blacklistKey)(payload, token);
        (0, blacklist_1.getDefaultBlacklist)().add(key, forceForever, (0, utils_1.nowSeconds)());
    }
    // build new claims
    const resetClaims = options.resetClaims === true;
    const persistent = Array.isArray(options.persistentClaims) ? options.persistentClaims : [];
    const claims = {};
    if (payload && typeof payload === 'object') {
        if (payload.sub != null)
            claims.sub = payload.sub;
        if (!resetClaims) {
            for (const c of persistent) {
                if (payload[c] !== undefined)
                    claims[c] = payload[c];
            }
        }
        if (options.customClaims) {
            Object.assign(claims, options.customClaims);
        }
    }
    const signOpts = { ...options };
    // remove verify-only / refresh-only fields
    delete signOpts.forceForever;
    delete signOpts.resetClaims;
    delete signOpts.persistentClaims;
    delete signOpts.refreshTtl;
    delete signOpts.ignoreExpiration;
    delete signOpts.ignoreNotBefore;
    delete signOpts.clockTimestamp;
    delete signOpts.complete;
    delete signOpts.algorithms;
    delete signOpts.requiredClaims;
    delete signOpts.blacklist;
    delete signOpts.blacklistGracePeriod;
    delete signOpts.subjectModel;
    if (options.slidingTtl != null) {
        signOpts.expiresIn = options.slidingTtl;
    }
    if (signOpts.expiresIn == null) {
        const exp = payload && payload.exp;
        const iat = payload && payload.iat;
        if (typeof exp === 'number' && typeof iat === 'number') {
            const dur = exp - iat;
            if (dur > 0)
                signOpts.expiresIn = dur;
            else
                signOpts.expiresIn = '1h';
        }
        else {
            signOpts.expiresIn = '1h';
        }
    }
    return sign(claims, secretOrKey, signOpts);
}
function invalidate(token, secretOrKey, options = {}) {
    const verifyOpts = {
        algorithms: options.algorithms,
        issuer: options.issuer,
        subject: options.subject,
        audience: options.audience,
        clockTolerance: options.clockTolerance,
        ignoreExpiration: true,
        ignoreNotBefore: true,
        clockTimestamp: options.clockTimestamp,
        blacklist: false, // don't reject already blacklisted? allow
        requiredClaims: options.requiredClaims,
    };
    const payload = verify(token, secretOrKey, verifyOpts);
    const forceForever = options.forceForever === true;
    const key = (0, blacklist_1.blacklistKey)(payload, token);
    (0, blacklist_1.getDefaultBlacklist)().add(key, forceForever, (0, utils_1.nowSeconds)());
    return true;
}
function isBlacklisted(token, secretOrKey, options = {}) {
    let payload;
    try {
        payload = verify(token, secretOrKey, { ...options, ignoreExpiration: true, ignoreNotBefore: true, blacklist: false });
    }
    catch {
        return false;
    }
    const key = (0, blacklist_1.blacklistKey)(payload, token);
    return (0, blacklist_1.getDefaultBlacklist)().has(key, (0, utils_1.nowSeconds)(), options.blacklistGracePeriod != null ? options.blacklistGracePeriod : (0, blacklist_1.getDefaultGracePeriod)());
}
function check(token, secretOrKey, options = {}) {
    try {
        verify(token, secretOrKey, options);
        return true;
    }
    catch {
        return false;
    }
}
function checkOrFail(token, secretOrKey, options = {}) {
    return verify(token, secretOrKey, options);
}
function getClaim(token, claim, secretOrKey, options = {}) {
    const payload = verify(token, secretOrKey, options);
    if (payload && typeof payload === 'object')
        return payload[claim];
    return undefined;
}
// blacklist management helpers
function setBlacklistEnabledExport(enabled) { (0, blacklist_1.setBlacklistEnabled)(enabled); }
// Async wrappers
async function signAsync(payload, secretOrKey, options = {}) {
    return sign(payload, secretOrKey, options);
}
async function verifyAsync(token, secretOrKey, options = {}) {
    const { header } = splitToken(token);
    let resolvedKey = secretOrKey;
    if (typeof secretOrKey === 'function') {
        const r = secretOrKey(header.kid);
        resolvedKey = r && typeof r.then === 'function' ? await r : r;
    }
    const opts = { ...options };
    if (opts.keyResolver) {
        const r = opts.keyResolver(header.kid);
        const k = r && typeof r.then === 'function' ? await r : r;
        delete opts.keyResolver;
        return verify(token, k, opts);
    }
    delete opts.keyResolver;
    return verify(token, resolvedKey, opts);
}
async function decodeAsync(token, options = {}) {
    return decode(token, options);
}
async function refreshAsync(token, secretOrKey, options = {}) {
    return refresh(token, secretOrKey, options);
}
async function invalidateAsync(token, secretOrKey, options = {}) {
    return invalidate(token, secretOrKey, options);
}
