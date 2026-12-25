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
exports.fetchJwks = fetchJwks;
exports.clearJwksCache = clearJwksCache;
exports.jwkToKeyObject = jwkToKeyObject;
exports.getKeyFromJwks = getKeyFromJwks;
const crypto = __importStar(require("crypto"));
const cache = new Map();
const DEFAULT_TTL = 600000; // 10 min
async function fetchJwks(url, ttl = DEFAULT_TTL) {
    const cached = cache.get(url);
    const now = Date.now();
    if (cached && now - cached.at < ttl)
        return cached.jwks;
    const res = await fetch(url);
    if (!res.ok)
        throw new Error(`JWKS fetch failed: ${res.status}`);
    const jwks = await res.json();
    cache.set(url, { jwks, at: now });
    return jwks;
}
function clearJwksCache(url) {
    if (url)
        cache.delete(url);
    else
        cache.clear();
}
function jwkToKeyObject(jwk) {
    return crypto.createPublicKey({ key: jwk, format: 'jwk' });
}
async function getKeyFromJwks(url, kid) {
    const jwks = await fetchJwks(url);
    const jwk = kid ? jwks.keys.find(k => k.kid === kid) : jwks.keys[0];
    if (!jwk)
        throw new Error('Key not found in JWKS');
    return jwkToKeyObject(jwk);
}
