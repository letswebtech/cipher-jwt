import * as crypto from 'crypto';

export interface Jwk { kty: string; kid?: string; [key: string]: any; }
export interface Jwks { keys: Jwk[]; }

const cache = new Map<string, { jwks: Jwks; at: number }>();
const DEFAULT_TTL = 600000; // 10 min

export async function fetchJwks(url: string, ttl: number = DEFAULT_TTL): Promise<Jwks> {
  const cached = cache.get(url);
  const now = Date.now();
  if (cached && now - cached.at < ttl) return cached.jwks;
  const res = await fetch(url);
  if (!res.ok) throw new Error(`JWKS fetch failed: ${res.status}`);
  const jwks = await res.json() as Jwks;
  cache.set(url, { jwks, at: now });
  return jwks;
}

export function clearJwksCache(url?: string): void {
  if (url) cache.delete(url); else cache.clear();
}

export function jwkToKeyObject(jwk: Jwk): crypto.KeyObject {
  return crypto.createPublicKey({ key: jwk as any, format: 'jwk' });
}

export async function getKeyFromJwks(url: string, kid?: string): Promise<crypto.KeyObject> {
  const jwks = await fetchJwks(url);
  const jwk = kid ? jwks.keys.find(k => k.kid === kid) : jwks.keys[0];
  if (!jwk) throw new Error('Key not found in JWKS');
  return jwkToKeyObject(jwk);
}