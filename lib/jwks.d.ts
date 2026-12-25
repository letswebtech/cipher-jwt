import * as crypto from 'crypto';
export interface Jwk {
    kty: string;
    kid?: string;
    [key: string]: any;
}
export interface Jwks {
    keys: Jwk[];
}
export declare function fetchJwks(url: string, ttl?: number): Promise<Jwks>;
export declare function clearJwksCache(url?: string): void;
export declare function jwkToKeyObject(jwk: Jwk): crypto.KeyObject;
export declare function getKeyFromJwks(url: string, kid?: string): Promise<crypto.KeyObject>;
