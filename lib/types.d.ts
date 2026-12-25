export type Algorithm = 'HS256' | 'HS384' | 'HS512' | 'RS256' | 'RS384' | 'RS512' | 'ES256' | 'ES384' | 'ES512' | 'EdDSA';
export interface JwtHeader {
    alg: string;
    typ?: string;
    [key: string]: any;
}
export interface SignOptions {
    algorithm?: Algorithm;
    expiresIn?: string | number;
    notBefore?: string | number;
    issuer?: string;
    subject?: string;
    audience?: string | string[];
    jwtid?: string;
    header?: Record<string, any>;
    keyid?: string;
    lockSubject?: boolean;
    subjectModel?: string;
    autoJwtid?: boolean;
    customClaims?: Record<string, any>;
}
export interface VerifyOptions {
    algorithms?: string[];
    issuer?: string | string[];
    subject?: string;
    audience?: string | string[];
    clockTolerance?: number;
    ignoreExpiration?: boolean;
    ignoreNotBefore?: boolean;
    clockTimestamp?: number;
    complete?: boolean;
    requiredClaims?: string[];
    blacklist?: boolean;
    blacklistGracePeriod?: number;
    subjectModel?: string;
    keyResolver?: (kid?: string) => any;
    sliding?: boolean;
    slidingTtl?: string | number;
}
export interface DecodeOptions {
    complete?: boolean;
}
export interface RefreshOptions extends Omit<SignOptions, 'issuer' | 'subject' | 'audience'>, Omit<VerifyOptions, 'issuer' | 'subject' | 'audience'> {
    issuer?: string | string[];
    subject?: string;
    audience?: string | string[];
    forceForever?: boolean;
    resetClaims?: boolean;
    persistentClaims?: string[];
    refreshTtl?: number | null;
    customClaims?: Record<string, any>;
}
export interface InvalidateOptions extends VerifyOptions {
    forceForever?: boolean;
}
export interface CompleteToken {
    header: JwtHeader;
    payload: any;
    signature: string;
}
