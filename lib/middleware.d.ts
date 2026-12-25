export interface JwtMiddlewareOptions {
    secret?: any;
    keyResolver?: (kid?: string) => any;
    algorithms?: string[];
    [key: string]: any;
}
export declare function expressJwt(options?: JwtMiddlewareOptions): (req: any, res: any, next: any) => Promise<void>;
