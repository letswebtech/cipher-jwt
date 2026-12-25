export interface BlacklistStore {
    add(key: string, forever?: boolean, at?: number): void;
    has(key: string, now?: number, grace?: number): boolean;
    get(key: string): BlacklistEntry | undefined;
    remove(key: string): void;
    clear(): void;
    size(): number;
}
export interface BlacklistEntry {
    at: number;
    forever: boolean;
}
export declare class MemoryBlacklist implements BlacklistStore {
    private gracePeriod;
    private store;
    constructor(gracePeriod?: number);
    add(key: string, forever?: boolean, at?: number): void;
    has(key: string, now?: number, grace?: number): boolean;
    get(key: string): BlacklistEntry | undefined;
    remove(key: string): void;
    clear(): void;
    size(): number;
}
export declare function getDefaultBlacklist(): MemoryBlacklist;
export declare function setDefaultBlacklist(store: MemoryBlacklist): void;
export declare function isBlacklistEnabled(): boolean;
export declare function setBlacklistEnabled(enabled: boolean): void;
export declare function getDefaultGracePeriod(): number;
export declare function setDefaultGracePeriod(seconds: number): void;
export declare function blacklistKey(payload: any, token: string): string;
