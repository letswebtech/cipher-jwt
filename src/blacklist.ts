export interface BlacklistStore {
  add(key: string, forever?: boolean, at?: number): void;
  has(key: string, now?: number, grace?: number): boolean;
  get(key: string): BlacklistEntry | undefined;
  remove(key: string): void;
  clear(): void;
  size(): number;
}

export interface BlacklistEntry {
  at: number;       // epoch seconds when blacklisted
  forever: boolean;
}

export class MemoryBlacklist implements BlacklistStore {
  private store = new Map<string, BlacklistEntry>();

  constructor(private gracePeriod: number = 0) {}

  add(key: string, forever: boolean = false, at: number = Math.floor(Date.now() / 1000)): void {
    this.store.set(key, { at, forever });
  }

  has(key: string, now: number = Math.floor(Date.now() / 1000), grace: number = this.gracePeriod): boolean {
    const entry = this.store.get(key);
    if (!entry) return false;
    if (entry.forever) return true;
    // grace period: token still works for `grace` seconds after blacklisting
    if (now - entry.at < grace) return false;
    return true;
  }

  get(key: string): BlacklistEntry | undefined {
    return this.store.get(key);
  }

  remove(key: string): void {
    this.store.delete(key);
  }

  clear(): void {
    this.store.clear();
  }

  size(): number {
    return this.store.size;
  }
}

// Default shared store used by the library
let defaultStore = new MemoryBlacklist(0);
let blacklistEnabled = true;
let defaultGracePeriod = 0;

export function getDefaultBlacklist(): MemoryBlacklist { return defaultStore; }
export function setDefaultBlacklist(store: MemoryBlacklist): void { defaultStore = store; }
export function isBlacklistEnabled(): boolean { return blacklistEnabled; }
export function setBlacklistEnabled(enabled: boolean): void { blacklistEnabled = enabled; }
export function getDefaultGracePeriod(): number { return defaultGracePeriod; }
export function setDefaultGracePeriod(seconds: number): void { defaultGracePeriod = seconds; }

export function blacklistKey(payload: any, token: string): string {
  if (payload && typeof payload === 'object' && payload.jti != null) {
    return `jti:${String(payload.jti)}`;
  }
  return `tok:${token}`;
}