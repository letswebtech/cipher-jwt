"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.MemoryBlacklist = void 0;
exports.getDefaultBlacklist = getDefaultBlacklist;
exports.setDefaultBlacklist = setDefaultBlacklist;
exports.isBlacklistEnabled = isBlacklistEnabled;
exports.setBlacklistEnabled = setBlacklistEnabled;
exports.getDefaultGracePeriod = getDefaultGracePeriod;
exports.setDefaultGracePeriod = setDefaultGracePeriod;
exports.blacklistKey = blacklistKey;
class MemoryBlacklist {
    constructor(gracePeriod = 0) {
        this.gracePeriod = gracePeriod;
        this.store = new Map();
    }
    add(key, forever = false, at = Math.floor(Date.now() / 1000)) {
        this.store.set(key, { at, forever });
    }
    has(key, now = Math.floor(Date.now() / 1000), grace = this.gracePeriod) {
        const entry = this.store.get(key);
        if (!entry)
            return false;
        if (entry.forever)
            return true;
        // grace period: token still works for `grace` seconds after blacklisting
        if (now - entry.at < grace)
            return false;
        return true;
    }
    get(key) {
        return this.store.get(key);
    }
    remove(key) {
        this.store.delete(key);
    }
    clear() {
        this.store.clear();
    }
    size() {
        return this.store.size;
    }
}
exports.MemoryBlacklist = MemoryBlacklist;
// Default shared store used by the library
let defaultStore = new MemoryBlacklist(0);
let blacklistEnabled = true;
let defaultGracePeriod = 0;
function getDefaultBlacklist() { return defaultStore; }
function setDefaultBlacklist(store) { defaultStore = store; }
function isBlacklistEnabled() { return blacklistEnabled; }
function setBlacklistEnabled(enabled) { blacklistEnabled = enabled; }
function getDefaultGracePeriod() { return defaultGracePeriod; }
function setDefaultGracePeriod(seconds) { defaultGracePeriod = seconds; }
function blacklistKey(payload, token) {
    if (payload && typeof payload === 'object' && payload.jti != null) {
        return `jti:${String(payload.jti)}`;
    }
    return `tok:${token}`;
}
