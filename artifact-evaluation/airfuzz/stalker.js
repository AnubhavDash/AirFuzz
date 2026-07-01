/* ============================================================================
 * Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
 *          AirDrop and Android Quick Share Proximity Transfer Protocols
 * Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
 * Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
 * ============================================================================
 */
/**
 * AirFuzz Coverage Collector for macOS sharingd
 * Frida 17 QJS-compatible (no ObjC bridge, no CModule).
 *
 * APPROACH: Stalker compile-time basic-block coverage within sharingd
 * + Sharing framework, supplemented by Interceptor hooks on sharingd's
 * imported functions.
 *
 *   Stalker:  Follows ALL threads with continuous polling for new GCD
 *     workers (sharingd spawns threads per-request). The transform
 *     callback fires once per basic block at JIT compile time. Only
 *     blocks within sharingd + Sharing are recorded. putCallout is
 *     broken on ARM64 QJS — transform is 100% reliable.
 *
 *   Import hooks: Interceptor.attach on sharingd's GOT stubs catches
 *     first-time calls to external functions (lazy-binding events).
 *     Supplements Stalker with cross-module coverage signal.
 *
 * After warmup (~3s), overhead is near-zero: blocks are JIT-cached,
 * only genuinely NEW code paths trigger new edge compilations.
 * Speed: ~100 exec/s post-warmup.
 *
 * Bitmap: 65536 bytes, Uint8Array. Cleared each coverage cycle.
 */
'use strict';

var MAP_SIZE = 65536;
var bitmap = new Uint8Array(MAP_SIZE);
var isTracing = false;

/* ── Stalker state ──────────────────────────────────────────── */
var followed = [];
var knownTids = {};
var pollId = null;

/* ── Import hooks ───────────────────────────────────────────── */
var hooked = [];

/* ── Hashing ────────────────────────────────────────────────── */
function hA(v) { return ((v & 0xFFFF) ^ ((v >>> 16) & 0xFFFF)) % MAP_SIZE; }
function hS(s) {
    var h = 5381;
    for (var i = 0; i < s.length; i++)
        h = ((h << 5) + h + s.charCodeAt(i)) & 0xFFFF;
    return h % MAP_SIZE;
}

/* ── Module setup ───────────────────────────────────────────── */
var mod = Process.findModuleByName('sharingd');
var modBase = mod.base;
var modEnd = mod.base.add(mod.size);

var sharing = Process.findModuleByName('Sharing');
var sBase = sharing ? sharing.base : ptr(0);
var sEnd = sharing ? sharing.base.add(sharing.size) : ptr(0);

/* ── Stalker transform (compile-time coverage) ──────────────── */
function xform(iter) {
    var inst = iter.next();
    if (isTracing) {
        var addr = inst.address;
        /* Record coverage only for sharingd + Sharing blocks */
        if ((addr.compare(modBase) >= 0 && addr.compare(modEnd) < 0) ||
            (addr.compare(sBase) >= 0 && addr.compare(sEnd) < 0)) {
            var off = addr.sub(modBase).toUInt32();
            var h = hA(off);
            bitmap[h] = (bitmap[h] + 1) & 0xFF;
        }
    }
    do { iter.keep(); } while (iter.next() !== null);
}

function stalkTid(tid) {
    if (knownTids[tid]) return false;
    knownTids[tid] = true;
    try {
        Stalker.follow(tid, { transform: xform });
        followed.push(tid);
        return true;
    } catch (e) { return false; }
}

function stalkAll() {
    var ts = Process.enumerateThreads();
    var n = 0;
    for (var i = 0; i < ts.length; i++)
        if (stalkTid(ts[i].id)) n++;
    return n;
}

/* ── Import stub hooks ──────────────────────────────────────── */
/*
 * sharingd is stripped (0 internal function symbols). Its 12K+ imports
 * go through GOT stubs that fire once (lazy binding). By hooking stubs,
 * we detect first-time activation of external function calls — different
 * code paths invoke different import sets.
 *
 * Skip ultra-hot runtime functions that add noise not signal.
 */
var SKIP_HOT = {
    'objc_msgSend':1, 'objc_msgSendSuper2':1,
    'objc_retain':1, 'objc_release':1, 'objc_autoreleaseReturnValue':1,
    'objc_retainAutoreleasedReturnValue':1, 'objc_autorelease':1,
    'objc_storeStrong':1, 'objc_alloc_init':1, 'objc_alloc':1,
    'objc_opt_class':1, 'objc_opt_isKindOfClass':1,
    'objc_opt_new':1, 'objc_opt_self':1, 'objc_retainAutorelease':1,
    'objc_retainBlock':1, 'objc_getProperty':1, 'objc_setProperty':1,
    'swift_retain':1, 'swift_release':1,
    'swift_bridgeObjectRetain':1, 'swift_bridgeObjectRelease':1,
    '_Block_copy':1, '_Block_release':1,
    'objc_destroyWeak':1, 'objc_loadWeakRetained':1,
    'objc_initWeak':1, 'objc_storeWeak':1,
    'swift_unknownObjectRetain':1, 'swift_unknownObjectRelease':1,
};

function hookImportStubs() {
    var imports = mod.enumerateImports();
    var count = 0;
    for (var i = 0; i < imports.length; i++) {
        var imp = imports[i];
        if (imp.type !== 'function') continue;
        if (SKIP_HOT[imp.name]) continue;
        if (!imp.address || imp.address.isNull()) continue;

        var tag = (imp.module || '?') + ':' + imp.name;
        var loc = hS(tag);
        try {
            Interceptor.attach(imp.address, {
                onEnter: (function(l) {
                    return function() { if (isTracing) bitmap[l] = (bitmap[l] + 1) & 0xFF; };
                })(loc)
            });
            hooked.push(tag);
            count++;
        } catch (e) { /* skip */ }
    }
    return count;
}

/* ── Initialization ─────────────────────────────────────────── */
var importCount = hookImportStubs();

send({
    type: 'init',
    hooks: hooked.length,
    imports: importCount,
    module: { name: mod.name, size: mod.size },
    sharing: sharing ? { name: sharing.name, size: sharing.size } : null
});

/* ── RPC Exports ────────────────────────────────────────────── */
rpc.exports = {
    /**
     * Start coverage collection.
     * Clears bitmap, enables tracing, follows all threads,
     * starts 100ms poll for new GCD workers.
     */
    startCoverage: function(useStalker) {
        bitmap.fill(0);
        isTracing = true;
        var newT = 0;
        if (useStalker !== false) {
            newT = stalkAll();
            if (!pollId) {
                pollId = setInterval(function() {
                    if (isTracing) stalkAll();
                }, 100);
            }
        }
        return {
            ok: true,
            hooks: hooked.length,
            stalkerThreads: followed.length,
            newThreads: newT
        };
    },

    /**
     * Stop coverage and return bitmap snapshot.
     * Poll timer stays alive — threads persist across cycles.
     */
    stopCoverage: function() {
        isTracing = false;
        Stalker.flush();
        var copy = new Uint8Array(MAP_SIZE);
        for (var i = 0; i < MAP_SIZE; i++) copy[i] = bitmap[i];
        return copy.buffer;
    },

    resetCoverage: function() { bitmap.fill(0); },

    teardown: function() {
        isTracing = false;
        if (pollId) { clearInterval(pollId); pollId = null; }
        Stalker.flush();
        for (var i = 0; i < followed.length; i++)
            try { Stalker.unfollow(followed[i]); } catch (e) {}
        followed = [];
        knownTids = {};
    },

    getBitmap: function() {
        Stalker.flush();
        return bitmap.buffer.slice(0);
    },

    getModuleMap: function() {
        return {
            main: { name: mod.name, base: mod.base.toString(), size: mod.size },
            sharing: sharing ? { name: sharing.name, base: sharing.base.toString(), size: sharing.size } : null
        };
    },

    getThreads: function() {
        return Process.enumerateThreads().map(function(t) {
            return { id: t.id, state: t.state, stalked: !!knownTids[t.id] };
        });
    },

    ping: function() {
        return {
            pid: Process.id,
            arch: Process.arch,
            module: { name: mod.name, size: mod.size },
            threads: Process.enumerateThreads().length,
            tracing: isTracing,
            hooks: hooked.length,
            stalkedThreads: followed.length
        };
    },

    getCoverageStats: function() {
        Stalker.flush();
        var e = 0, th = 0, mh = 0;
        for (var i = 0; i < MAP_SIZE; i++) {
            if (bitmap[i] > 0) { e++; th += bitmap[i]; if (bitmap[i] > mh) mh = bitmap[i]; }
        }
        return { edges: e, totalHits: th, maxHits: mh, mapSize: MAP_SIZE, hooks: hooked.length };
    },

    getHookedMethods: function() { return hooked; }
};
