/* ============================================================================
 * Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
 *          AirDrop and Android Quick Share Proximity Transfer Protocols
 * Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
 * Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
 * ============================================================================
 */
/**
 * AirFuzz — In-Process Handler Injection + Edge Coverage
 *
 * This script combines two capabilities:
 *   1. C-only Interceptor hooks for AFL-style edge coverage (from v2)
 *   2. ObjC-based RPC methods to call sharingd's handlers DIRECTLY,
 *      bypassing TLS/TCP/AWDL entirely for 10-50x speed improvement
 *
 * Architecture:
 *   Coverage: C import hooks (Interceptor on GOT stubs) — same as v2
 *   Injection: ObjC.classes.SDAirDropConnection methods called via RPC
 *
 * Why this is safe on ARM64e:
 *   - We CALL ObjC methods (Frida handles PAC signing for msgSend)
 *   - We DON'T hook ObjC methods (that's what causes ARM64e crashes)
 *   - C-only Interceptor hooks remain on safe GOT import stubs
 *   - All ObjC calls are dispatched to the main thread via dispatch_sync
 *
 * Speed gain:
 *   Network path: TLS handshake(~50ms) + send + recv_timeout(100ms) = ~200ms/exec
 *   In-process:   Frida RPC(~5ms) + handler execution(~2ms) = ~10ms/exec
 *   Expected: 3-5/s → 50-100/s for Discover/Ask
 */
'use strict';

/* ══════════════════════════════════════════════════════════════
 *  PART 1: Coverage (identical to stalker_targeted_v2.js)
 * ══════════════════════════════════════════════════════════════ */

var MAP_SIZE = 65536;
var bitmap = new Uint8Array(MAP_SIZE);
var isTracing = false;
var hooked = [];
var prevLocation = 0;
var MAX_HOOKS = 150;

function hashLoc(name) {
    var h = 5381;
    for (var i = 0; i < name.length; i++) {
        h = ((h << 5) + h + name.charCodeAt(i)) & 0xFFFF;
    }
    return h;
}

var _fallbackCounter = 0;
function randLoc() {
    _fallbackCounter++;
    return (_fallbackCounter * 2654435761) & 0xFFFF;
}

var mod = Process.findModuleByName('sharingd');
var sharing = Process.findModuleByName('Sharing');

var BLOCKED_MODULES = [
    'Network', 'libnetwork.dylib', 'libdispatch.dylib',
    'libsystem_pthread.dylib', 'libswift_Concurrency.dylib',
    'libobjc.A.dylib', 'libswiftCore.dylib', 'libswiftFoundation.dylib',
    'libswiftDispatch.dylib', 'libsystem_kernel.dylib',
    'libsystem_c.dylib', 'libsystem_malloc.dylib',
    'libsystem_blocks.dylib', 'libSystem.B.dylib',
];

var SAFE_MODULES = [
    'CFNetwork', 'CoreFoundation', 'Security', 'Bom',
    'libz', 'CoreUtils', 'CoreServices', 'AppleKeyStore',
    'ImageIO', 'CoreGraphics', 'CryptoKit', 'ProtocolBuffer',
];

function isSwiftMangled(name) {
    if (name.indexOf('$s') !== -1) return true;
    if (name.indexOf('swift_') === 0) return true;
    return false;
}

function isBlockedModule(modulePath) {
    for (var i = 0; i < BLOCKED_MODULES.length; i++) {
        if (modulePath.indexOf(BLOCKED_MODULES[i]) !== -1) return true;
    }
    return false;
}

function modulePriority(modulePath) {
    for (var i = 0; i < SAFE_MODULES.length; i++) {
        if (modulePath && modulePath.indexOf(SAFE_MODULES[i]) !== -1) {
            return i;
        }
    }
    return 999;
}

function installHooks() {
    if (!mod) {
        send({type: 'error', msg: 'sharingd module not found'});
        return {hooked: 0, skipped: 0, cap: MAX_HOOKS};
    }

    var imports = mod.enumerateImports();
    var candidates = [];
    var skippedSwift = 0;
    var skippedBlocked = 0;

    for (var i = 0; i < imports.length; i++) {
        var imp = imports[i];
        if (imp.type !== 'function') continue;
        if (!imp.name || !imp.address || imp.address.isNull()) continue;
        if (isSwiftMangled(imp.name)) { skippedSwift++; continue; }
        var modPath = imp.module || '';
        if (isBlockedModule(modPath)) { skippedBlocked++; continue; }
        var prio = modulePriority(modPath);
        if (prio >= 999) continue;
        candidates.push({
            name: imp.name, address: imp.address,
            module: modPath, priority: prio
        });
    }

    candidates.sort(function(a, b) { return a.priority - b.priority; });

    var seenAddrs = {};
    var unique = [];
    for (var i = 0; i < candidates.length; i++) {
        var addrStr = candidates[i].address.toString();
        if (!seenAddrs[addrStr]) {
            seenAddrs[addrStr] = true;
            unique.push(candidates[i]);
        }
    }

    var count = 0;
    var hookErrors = 0;
    var byModule = {};

    for (var i = 0; i < unique.length && count < MAX_HOOKS; i++) {
        var cand = unique[i];
        var loc = hashLoc(cand.name);

        try {
            Interceptor.attach(cand.address, {
                onEnter: (function(curLoc) {
                    return function() {
                        if (isTracing) {
                            var edge = prevLocation ^ curLoc;
                            bitmap[edge % MAP_SIZE] = (bitmap[edge % MAP_SIZE] + 1) & 0xFF;
                            prevLocation = curLoc >>> 1;
                        }
                    };
                })(loc)
            });
            hooked.push(cand.name);
            count++;

            var shortMod = 'unknown';
            for (var j = 0; j < SAFE_MODULES.length; j++) {
                if (cand.module.indexOf(SAFE_MODULES[j]) !== -1) {
                    shortMod = SAFE_MODULES[j]; break;
                }
            }
            byModule[shortMod] = (byModule[shortMod] || 0) + 1;
        } catch (e) {
            hookErrors++;
        }
    }

    return {
        hooked: count, hookErrors: hookErrors,
        skippedSwift: skippedSwift, skippedBlocked: skippedBlocked,
        candidates: unique.length, byModule: byModule, cap: MAX_HOOKS
    };
}

var hookResult = installHooks();

/* ══════════════════════════════════════════════════════════════
 *  PART 2: In-Process Handler Injection via raw ObjC C runtime
 * ══════════════════════════════════════════════════════════════ */

/*
 * On ARM64e, V8 runtime crashes. QJS doesn't have ObjC.classes.
 * But we CAN call ObjC runtime C functions via NativeFunction:
 *   - objc_getClass(name) → Class
 *   - sel_registerName(name) → SEL
 *   - objc_msgSend(obj, sel, ...) → result
 *   - class_getInstanceVariable(cls, name) → Ivar
 *   - ivar_getOffset(ivar) → int
 *
 * This lets us call ObjC methods from QJS without the ObjC bridge.
 * Safe on ARM64e because we're CALLING methods (Frida handles PAC).
 */

var inprocessAvailable = false;
var cachedConnection = null;
var connectionClass = null;

/* ObjC runtime C functions */
var _objc_getClass = null;
var _sel_registerName = null;
var _objc_msgSend = null;
var _class_getInstanceVariable = null;
var _ivar_getOffset = null;
var _object_getIvar = null;
var _object_setIvar = null;

/* Cached selectors */
var _sel_parseDiscoverRequest = null;
var _sel_handleDiscoverRequest = null;
var _sel_parseAskRequest = null;
var _sel_handleAskRequest = null;
var _sel_alloc = null;
var _sel_initWithBytes_length_ = null;
var _sel_release = null;
var _bodyDataOffset = -1;

/* Track the last connection object we see in didReceiveRequest: */
var _lastConnectionPtr = null;

/*
 * QJS doesn't have Module.findExportByName as a global.
 * Use Process.findModuleByName + enumerateExports instead.
 */
function findExport(moduleName, exportName) {
    var mod_ = Process.findModuleByName(moduleName);
    if (!mod_) return null;
    var exports = mod_.enumerateExports();
    for (var i = 0; i < exports.length; i++) {
        if (exports[i].name === exportName) return exports[i].address;
    }
    return null;
}

try {
    _objc_getClass = new NativeFunction(
        findExport('libobjc.A.dylib', 'objc_getClass'),
        'pointer', ['pointer']
    );
    _sel_registerName = new NativeFunction(
        findExport('libobjc.A.dylib', 'sel_registerName'),
        'pointer', ['pointer']
    );
    _objc_msgSend = new NativeFunction(
        findExport('libobjc.A.dylib', 'objc_msgSend'),
        'pointer', ['pointer', 'pointer']
    );
    _class_getInstanceVariable = new NativeFunction(
        findExport('libobjc.A.dylib', 'class_getInstanceVariable'),
        'pointer', ['pointer', 'pointer']
    );
    _ivar_getOffset = new NativeFunction(
        findExport('libobjc.A.dylib', 'ivar_getOffset'),
        'long', ['pointer']
    );
    _object_getIvar = new NativeFunction(
        findExport('libobjc.A.dylib', 'object_getIvar'),
        'pointer', ['pointer', 'pointer']
    );
    _object_setIvar = new NativeFunction(
        findExport('libobjc.A.dylib', 'object_setIvar'),
        'void', ['pointer', 'pointer', 'pointer']
    );

    /* Get SDAirDropConnection class */
    var clsName = Memory.allocUtf8String('SDAirDropConnection');
    connectionClass = _objc_getClass(clsName);

    if (!connectionClass.isNull()) {
        /* Cache selectors */
        _sel_parseDiscoverRequest = _sel_registerName(Memory.allocUtf8String('parseDiscoverRequest'));
        _sel_handleDiscoverRequest = _sel_registerName(Memory.allocUtf8String('handleDiscoverRequest'));
        _sel_parseAskRequest = _sel_registerName(Memory.allocUtf8String('parseAskRequest'));
        _sel_handleAskRequest = _sel_registerName(Memory.allocUtf8String('handleAskRequest'));
        _sel_alloc = _sel_registerName(Memory.allocUtf8String('alloc'));
        _sel_initWithBytes_length_ = _sel_registerName(Memory.allocUtf8String('initWithBytes:length:'));
        _sel_release = _sel_registerName(Memory.allocUtf8String('release'));

        /* Find bodyData ivar offset dynamically */
        var names = ['_bodyData', 'bodyData', '_requestBodyData'];
        for (var ni = 0; ni < names.length; ni++) {
            var ivarNameStr = Memory.allocUtf8String(names[ni]);
            var ivar = _class_getInstanceVariable(connectionClass, ivarNameStr);
            if (!ivar.isNull()) {
                _bodyDataOffset = _ivar_getOffset(ivar);
                break;
            }
        }

        /*
         * Hook didReceiveRequest: to capture connection object pointer.
         * This fires on every real HTTP request. We save the `self` arg.
         * We only hook this once for capturing — not for coverage.
         */
        var didReceiveSel = _sel_registerName(Memory.allocUtf8String('didReceiveRequest:'));

        /* Find the method implementation via class_getMethodImplementation */
        var _class_getMethodImpl = new NativeFunction(
            findExport('libobjc.A.dylib', 'class_getMethodImplementation'),
            'pointer', ['pointer', 'pointer']
        );
        var didReceiveImpl = _class_getMethodImpl(connectionClass, didReceiveSel);

        if (!didReceiveImpl.isNull()) {
            try {
                Interceptor.attach(didReceiveImpl, {
                    onEnter: function(args) {
                        /* args[0] = self (SDAirDropConnection*), args[1] = _cmd */
                        _lastConnectionPtr = args[0];
                    }
                });
            } catch (e) {
                /* Hook failed — will need to get connection another way */
            }
        }

        inprocessAvailable = true;
    }
} catch (e) {
    /* ObjC runtime setup failed */
    send({type: 'error', msg: 'ObjC C runtime init failed: ' + e.message});
}

/*
 * Create NSData from raw bytes using C runtime calls.
 * NSData* data = [[NSData alloc] initWithBytes:ptr length:len]
 */
function createNSData(bytes) {
    if (!inprocessAvailable) return null;

    var NSDataClass = _objc_getClass(Memory.allocUtf8String('NSData'));
    if (NSDataClass.isNull()) return null;

    /* Write bytes to a buffer */
    var buf = Memory.alloc(bytes.length);
    for (var i = 0; i < bytes.length; i++) {
        buf.add(i).writeU8(bytes[i]);
    }

    /* [NSData alloc] */
    var allocated = _objc_msgSend(NSDataClass, _sel_alloc);

    /* [allocated initWithBytes:buf length:bytes.length] */
    var _msgSend3 = new NativeFunction(
        findExport('libobjc.A.dylib', 'objc_msgSend'),
        'pointer', ['pointer', 'pointer', 'pointer', 'long']
    );
    var nsdata = _msgSend3(allocated, _sel_initWithBytes_length_, buf, bytes.length);
    return nsdata;
}

/*
 * Set bodyData on a connection object at the known ivar offset.
 */
function setBodyData(connPtr, nsdataPtr) {
    if (_bodyDataOffset >= 0) {
        /* Direct ivar offset write */
        connPtr.add(_bodyDataOffset).writePointer(nsdataPtr);
        return true;
    }
    return false;
}

function getBodyData(connPtr) {
    if (_bodyDataOffset >= 0) {
        return connPtr.add(_bodyDataOffset).readPointer();
    }
    return ptr(0);
}

/*
 * Core in-process injection for Discover.
 * bodyBytes: Uint8Array of binary plist data
 */
function injectDiscover(bodyBytesArr) {
    if (!inprocessAvailable || !_lastConnectionPtr) {
        return {ok: false, error: 'no_connection'};
    }

    try {
        var connPtr = _lastConnectionPtr;

        /* Create NSData from body bytes */
        var nsdata = createNSData(bodyBytesArr);
        if (!nsdata || nsdata.isNull()) {
            return {ok: false, error: 'failed_create_nsdata'};
        }

        /* Save original bodyData */
        var origBody = getBodyData(connPtr);

        /* Set our payload */
        if (!setBodyData(connPtr, nsdata)) {
            return {ok: false, error: 'cannot_set_body'};
        }

        /* Call parseDiscoverRequest (self, _cmd) */
        _objc_msgSend(connPtr, _sel_parseDiscoverRequest);

        /* Call handleDiscoverRequest */
        _objc_msgSend(connPtr, _sel_handleDiscoverRequest);

        /* Restore original body */
        if (!origBody.isNull()) {
            setBodyData(connPtr, origBody);
        }

        return {ok: true, endpoint: 'Discover'};
    } catch (e) {
        return {ok: false, error: e.message};
    }
}

function injectAsk(bodyBytesArr) {
    if (!inprocessAvailable || !_lastConnectionPtr) {
        return {ok: false, error: 'no_connection'};
    }

    try {
        var connPtr = _lastConnectionPtr;
        var nsdata = createNSData(bodyBytesArr);
        if (!nsdata || nsdata.isNull()) {
            return {ok: false, error: 'failed_create_nsdata'};
        }

        var origBody = getBodyData(connPtr);
        if (!setBodyData(connPtr, nsdata)) {
            return {ok: false, error: 'cannot_set_body'};
        }

        _objc_msgSend(connPtr, _sel_parseAskRequest);
        _objc_msgSend(connPtr, _sel_handleAskRequest);

        if (!origBody.isNull()) {
            setBodyData(connPtr, origBody);
        }

        return {ok: true, endpoint: 'Ask'};
    } catch (e) {
        return {ok: false, error: e.message};
    }
}

/*
 * Upload needs streaming, so we fall back to network.
 */
function injectUpload(bodyBytesArr) {
    return {ok: false, error: 'use_network_for_upload'};
}

/*
 * Check if we have a captured connection.
 */
function ensureConnection() {
    if (_lastConnectionPtr !== null) {
        return {ok: true, hasConnection: true};
    }
    return {ok: false, hasConnection: false, hint: 'send_network_request'};
}

/* ══════════════════════════════════════════════════════════════
 *  PART 3: Init + RPC Exports
 * ══════════════════════════════════════════════════════════════ */

send({
    type: 'init',
    hooks: hooked.length,
    hookResult: hookResult,
    module: mod ? { name: mod.name, size: mod.size } : null,
    sharing: sharing ? { name: sharing.name, size: sharing.size } : null,
    inprocessAvailable: inprocessAvailable,
});

rpc.exports = {
    /* ── Coverage API (same as v2) ── */
    startCoverage: function(useStalker) {
        bitmap.fill(0);
        prevLocation = 0;
        isTracing = true;
        return { ok: true, hooks: hooked.length };
    },

    stopCoverage: function() {
        isTracing = false;
        var copy = new Uint8Array(MAP_SIZE);
        for (var i = 0; i < MAP_SIZE; i++) copy[i] = bitmap[i];
        return copy.buffer;
    },

    resetCoverage: function() {
        bitmap.fill(0);
        prevLocation = 0;
    },

    teardown: function() {
        isTracing = false;
    },

    getBitmap: function() {
        return bitmap.buffer.slice(0);
    },

    getModuleMap: function() {
        return {
            main: mod ? { name: mod.name, base: mod.base.toString(), size: mod.size } : null,
            sharing: sharing ? { name: sharing.name, base: sharing.base.toString(), size: sharing.size } : null
        };
    },

    ping: function() {
        return {
            pid: Process.id,
            arch: Process.arch,
            module: mod ? { name: mod.name, size: mod.size } : null,
            threads: Process.enumerateThreads().length,
            hooks: hooked.length,
            hookResult: hookResult,
            isTracing: isTracing,
            inprocessAvailable: inprocessAvailable,
            hasConnection: _lastConnectionPtr !== null,
            bodyDataOffset: _bodyDataOffset,
        };
    },

    getCoverageStats: function() {
        var edges = 0, totalHits = 0;
        for (var i = 0; i < MAP_SIZE; i++) {
            if (bitmap[i] > 0) { edges++; totalHits += bitmap[i]; }
        }
        return {
            edges: edges, totalHits: totalHits,
            hooks: hooked.length, hookResult: hookResult,
            isTracing: isTracing, inprocessAvailable: inprocessAvailable,
        };
    },

    get_coverage_stats: function() {
        return this.getCoverageStats();
    },

    getThreads: function() {
        return Process.enumerateThreads().map(function(t) {
            return { id: t.id, state: t.state };
        });
    },

    /* ── In-Process Injection API ── */

    ensureConnection: function() {
        return ensureConnection();
    },

    injectDiscover: function(bodyBase64) {
        return injectDiscover(bodyBase64);
    },

    injectAsk: function(bodyBase64) {
        return injectAsk(bodyBase64);
    },

    injectUpload: function(bodyBase64) {
        return injectUpload(bodyBase64);
    },
};
