/**
 * Deep Strike — Frida Coverage Instrumentation for sharingd
 *
 * AFL-style edge coverage via C-import + ObjC method hooks.
 * Designed for coverage-guided fuzzing of AirDrop endpoints.
 *
 * Coverage model:
 *   bitmap[prev_location XOR cur_location]++ (AFL edge pairs)
 *   65536 byte bitmap, saturating hit counts.
 *
 * Hook targets (priority order):
 *   1. CFNetwork _CFHTTPServer* — AirDrop HTTP server internals
 *   2. CoreFoundation CFPropertyList/CFData — input parsing
 *   3. Security Sec* — certificate/trust validation
 *   4. Bom BOM* — archive handling
 *   5. zlib — DVZip decompression
 *   6. ObjC methods on AirDrop-related classes
 */
'use strict';

var MAP_SIZE = 65536;
var bitmap = new Uint8Array(MAP_SIZE);
var isTracing = false;
var hooked = [];
var prevLocation = 0;
var MAX_HOOKS = 800;

/* ── CmpLog ────────────────────────────────────────────────── */
var CMPLOG_MAX = 256;
var cmpLog = [];

function cmpLogAdd(fn, buf1, buf2) {
    if (!isTracing || cmpLog.length >= CMPLOG_MAX) return;
    cmpLog.push({fn: fn, op1: buf1, op2: buf2});
}

/* ── Hash for location IDs ─────────────────────────────────── */
function hashLoc(name) {
    var h = 5381;
    for (var i = 0; i < name.length; i++) {
        h = ((h << 5) + h + name.charCodeAt(i)) & 0xFFFF;
    }
    return h;
}

/* ── Module discovery ──────────────────────────────────────── */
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
    'CFNetwork', 'CoreFoundation', 'Security', 'Bom', 'libz',
    'CoreUtils', 'CoreServices', 'AppleKeyStore', 'ImageIO',
    'CoreGraphics', 'ProtocolBuffer', 'Foundation',
    'IOKit', 'SystemConfiguration', 'libcompression', 'libxml2',
    'LaunchServices', 'Heimdal',
];

function isSwiftMangled(name) {
    return name.indexOf('$s') !== -1 || name.indexOf('swift_') === 0;
}

function isBlockedModule(modulePath) {
    for (var i = 0; i < BLOCKED_MODULES.length; i++) {
        if (modulePath.indexOf(BLOCKED_MODULES[i]) !== -1) return true;
    }
    return false;
}

function modulePriority(modulePath) {
    for (var i = 0; i < SAFE_MODULES.length; i++) {
        if (modulePath && modulePath.indexOf(SAFE_MODULES[i]) !== -1) return i;
    }
    return 999;
}

/* ── Import Hook Installation ──────────────────────────────── */
function installImportHooks() {
    if (!mod) {
        send({type: 'error', msg: 'sharingd module not found'});
        return {hooked: 0};
    }

    var allImports = mod.enumerateImports();
    if (sharing) {
        var si = sharing.enumerateImports();
        for (var i = 0; i < si.length; i++) allImports.push(si[i]);
    }

    var candidates = [];
    for (var i = 0; i < allImports.length; i++) {
        var imp = allImports[i];
        if (imp.type !== 'function') continue;
        if (!imp.name || !imp.address || imp.address.isNull()) continue;
        if (isSwiftMangled(imp.name)) continue;
        var modPath = imp.module || '';
        if (isBlockedModule(modPath)) continue;
        if (modulePriority(modPath) >= 999) continue;
        candidates.push({
            name: imp.name, address: imp.address,
            module: modPath, priority: modulePriority(modPath)
        });
    }

    candidates.sort(function(a, b) { return a.priority - b.priority; });

    var seenAddrs = {};
    var count = 0;
    var byModule = {};

    for (var i = 0; i < candidates.length && count < MAX_HOOKS; i++) {
        var c = candidates[i];
        var addrStr = c.address.toString();
        if (seenAddrs[addrStr]) continue;
        seenAddrs[addrStr] = true;

        var loc = hashLoc(c.name);
        try {
            Interceptor.attach(c.address, {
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
            hooked.push(c.name);
            count++;
            var shortMod = 'other';
            for (var j = 0; j < SAFE_MODULES.length; j++) {
                if (c.module.indexOf(SAFE_MODULES[j]) !== -1) {
                    shortMod = SAFE_MODULES[j]; break;
                }
            }
            byModule[shortMod] = (byModule[shortMod] || 0) + 1;
        } catch (e) {}
    }

    return {hooked: count, byModule: byModule};
}

/* ── ObjC Method Hooks ─────────────────────────────────────── */
var OBJC_HOOKS = [
    ['SFAirDropTransfer', 'setTransferState:'],
    ['SFAirDropTransfer', 'validateTransferMetadata'],
    ['SFAirDropTransfer', 'extractFilesFromArchive:error:'],
    ['SFAirDropTransfer', 'handleDiscoverRequestWithInfo:'],
    ['SFAirDropTransfer', 'handleAskRequestWithInfo:'],
    ['SFAirDropTransferMetaData', 'initWithDictionary:'],
    ['SFAirDropTransferMetaData', 'validateSenderIdentity'],
    ['SFAirDropTransferItem', 'initWithDictionary:'],
    ['SFAppleIDValidationRecord', 'initWithData:'],
    ['SFAppleIDValidationRecord', 'validateWithError:'],
    ['SFAppleIDIdentity', 'validateRecordData:error:'],
    ['SFBLEAdvertiser', 'startAdvertising'],
    ['SFBLEAdvertiser', 'stopAdvertising'],
    ['SFPeerDevice', 'initWithDiscoveryInfo:'],
    ['SFRequestMessage', 'initWithHTTPMessage:'],
    ['SFResponseMessage', 'initWithStatusCode:'],
    ['NSPropertyListSerialization', 'propertyListWithData:options:format:error:'],
    ['NSJSONSerialization', 'JSONObjectWithData:options:error:'],
    ['NSKeyedUnarchiver', 'unarchivedObjectOfClass:fromData:error:'],
    ['NSKeyedUnarchiver', 'unarchivedObjectOfClasses:fromData:error:'],
];

function installObjCHooks(startCount) {
    var count = startCount;
    var objcOk = 0;
    for (var i = 0; i < OBJC_HOOKS.length && count < MAX_HOOKS; i++) {
        var cn = OBJC_HOOKS[i][0], mn = OBJC_HOOKS[i][1];
        try {
            var klass = ObjC.classes[cn];
            if (!klass) continue;
            var sel = '- ' + mn;
            var method = klass[sel];
            if (!method) { sel = '+ ' + mn; method = klass[sel]; }
            if (!method) continue;
            var imp = method.implementation;
            if (!imp || imp.isNull()) continue;
            var loc = hashLoc(cn + '_' + mn);
            Interceptor.attach(imp, {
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
            hooked.push('ObjC:' + cn + '.' + mn);
            count++;
            objcOk++;
        } catch (e) {}
    }
    return count;
}

/* ── CmpLog Hook Installation ──────────────────────────────── */
function readBufHex(ptr, len) {
    try {
        var n = Math.min(len, 64);
        if (n <= 0) return '';
        var bytes = ptr.readByteArray(n);
        if (!bytes) return '';
        var arr = new Uint8Array(bytes);
        var hex = '';
        for (var i = 0; i < arr.length; i++) {
            var h = arr[i].toString(16);
            hex += (h.length < 2 ? '0' : '') + h;
        }
        return hex;
    } catch(e) { return ''; }
}

var cmpHooks = 0;

try {
    var _memcmp = Module.findExportByName('libsystem_c.dylib', 'memcmp');
    if (_memcmp) {
        Interceptor.attach(_memcmp, {
            onEnter: function(args) {
                if (!isTracing) return;
                var len = args[2].toInt32();
                if (len > 0 && len <= 128) {
                    var a = readBufHex(args[0], len);
                    var b = readBufHex(args[1], len);
                    if (a && b && a !== b) cmpLogAdd('memcmp', a, b);
                }
            }
        });
        cmpHooks++;
    }
} catch(e) {}

try {
    var _strcmp = Module.findExportByName('libsystem_c.dylib', 'strcmp');
    if (_strcmp) {
        Interceptor.attach(_strcmp, {
            onEnter: function(args) {
                if (!isTracing) return;
                try {
                    var a = args[0].readUtf8String(64);
                    var b = args[1].readUtf8String(64);
                    if (a && b && a !== b) {
                        var h1 = '', h2 = '';
                        for (var i = 0; i < a.length && i < 64; i++) h1 += ('0' + a.charCodeAt(i).toString(16)).slice(-2);
                        for (var i = 0; i < b.length && i < 64; i++) h2 += ('0' + b.charCodeAt(i).toString(16)).slice(-2);
                        cmpLogAdd('strcmp', h1, h2);
                    }
                } catch(e) {}
            }
        });
        cmpHooks++;
    }
} catch(e) {}

/* ── Initialize ────────────────────────────────────────────── */
var importResult = installImportHooks();
var totalHooks = installObjCHooks(importResult.hooked);

send({
    type: 'init',
    hooks: totalHooks,
    importHooks: importResult.hooked,
    cmpHooks: cmpHooks,
    byModule: importResult.byModule,
    module: mod ? { name: mod.name, size: mod.size } : null,
    sharing: sharing ? { name: sharing.name, size: sharing.size } : null,
    pid: Process.id
});

/* ── RPC Exports ───────────────────────────────────────────── */
rpc.exports = {
    ping: function() {
        return {
            pid: Process.id, arch: Process.arch,
            module: mod ? { name: mod.name, size: mod.size } : null,
            hooks: totalHooks, isTracing: isTracing,
        };
    },

    startCoverage: function() {
        bitmap.fill(0);
        prevLocation = 0;
        cmpLog = [];
        isTracing = true;
        return { ok: true, hooks: totalHooks };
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

    teardown: function() { isTracing = false; },

    getCoverageStats: function() {
        var edges = 0, totalHits = 0;
        for (var i = 0; i < MAP_SIZE; i++) {
            if (bitmap[i] > 0) { edges++; totalHits += bitmap[i]; }
        }
        return { edges: edges, totalHits: totalHits, hooks: totalHooks };
    },

    getCmpLog: function() {
        var r = cmpLog.slice();
        cmpLog = [];
        return r;
    },
};
