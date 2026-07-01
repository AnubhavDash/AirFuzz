/**
 * Deep Strike v7 — In-Process Coverage Instrumentation for sharingd
 *
 * AFL-style edge coverage via:
 *   1. C-import hooks (function entry points imported by sharingd/Sharing)
 *   2. Internal export hooks (functions exported by sharingd/Sharing/CFNetwork/etc.)
 *   3. ObjC method hooks (AirDrop-related classes)
 *   4. CmpLog hooks (memcmp/strcmp comparison feedback)
 *   5. In-process request processing (bypass TCP/TLS/HTTP overhead)
 *
 * Coverage model:
 *   bitmap[prev_location XOR cur_location]++ (AFL edge pairs)
 *   65536 byte bitmap, saturating hit counts.
 */
'use strict';

var MAP_SIZE = 65536;
var bitmap = new Uint8Array(MAP_SIZE);
var isTracing = false;
var hooked = [];
var prevLocation = 0;
var MAX_HOOKS = 2000;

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
    'LaunchServices', 'Heimdal', 'CryptoKit',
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

/* ── Global address dedup ──────────────────────────────────── */
var seenAddrs = {};
var hookCount = 0;

function tryAttachHook(address, locName) {
    if (hookCount >= MAX_HOOKS) return false;
    var addrStr = address.toString();
    if (seenAddrs[addrStr]) return false;
    seenAddrs[addrStr] = true;

    var loc = hashLoc(locName);
    try {
        Interceptor.attach(address, {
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
        hooked.push(locName);
        hookCount++;
        return true;
    } catch (e) {
        return false;
    }
}

/* ── Import Hook Installation ──────────────────────────────── */
function installImportHooks() {
    if (!mod) {
        send({type: 'error', msg: 'sharingd module not found'});
        return {hooked: 0, byModule: {}};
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

    var byModule = {};
    var before = hookCount;

    for (var i = 0; i < candidates.length && hookCount < MAX_HOOKS; i++) {
        var c = candidates[i];
        if (tryAttachHook(c.address, 'imp:' + c.name)) {
            var shortMod = 'other';
            for (var j = 0; j < SAFE_MODULES.length; j++) {
                if (c.module.indexOf(SAFE_MODULES[j]) !== -1) {
                    shortMod = SAFE_MODULES[j]; break;
                }
            }
            byModule[shortMod] = (byModule[shortMod] || 0) + 1;
        }
    }

    return {hooked: hookCount - before, byModule: byModule};
}

/* ── Internal Export Hook Installation ─────────────────────── */
/*
 * Hook functions EXPORTED by sharingd, Sharing framework, and key
 * safe modules. These are internal functions not reachable via imports.
 * This dramatically increases coverage surface beyond just entry stubs.
 */
function installExportHooks() {
    var targets = [];

    /* sharingd and Sharing exports (internal functions) */
    var mods = [];
    if (mod) mods.push(mod);
    if (sharing) mods.push(sharing);

    for (var m = 0; m < mods.length; m++) {
        try {
            var exports = mods[m].enumerateExports();
            for (var i = 0; i < exports.length; i++) {
                var exp = exports[i];
                if (exp.type !== 'function') continue;
                if (!exp.name || !exp.address || exp.address.isNull()) continue;
                if (isSwiftMangled(exp.name)) continue;
                targets.push({
                    name: exp.name, address: exp.address,
                    module: mods[m].name, priority: 0
                });
            }
        } catch(e) {}
    }

    /* Key library internal exports — hook high-value functions in CFNetwork, Security, etc. */
    var EXPORT_MODULES = [
        'CFNetwork', 'CoreFoundation', 'Security', 'Bom', 'libz.1.dylib',
        'libcompression.dylib', 'libxml2.2.dylib', 'Heimdal',
    ];
    for (var m = 0; m < EXPORT_MODULES.length; m++) {
        var libMod = Process.findModuleByName(EXPORT_MODULES[m]);
        if (!libMod) continue;
        try {
            var exports = libMod.enumerateExports();
            /* For large libraries, only hook functions matching key prefixes */
            var prefixes = null;
            if (EXPORT_MODULES[m] === 'CFNetwork') {
                prefixes = ['_CFHTTP', '_CFURLRequest', '_CFURLResponse', '_CFHTTPCookie', '_CFNet'];
            } else if (EXPORT_MODULES[m] === 'CoreFoundation') {
                prefixes = ['_CFPropertyList', '_CFData', '_CFDictionary', '_CFArray', '_CFString',
                            '_CFStream', '_CFURL', '_CFXMLParser', '_CFBinaryPlist'];
            } else if (EXPORT_MODULES[m] === 'Security') {
                prefixes = ['_Sec', '_SSL', '_SSLHandshake', '_SecTrust', '_SecCertificate',
                            '_SecIdentity', '_SecKey', '_SecItem'];
            } else if (EXPORT_MODULES[m] === 'Bom') {
                prefixes = ['_BOM', '_Bom'];
            }

            for (var i = 0; i < exports.length && hookCount < MAX_HOOKS; i++) {
                var exp = exports[i];
                if (exp.type !== 'function') continue;
                if (!exp.name || !exp.address || exp.address.isNull()) continue;
                if (isSwiftMangled(exp.name)) continue;

                /* Filter by prefix if specified */
                if (prefixes) {
                    var match = false;
                    for (var p = 0; p < prefixes.length; p++) {
                        if (exp.name.indexOf(prefixes[p]) !== -1) { match = true; break; }
                    }
                    if (!match) continue;
                }

                targets.push({
                    name: exp.name, address: exp.address,
                    module: EXPORT_MODULES[m], priority: modulePriority(EXPORT_MODULES[m])
                });
            }
        } catch(e) {}
    }

    /* Sort: sharingd/Sharing first, then by module priority */
    targets.sort(function(a, b) { return a.priority - b.priority; });

    var before = hookCount;
    for (var i = 0; i < targets.length && hookCount < MAX_HOOKS; i++) {
        tryAttachHook(targets[i].address, 'exp:' + targets[i].module + ':' + targets[i].name);
    }

    return hookCount - before;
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
    /* Additional high-value targets */
    ['SFAirDropTransfer', 'initWithInfo:'],
    ['SFAirDropTransfer', 'handleUploadRequestWithInfo:'],
    ['SFAirDropPeerDevice', 'initWithAWDLPeer:'],
    ['SFAirDropPeerDevice', 'updateWithDiscoveryInfo:'],
    ['NSXPCConnection', 'initWithMachServiceName:options:'],
    ['GZIPDecompressor', 'decompressData:error:'],
];

function installObjCHooks() {
    var objcOk = 0;
    for (var i = 0; i < OBJC_HOOKS.length && hookCount < MAX_HOOKS; i++) {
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
            if (tryAttachHook(imp, 'objc:' + cn + '.' + mn)) {
                objcOk++;
            }
        } catch (e) {}
    }
    return objcOk;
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

/* Also hook memcpy/memmove for data flow tracking */
try {
    var _memcpy = Module.findExportByName('libsystem_c.dylib', 'memcpy');
    if (_memcpy) {
        Interceptor.attach(_memcpy, {
            onEnter: function(args) {
                if (!isTracing) return;
                var len = args[2].toInt32();
                /* Only log interesting-sized copies (plist field sizes) */
                if (len >= 4 && len <= 256) {
                    var loc = hashLoc('memcpy_' + len);
                    var edge = prevLocation ^ loc;
                    bitmap[edge % MAP_SIZE] = (bitmap[edge % MAP_SIZE] + 1) & 0xFF;
                    prevLocation = loc >>> 1;
                }
            }
        });
        cmpHooks++;
    }
} catch(e) {}

/* ── In-Process Request Processing ─────────────────────────── */
/*
 * Bypass TCP/TLS/HTTP by calling CF parsing functions directly.
 * processRequestInProcess(wireBytes) exercises:
 *   1. CFHTTPMessageAppendBytes — HTTP parser
 *   2. CFPropertyListCreateWithData — plist deserialization
 *   3. uncompress (zlib) — DVZip decompression
 *
 * All these are hooked, so coverage fires on every call.
 * Expected: ~1-5ms per call vs ~3s network round-trip.
 */

var _cf = null;
function getCF() {
    if (_cf) return _cf;
    _cf = {};
    var names = [
        ['CFHTTPMessageCreateEmpty', 'CFNetwork'],
        ['CFHTTPMessageAppendBytes', 'CFNetwork'],
        ['CFHTTPMessageGetBody', 'CFNetwork'],
        ['CFHTTPMessageCopyHeaderFieldValue', 'CFNetwork'],
        ['CFHTTPMessageIsHeaderComplete', 'CFNetwork'],
        ['CFPropertyListCreateWithData', 'CoreFoundation'],
        ['CFDataCreate', 'CoreFoundation'],
        ['CFDataGetLength', 'CoreFoundation'],
        ['CFDataGetBytePtr', 'CoreFoundation'],
        ['CFRelease', 'CoreFoundation'],
        ['CFStringCreateWithCString', 'CoreFoundation'],
        ['CFDictionaryGetCount', 'CoreFoundation'],
        ['CFDictionaryGetValue', 'CoreFoundation'],
        ['kCFAllocatorDefault', 'CoreFoundation'],
        ['kCFBooleanFalse', 'CoreFoundation'],
        ['uncompress', 'libz'],
    ];
    for (var i = 0; i < names.length; i++) {
        var n = names[i][0], m = names[i][1];
        var addr = Module.findExportByName(m + (m.indexOf('.') === -1 ? '' : ''), n);
        if (!addr) addr = Module.findExportByName(null, n);
        _cf[n] = addr;
    }
    return _cf;
}

/* Pre-allocated NativeFunction wrappers (avoid re-creation per call) */
var _nf = null;
function getNF() {
    if (_nf) return _nf;
    var cf = getCF();
    _nf = {};
    if (cf.CFHTTPMessageCreateEmpty)
        _nf.createEmpty = new NativeFunction(cf.CFHTTPMessageCreateEmpty, 'pointer', ['pointer', 'uint8']);
    if (cf.CFHTTPMessageAppendBytes)
        _nf.appendBytes = new NativeFunction(cf.CFHTTPMessageAppendBytes, 'uint8', ['pointer', 'pointer', 'long']);
    if (cf.CFHTTPMessageIsHeaderComplete)
        _nf.isHeaderComplete = new NativeFunction(cf.CFHTTPMessageIsHeaderComplete, 'uint8', ['pointer']);
    if (cf.CFHTTPMessageGetBody)
        _nf.getBody = new NativeFunction(cf.CFHTTPMessageGetBody, 'pointer', ['pointer']);
    if (cf.CFPropertyListCreateWithData)
        _nf.plistCreate = new NativeFunction(cf.CFPropertyListCreateWithData,
            'pointer', ['pointer', 'pointer', 'long', 'pointer', 'pointer']);
    if (cf.CFDataCreate)
        _nf.dataCreate = new NativeFunction(cf.CFDataCreate, 'pointer', ['pointer', 'pointer', 'long']);
    if (cf.CFDataGetLength)
        _nf.dataGetLen = new NativeFunction(cf.CFDataGetLength, 'long', ['pointer']);
    if (cf.CFDataGetBytePtr)
        _nf.dataGetPtr = new NativeFunction(cf.CFDataGetBytePtr, 'pointer', ['pointer']);
    if (cf.CFRelease)
        _nf.release = new NativeFunction(cf.CFRelease, 'void', ['pointer']);
    if (cf.CFDictionaryGetCount)
        _nf.dictCount = new NativeFunction(cf.CFDictionaryGetCount, 'long', ['pointer']);
    if (cf.uncompress)
        _nf.uncompress = new NativeFunction(cf.uncompress, 'int', ['pointer', 'pointer', 'pointer', 'long']);
    _nf.kCFAlloc = cf.kCFAllocatorDefault ? cf.kCFAllocatorDefault.readPointer() : ptr(0);
    return _nf;
}

/* Reusable memory buffers to minimize allocation per fuzz iteration */
var _inputBuf = null;
var _inputBufSize = 0;
var _errOut = null;
var _destBuf = null;
var _destSizePtr = null;

function ensureBuffers(size) {
    if (!_errOut) {
        _errOut = Memory.alloc(Process.pointerSize);
        _destBuf = Memory.alloc(0x100000); /* 1MB decompression buffer */
        _destSizePtr = Memory.alloc(8);
    }
    if (_inputBufSize < size) {
        var newSize = Math.max(size, 8192);
        _inputBuf = Memory.alloc(newSize);
        _inputBufSize = newSize;
    }
}

function processRequestInProcess(wireBytes) {
    var nf = getNF();
    var result = {parsed: false, httpOk: false, plistOk: false, bodyLen: 0, error: null};

    try {
        var wire = Array.isArray(wireBytes) ? new Uint8Array(wireBytes) : wireBytes;
        ensureBuffers(wire.length);
        _inputBuf.writeByteArray(wire.buffer ? wire.buffer : wire);

        /* 1. CFHTTPMessageCreateEmpty + AppendBytes */
        if (nf.createEmpty && nf.appendBytes) {
            var msg = nf.createEmpty(nf.kCFAlloc, 1);
            if (!msg.isNull()) {
                var ok = nf.appendBytes(msg, _inputBuf, wire.length);
                result.httpOk = (ok !== 0);

                if (nf.isHeaderComplete && nf.isHeaderComplete(msg)) {
                    result.parsed = true;

                    if (nf.getBody) {
                        var bodyData = nf.getBody(msg);
                        if (!bodyData.isNull()) {
                            var bodyLen = nf.dataGetLen(bodyData);
                            result.bodyLen = bodyLen;

                            /* 2. Plist parsing on HTTP body */
                            if (bodyLen > 0 && nf.plistCreate) {
                                _errOut.writePointer(ptr(0));
                                var plist = nf.plistCreate(nf.kCFAlloc, bodyData, 0, ptr(0), _errOut);
                                if (!plist.isNull()) {
                                    result.plistOk = true;
                                    if (nf.dictCount) {
                                        try { result.dictKeys = nf.dictCount(plist); } catch(e) {}
                                    }
                                    nf.release(plist);
                                }
                                var errRef = _errOut.readPointer();
                                if (!errRef.isNull()) {
                                    try { nf.release(errRef); } catch(e) {}
                                }
                            }

                            /* 3. DVZip decompression */
                            if (bodyLen > 8 && nf.uncompress) {
                                try {
                                    var bodyPtr = nf.dataGetPtr(bodyData);
                                    var chunkLen = bodyPtr.readU32();
                                    chunkLen = ((chunkLen & 0xFF) << 24) |
                                               ((chunkLen & 0xFF00) << 8) |
                                               ((chunkLen & 0xFF0000) >>> 8) |
                                               ((chunkLen & 0xFF000000) >>> 24);
                                    if (chunkLen > 0 && chunkLen < bodyLen) {
                                        _destSizePtr.writeU64(0x100000);
                                        nf.uncompress(_destBuf, _destSizePtr, bodyPtr.add(4), chunkLen);
                                    }
                                } catch(e) {}
                            }
                        }
                    }
                }
                nf.release(msg);
            }
        }

        /* 4. Direct plist parse on raw body (fallback if HTTP header incomplete) */
        var bodyStart = -1;
        for (var i = 0; i < wire.length - 3; i++) {
            if (wire[i] === 0x0D && wire[i+1] === 0x0A &&
                wire[i+2] === 0x0D && wire[i+3] === 0x0A) {
                bodyStart = i + 4;
                break;
            }
        }
        if (bodyStart > 0 && bodyStart < wire.length && !result.plistOk) {
            var bodySlice = wire.slice(bodyStart);
            var bodyBuf = Memory.alloc(bodySlice.length);
            bodyBuf.writeByteArray(bodySlice.buffer ? bodySlice.buffer : bodySlice);
            if (nf.dataCreate && nf.plistCreate) {
                var cfData = nf.dataCreate(nf.kCFAlloc, bodyBuf, bodySlice.length);
                if (!cfData.isNull()) {
                    _errOut.writePointer(ptr(0));
                    var plist2 = nf.plistCreate(nf.kCFAlloc, cfData, 0, ptr(0), _errOut);
                    if (!plist2.isNull()) {
                        result.plistOk = true;
                        if (nf.dictCount) {
                            try { result.dictKeys = nf.dictCount(plist2); } catch(e) {}
                        }
                        nf.release(plist2);
                    }
                    var errRef2 = _errOut.readPointer();
                    if (!errRef2.isNull()) {
                        try { nf.release(errRef2); } catch(e) {}
                    }
                    nf.release(cfData);
                }
            }
        }

        /* 5. Raw plist on entire input (for non-HTTP inputs) */
        if (!result.plistOk && wire.length > 4 && nf.dataCreate && nf.plistCreate) {
            var rawCfData = nf.dataCreate(nf.kCFAlloc, _inputBuf, wire.length);
            if (!rawCfData.isNull()) {
                _errOut.writePointer(ptr(0));
                var rawPlist = nf.plistCreate(nf.kCFAlloc, rawCfData, 0, ptr(0), _errOut);
                if (!rawPlist.isNull()) {
                    result.plistOk = true;
                    if (nf.dictCount) {
                        try { result.dictKeys = nf.dictCount(rawPlist); } catch(e) {}
                    }
                    nf.release(rawPlist);
                }
                var errRef3 = _errOut.readPointer();
                if (!errRef3.isNull()) {
                    try { nf.release(errRef3); } catch(e) {}
                }
                nf.release(rawCfData);
            }
        }

    } catch(e) {
        result.error = e.toString();
    }
    return result;
}

/* ── Initialize All Hooks ──────────────────────────────────── */
var importResult = installImportHooks();
var exportHooks = installExportHooks();
var objcHooks = installObjCHooks();

/* Eagerly resolve CF function pointers for in-process mode */
try { getNF(); } catch(e) {}

send({
    type: 'init',
    hooks: hookCount,
    importHooks: importResult.hooked,
    exportHooks: exportHooks,
    objcHooks: objcHooks,
    cmpHooks: cmpHooks,
    byModule: importResult.byModule,
    module: mod ? { name: mod.name, size: mod.size } : null,
    sharing: sharing ? { name: sharing.name, size: sharing.size } : null,
    pid: Process.id,
    version: 'v7-inprocess'
});

/* ── RPC Exports ───────────────────────────────────────────── */
rpc.exports = {
    ping: function() {
        return {
            pid: Process.id, arch: Process.arch,
            module: mod ? { name: mod.name, size: mod.size } : null,
            hooks: hookCount, isTracing: isTracing,
            version: 'v7-inprocess'
        };
    },

    startCoverage: function() {
        bitmap.fill(0);
        prevLocation = 0;
        cmpLog = [];
        isTracing = true;
        return { ok: true, hooks: hookCount };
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
        return { edges: edges, totalHits: totalHits, hooks: hookCount };
    },

    getCmpLog: function() {
        var r = cmpLog.slice();
        cmpLog = [];
        return r;
    },

    /* In-process request dispatch — the fast path */
    processRequest: function(wireBytes) {
        return processRequestInProcess(wireBytes);
    },

    /* Combined start + process + stop for minimal RPC round-trips */
    fuzzOne: function(wireBytes) {
        /* Reset and start */
        bitmap.fill(0);
        prevLocation = 0;
        cmpLog = [];
        isTracing = true;

        /* Execute */
        var result = processRequestInProcess(wireBytes);

        /* Stop and collect */
        isTracing = false;
        var copy = new Uint8Array(MAP_SIZE);
        for (var i = 0; i < MAP_SIZE; i++) copy[i] = bitmap[i];

        return {
            bitmap: copy.buffer,
            result: result,
            cmpLog: cmpLog.slice()
        };
    },

    /* Batch mode: process multiple inputs in one RPC call */
    fuzzBatch: function(inputs) {
        var results = [];
        for (var idx = 0; idx < inputs.length; idx++) {
            bitmap.fill(0);
            prevLocation = 0;
            cmpLog = [];
            isTracing = true;

            var result = processRequestInProcess(inputs[idx]);

            isTracing = false;

            /* Collect edges (compact: just the set of non-zero positions) */
            var edges = [];
            for (var i = 0; i < MAP_SIZE; i++) {
                if (bitmap[i] > 0) edges.push(i);
            }

            results.push({
                edges: edges,
                edgeCount: edges.length,
                result: result,
                cmpLog: cmpLog.slice()
            });
        }
        return results;
    },
};
