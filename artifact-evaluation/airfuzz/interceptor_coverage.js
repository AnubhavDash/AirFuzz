/* ============================================================================
 * Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
 *          AirDrop and Android Quick Share Proximity Transfer Protocols
 * Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
 * Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
 * ============================================================================
 */
/**
 * AirFuzz — Interceptor-Only Coverage Collector for sharingd
 * 
 * Uses ObjC runtime C API to enumerate AirDrop-related methods,
 * then hooks them with Frida Interceptor for 100% reliable coverage.
 * No Stalker dependency — avoids ARM64 QJS callout unreliability.
 *
 * Coverage model: Function-level edge bitmap (AFL-style)
 *   edge = (prev_func_id >> 1) XOR cur_func_id
 * 
 * Hook selection:
 *   - All ObjC methods in AirDrop/protocol-related classes
 *   - C function hooks for CFNetwork, zlib, compression, Security
 *   - Filtered: skip trivial (dealloc, .cxx_destruct, retain/release)
 *
 * Bitmap: 65536 bytes, standard AFL shared-memory style.
 */
'use strict';

/* ── Configuration ──────────────────────────────────────── */

var MAP_SIZE = 65536;

// Classes whose methods we hook (case-insensitive substring match)
var CLASS_KEYWORDS = [
    'airdrop', 'SDAirDrop', 'SFAirDrop',       // Core AirDrop
    'SDStatusMonitor',                           // Certificate validation
    'SDAirDropServer', 'SDAirDropConnection',    // Server path
    'SDAirDropReceive', 'SDAirDropSend',         // Send/Receive
    'SDAirDropFileZipper', 'SDAirDropCompress',  // Compression
    'SDAirDropHandler',                          // File handlers
    'SDAirDropTransfer', 'SFAirDropTransfer',    // Transfer mgmt
    'SDAirDropPublisher', 'SDAirDropBrowser',    // mDNS
    'SDAirDropInformation',                      // Config
    'SFAirDropNode',                             // Peer info
    'SDAirDropClient',                           // Client path
    'SDAirDropController',                       // Settings
    'SFResponseMessage', 'SFRequestMessage',     // Protocol messages
];

// Selectors to skip (not useful for coverage)
var SKIP_SELECTORS = {
    'dealloc': true, '.cxx_destruct': true, 'retain': true, 'release': true,
    'autorelease': true, 'retainCount': true, 'zone': true,
};
// Selector prefixes to skip
var SKIP_PREFIXES = ['set', 'has'];  // Skip pure getters/setters? No - keep them for now

/* ── Globals ────────────────────────────────────────────── */

var bitmap = new Uint8Array(MAP_SIZE);
var tPrev = {};
var isTracing = false;
var hookCount = 0;
var hookedNames = [];
var cHookCount = 0;

/* ── Hashing ────────────────────────────────────────────── */

function hS(s) {
    var h = 5381;
    for (var i = 0; i < s.length; i++)
        h = ((h << 5) + h + s.charCodeAt(i)) & 0xFFFF;
    return h % MAP_SIZE;
}

/* ── Edge Recording ─────────────────────────────────────── */

function edge(cur) {
    var tid = Process.getCurrentThreadId();
    var p = tPrev[tid] || 0;
    var idx = ((p >>> 1) ^ cur) % MAP_SIZE;
    bitmap[idx] = (bitmap[idx] + 1) & 0xFF;
    tPrev[tid] = cur;
}

/* ── ObjC Runtime C API ─────────────────────────────────── */

var libobjc = Process.findModuleByName('libobjc.A.dylib');

var objc_getClassList   = new NativeFunction(libobjc.findExportByName('objc_getClassList'),   'int',     ['pointer', 'int']);
var class_getName       = new NativeFunction(libobjc.findExportByName('class_getName'),       'pointer', ['pointer']);
var class_copyMethodList= new NativeFunction(libobjc.findExportByName('class_copyMethodList'),'pointer', ['pointer', 'pointer']);
var method_getName      = new NativeFunction(libobjc.findExportByName('method_getName'),      'pointer', ['pointer']);
var method_getImplementation = new NativeFunction(libobjc.findExportByName('method_getImplementation'), 'pointer', ['pointer']);
var sel_getName         = new NativeFunction(libobjc.findExportByName('sel_getName'),         'pointer', ['pointer']);

// class_getClassMethod for + (class) methods
var object_getClass     = new NativeFunction(libobjc.findExportByName('object_getClass'),     'pointer', ['pointer']);

var mallocMod = Process.findModuleByName('libsystem_malloc.dylib');
var free_fn = new NativeFunction(mallocMod.findExportByName('free'), 'void', ['pointer']);

/* ── Module Ranges ──────────────────────────────────────── */

var sharingd = Process.findModuleByName('sharingd');
var sharing  = Process.findModuleByName('Sharing');

var sdBase = sharingd.base;
var sdEnd  = sharingd.base.add(sharingd.size);
var shBase = sharing ? sharing.base : ptr(0);
var shEnd  = sharing ? sharing.base.add(sharing.size) : ptr(0);

/* ── Helper: Check if IMP is in target modules ──────────── */

function inTarget(imp) {
    if (imp.compare(sdBase) >= 0 && imp.compare(sdEnd) < 0) return 'sharingd';
    if (sharing && imp.compare(shBase) >= 0 && imp.compare(shEnd) < 0) return 'Sharing';
    return null;
}

/* ── Helper: Match class name against keywords ──────────── */

function matchesKeyword(name) {
    var lower = name.toLowerCase();
    for (var i = 0; i < CLASS_KEYWORDS.length; i++) {
        if (lower.indexOf(CLASS_KEYWORDS[i].toLowerCase()) >= 0)
            return true;
    }
    return false;
}

/* ── Hook ObjC Methods ──────────────────────────────────── */

function hookObjCMethods() {
    var numClasses = objc_getClassList(ptr(0), 0);
    var buf = Memory.alloc(numClasses * Process.pointerSize);
    objc_getClassList(buf, numClasses);
    var countPtr = Memory.alloc(4);

    var hooked = 0;
    var seen = {};  // Avoid duplicate hooking (same IMP for multiple classes)

    for (var i = 0; i < numClasses; i++) {
        var cls = buf.add(i * Process.pointerSize).readPointer();
        if (cls.isNull()) continue;

        var namePtr;
        try { namePtr = class_getName(cls); } catch(e) { continue; }
        if (namePtr.isNull()) continue;
        var name;
        try { name = namePtr.readUtf8String(); } catch(e) { continue; }
        if (!name || !matchesKeyword(name)) continue;

        // Hook instance methods
        hooked += hookMethodsOfClass(cls, name, '-', countPtr, seen);

        // Hook class methods (metaclass)
        try {
            var meta = object_getClass(cls);
            if (!meta.isNull()) {
                hooked += hookMethodsOfClass(meta, name, '+', countPtr, seen);
            }
        } catch(e) {}
    }

    return hooked;
}

function hookMethodsOfClass(cls, className, prefix, countPtr, seen) {
    var methods;
    try { methods = class_copyMethodList(cls, countPtr); } catch(e) { return 0; }
    var count = countPtr.readU32();
    if (count === 0 || methods.isNull()) return 0;

    var hooked = 0;
    for (var j = 0; j < count; j++) {
        var method = methods.add(j * Process.pointerSize).readPointer();
        var imp;
        try { imp = method_getImplementation(method); } catch(e) { continue; }

        // Only hook if IMP is in sharingd or Sharing module
        if (!inTarget(imp)) continue;

        // Skip duplicate IMPs
        var impStr = imp.toString();
        if (seen[impStr]) continue;
        seen[impStr] = true;

        // Get selector name
        var selName;
        try { selName = sel_getName(method_getName(method)).readUtf8String(); } catch(e) { continue; }
        if (!selName) continue;

        // Skip trivial selectors
        if (SKIP_SELECTORS[selName]) continue;

        // Compute unique hash for this method
        var fullName = prefix + '[' + className + ' ' + selName + ']';
        var loc = hS(fullName);

        // Hook with Interceptor
        try {
            Interceptor.attach(imp, {
                onEnter: (function(l) {
                    return function() { if (isTracing) edge(l); };
                })(loc)
            });
            hooked++;
            hookedNames.push(fullName);
        } catch(e) {
            // Some IMPs may not be hookable
        }
    }

    try { free_fn(methods); } catch(e) {}
    return hooked;
}

/* ── Hook C Functions ───────────────────────────────────── */

function hookCFunctions() {
    // findExport helper for QJS
    function fe(name, modName) {
        if (modName) {
            var m = Process.findModuleByName(modName);
            return m ? m.findExportByName(name) : null;
        }
        var mods = Process.enumerateModules();
        for (var i = 0; i < mods.length; i++) {
            var a = mods[i].findExportByName(name);
            if (a) return a;
        }
        return null;
    }

    var cFuncs = [
        // CFNetwork HTTP parsing 
        ['CFHTTPMessageCreateEmpty', 'CFNetwork'],
        ['CFHTTPMessageAppendBytes', 'CFNetwork'],
        ['CFHTTPMessageCopyBody', 'CFNetwork'],
        ['CFHTTPMessageCopyHeaderFieldValue', 'CFNetwork'],
        ['CFHTTPMessageCopyAllHeaderFields', 'CFNetwork'],
        ['CFHTTPMessageCopyRequestURL', 'CFNetwork'],
        ['CFHTTPMessageCopyRequestMethod', 'CFNetwork'],
        ['CFHTTPMessageIsHeaderComplete', 'CFNetwork'],
        ['CFHTTPMessageSetHeaderFieldValue', 'CFNetwork'],
        ['CFHTTPMessageSetBody', 'CFNetwork'],
        // Plist parsing
        ['CFPropertyListCreateWithData', null],
        ['CFPropertyListCreateFromXMLData', null],
        // Compression: zlib
        ['inflate', 'libz.1.dylib'],
        ['inflateInit2_', 'libz.1.dylib'],
        ['inflateEnd', 'libz.1.dylib'],
        ['deflate', 'libz.1.dylib'],
        // Compression: libcompression  
        ['compression_decode_buffer', 'libcompression.dylib'],
        ['compression_stream_init', 'libcompression.dylib'],
        ['compression_stream_process', 'libcompression.dylib'],
        // Security: TLS + certificates
        ['SecTrustEvaluateWithError', null],
        ['SSLHandshake', null],
        ['SSLWrite', null],
        ['SSLRead', null],
        // Archive: libarchive
        ['archive_read_open_memory', null],
        ['archive_read_next_header', null],
        ['archive_read_data', null],
    ];

    var count = 0;
    for (var i = 0; i < cFuncs.length; i++) {
        try {
            var addr = fe(cFuncs[i][0], cFuncs[i][1]);
            if (!addr) continue;
            var loc = hS('C:' + cFuncs[i][0]);
            Interceptor.attach(addr, {
                onEnter: (function(l) {
                    return function() { if (isTracing) edge(l); };
                })(loc)
            });
            hookedNames.push('C:' + cFuncs[i][0]);
            count++;
        } catch(e) {}
    }
    return count;
}

/* ── Initialize ─────────────────────────────────────────── */

try {
    hookCount = hookObjCMethods();
} catch(e) {
    send({type: 'err', msg: 'hookObjCMethods: ' + e.message});
}

try {
    cHookCount = hookCFunctions();
} catch(e) {
    send({type: 'err', msg: 'hookCFunctions: ' + e.message});
}

send({
    type: 'init',
    hooks: hookCount + cHookCount,
    objcHooks: hookCount,
    cHooks: cHookCount,
    mods: 2  // sharingd + Sharing
});

/* ── RPC Exports ────────────────────────────────────────── */

rpc.exports = {
    startCoverage: function(useStalker) {
        // useStalker parameter ignored — we only use Interceptor
        bitmap.fill(0);
        var k = Object.keys(tPrev);
        for (var i = 0; i < k.length; i++) delete tPrev[k[i]];
        isTracing = true;
        return {
            ok: true,
            hooks: hookCount + cHookCount,
            stalkerThreads: 0,
            modules: 2
        };
    },

    stopCoverage: function() {
        isTracing = false;
        // Copy bitmap for safe transfer
        var copy = new Uint8Array(MAP_SIZE);
        for (var i = 0; i < MAP_SIZE; i++) copy[i] = bitmap[i];
        return copy.buffer;
    },

    resetCoverage: function() {
        bitmap.fill(0);
        var k = Object.keys(tPrev);
        for (var i = 0; i < k.length; i++) delete tPrev[k[i]];
    },

    teardown: function() {
        isTracing = false;
        // Interceptor hooks persist until script unload — no cleanup needed
    },

    getBitmap: function() {
        return bitmap.buffer.slice(0);
    },

    getModuleMap: function() {
        return {
            main: { name: sharingd.name, base: sharingd.base.toString(), size: sharingd.size },
            related: [
                { name: sharingd.name, base: sharingd.base.toString(), size: sharingd.size },
                sharing ? { name: sharing.name, base: sharing.base.toString(), size: sharing.size } : null
            ].filter(function(x) { return x !== null; })
        };
    },

    getThreads: function() {
        return Process.enumerateThreads().map(function(t) {
            return { id: t.id, state: t.state, stalked: false };
        });
    },

    ping: function() {
        return {
            pid: Process.id,
            arch: Process.arch,
            module: { name: sharingd.name, size: sharingd.size },
            threads: Process.enumerateThreads().length,
            tracing: isTracing,
            hooks: hookCount + cHookCount,
            stalkedThreads: 0,
            mode: 'interceptor-only'
        };
    },

    getCoverageStats: function() {
        var e = 0, th = 0, mh = 0;
        for (var i = 0; i < MAP_SIZE; i++) {
            if (bitmap[i] > 0) {
                e++;
                th += bitmap[i];
                if (bitmap[i] > mh) mh = bitmap[i];
            }
        }
        return {
            edges: e,
            totalHits: th,
            maxHits: mh,
            mapSize: MAP_SIZE,
            hooks: hookCount + cHookCount,
            objcHooks: hookCount,
            cHooks: cHookCount
        };
    },

    getHookedMethods: function() {
        return hookedNames;
    }
};
