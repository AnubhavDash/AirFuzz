/*
 * AirDrop Discovery & Visibility Deep Trace
 * ==========================================
 * Traces exactly how sharingd advertises itself and handles discovery.
 * 
 * Usage: frida -n sharingd -l airdrop_discovery_trace.js
 */

const RED = '\x1b[31m';
const GREEN = '\x1b[32m';
const YELLOW = '\x1b[33m';
const BLUE = '\x1b[34m';
const MAGENTA = '\x1b[35m';
const CYAN = '\x1b[36m';
const WHITE = '\x1b[37m';
const RESET = '\x1b[0m';

function log(color, tag, msg) {
    const ts = new Date().toISOString().substr(11, 12);
    console.log(`${color}[${ts}][${tag}]${RESET} ${msg}`);
}

function hexBytes(ptr, len) {
    if (!ptr || ptr.isNull()) return '<null>';
    try {
        const bytes = ptr.readByteArray(Math.min(len, 64));
        const arr = new Uint8Array(bytes);
        let hex = '';
        for (let i = 0; i < arr.length; i++) {
            hex += arr[i].toString(16).padStart(2, '0') + ' ';
        }
        return hex;
    } catch (e) {
        return '<error>';
    }
}

if (!ObjC.available) {
    console.log('[-] ObjC not available');
    throw new Error('ObjC required');
}

console.log(GREEN + '\n' + '='.repeat(70) + RESET);
console.log(GREEN + '  AirDrop Discovery & Visibility Deep Trace' + RESET);
console.log(GREEN + '='.repeat(70) + '\n' + RESET);

// ============================================================================
// SFAirDropDiscoveryController - Main discovery controller
// ============================================================================

const SFAirDropDiscoveryController = ObjC.classes.SFAirDropDiscoveryController;
if (SFAirDropDiscoveryController) {
    log(WHITE, 'INIT', '[+] Found SFAirDropDiscoveryController');
    
    const methods = SFAirDropDiscoveryController.$ownMethods;
    log(WHITE, 'INIT', '    Methods: ' + methods.length);
    
    // Hook all interesting methods
    const methodsToHook = [
        '- setDiscoverable:',
        '- setDiscoverableMode:',
        '- startAdvertising',
        '- stopAdvertising',
        '- startBrowsing',
        '- stopBrowsing',
        '- registerService',
        '- unregisterService',
    ];
    
    methodsToHook.forEach(function(methodName) {
        if (methods.indexOf(methodName) !== -1) {
            try {
                Interceptor.attach(SFAirDropDiscoveryController[methodName].implementation, {
                    onEnter: function(args) {
                        if (methodName.includes(':')) {
                            log(MAGENTA, 'DISC-CTL', methodName + ' arg=' + args[2]);
                        } else {
                            log(MAGENTA, 'DISC-CTL', methodName);
                        }
                    }
                });
                log(WHITE, 'INIT', '    Hooked: ' + methodName);
            } catch (e) {
                log(RED, 'INIT', '    Failed to hook ' + methodName);
            }
        }
    });
} else {
    log(RED, 'INIT', '[-] SFAirDropDiscoveryController not found');
}

// ============================================================================
// SDAirDropServer - The actual server setup
// ============================================================================

const SDAirDropServer = ObjC.classes.SDAirDropServer;
if (SDAirDropServer) {
    log(WHITE, 'INIT', '[+] Found SDAirDropServer');
    
    const methods = SDAirDropServer.$ownMethods;
    
    const serverMethods = [
        '- startServer',
        '- stopServer',
        '- startServerOnInterface:',
        '- port',
        '- serverPort',
    ];
    
    serverMethods.forEach(function(methodName) {
        if (methods.indexOf(methodName) !== -1) {
            try {
                Interceptor.attach(SDAirDropServer[methodName].implementation, {
                    onEnter: function(args) {
                        log(GREEN, 'SERVER', methodName + ' called');
                        if (methodName.includes(':')) {
                            try {
                                const arg = new ObjC.Object(args[2]);
                                log(GREEN, 'SERVER', '  arg: ' + arg);
                            } catch (e) {}
                        }
                    },
                    onLeave: function(retval) {
                        if (methodName === '- port' || methodName === '- serverPort') {
                            log(GREEN, 'SERVER', '  port = ' + retval.toInt32());
                        }
                    }
                });
                log(WHITE, 'INIT', '    Hooked: ' + methodName);
            } catch (e) {
                log(RED, 'INIT', '    Failed: ' + methodName);
            }
        }
    });
} else {
    log(RED, 'INIT', '[-] SDAirDropServer not found');
}

// ============================================================================
// SDAirDropConnection - Connection handling
// ============================================================================

const SDAirDropConnection = ObjC.classes.SDAirDropConnection;
if (SDAirDropConnection) {
    log(WHITE, 'INIT', '[+] Found SDAirDropConnection');
    
    const connMethods = [
        '- didReceiveRequest:',
        '- parseDiscoverRequest',
        '- handleDiscoverRequest',
        '- sendDiscoverResponse:forKnownAlias:',
    ];
    
    connMethods.forEach(function(methodName) {
        try {
            if (SDAirDropConnection[methodName]) {
                Interceptor.attach(SDAirDropConnection[methodName].implementation, {
                    onEnter: function(args) {
                        log(CYAN, 'CONN', methodName);
                    }
                });
                log(WHITE, 'INIT', '    Hooked: ' + methodName);
            }
        } catch (e) {}
    });
}

// ============================================================================
// NSNetService - Bonjour/mDNS service
// ============================================================================

const NSNetService = ObjC.classes.NSNetService;
if (NSNetService) {
    log(WHITE, 'INIT', '[+] Found NSNetService');
    
    try {
        Interceptor.attach(NSNetService['- initWithDomain:type:name:port:'].implementation, {
            onEnter: function(args) {
                const domain = new ObjC.Object(args[2]);
                const type = new ObjC.Object(args[3]);
                const name = new ObjC.Object(args[4]);
                const port = args[5].toInt32();
                
                log(GREEN, 'NET-SVC', '==== NSNetService init ====');
                log(GREEN, 'NET-SVC', '  Domain: ' + domain);
                log(GREEN, 'NET-SVC', '  Type: ' + type);
                log(GREEN, 'NET-SVC', '  Name: ' + name);
                log(GREEN, 'NET-SVC', '  Port: ' + port);
            }
        });
        log(WHITE, 'INIT', '    Hooked: initWithDomain:type:name:port:');
    } catch (e) {}
    
    try {
        Interceptor.attach(NSNetService['- publish'].implementation, {
            onEnter: function(args) {
                const self = new ObjC.Object(args[0]);
                log(GREEN, 'NET-SVC', '==== NSNetService publish ====');
                try {
                    log(GREEN, 'NET-SVC', '  Name: ' + self.name());
                    log(GREEN, 'NET-SVC', '  Type: ' + self.type());
                    log(GREEN, 'NET-SVC', '  Port: ' + self.port());
                } catch (e) {}
            }
        });
        log(WHITE, 'INIT', '    Hooked: publish');
    } catch (e) {}
    
    try {
        Interceptor.attach(NSNetService['- setTXTRecordData:'].implementation, {
            onEnter: function(args) {
                const data = new ObjC.Object(args[2]);
                log(YELLOW, 'NET-SVC', '==== setTXTRecordData: ' + data.length() + ' bytes ====');
                try {
                    const bytes = data.bytes();
                    log(YELLOW, 'NET-SVC', '  Data: ' + hexBytes(bytes, data.length()));
                } catch (e) {}
            }
        });
        log(WHITE, 'INIT', '    Hooked: setTXTRecordData:');
    } catch (e) {}
}

// ============================================================================
// CBPeripheralManager - BLE Advertisement
// ============================================================================

const CBPeripheralManager = ObjC.classes.CBPeripheralManager;
if (CBPeripheralManager) {
    log(WHITE, 'INIT', '[+] Found CBPeripheralManager');
    
    try {
        Interceptor.attach(CBPeripheralManager['- startAdvertising:'].implementation, {
            onEnter: function(args) {
                const advData = new ObjC.Object(args[2]);
                log(CYAN, 'BLE', '==== CBPeripheralManager startAdvertising: ====');
                log(CYAN, 'BLE', '  Data: ' + advData);
                try {
                    const keys = advData.allKeys();
                    for (var i = 0; i < keys.count(); i++) {
                        const key = keys.objectAtIndex_(i);
                        const value = advData.objectForKey_(key);
                        log(CYAN, 'BLE', '    ' + key + ': ' + value);
                    }
                } catch (e) {}
            }
        });
        log(WHITE, 'INIT', '    Hooked: startAdvertising:');
    } catch (e) {}
}

// ============================================================================
// Low-level socket operations
// ============================================================================

// bind()
try {
    const bind_fn = Module.findExportByName(null, 'bind');
    if (bind_fn) {
        Interceptor.attach(bind_fn, {
            onEnter: function(args) {
                this.fd = args[0].toInt32();
                this.addr = args[1];
                this.addrlen = args[2].toInt32();
            },
            onLeave: function(retval) {
                if (this.addrlen === 28 && retval.toInt32() === 0) {
                    // IPv6 sockaddr
                    try {
                        const port = (this.addr.add(2).readU8() << 8) | this.addr.add(3).readU8();
                        if (port === 8770 || port === 8771) {
                            log(RED, 'BIND', '==== bind(fd=' + this.fd + ', port=' + port + ') SUCCESS ====');
                        }
                    } catch (e) {}
                }
            }
        });
        log(WHITE, 'INIT', '[+] Hooked bind()');
    }
} catch (e) {
    log(RED, 'INIT', '[-] Failed to hook bind');
}

// listen()
try {
    const listen_fn = Module.findExportByName(null, 'listen');
    if (listen_fn) {
        Interceptor.attach(listen_fn, {
            onEnter: function(args) {
                const fd = args[0].toInt32();
                const backlog = args[1].toInt32();
                log(BLUE, 'LISTEN', 'listen(fd=' + fd + ', backlog=' + backlog + ')');
            }
        });
        log(WHITE, 'INIT', '[+] Hooked listen()');
    }
} catch (e) {}

// accept()
try {
    const accept_fn = Module.findExportByName(null, 'accept');
    if (accept_fn) {
        Interceptor.attach(accept_fn, {
            onEnter: function(args) {
                this.fd = args[0].toInt32();
            },
            onLeave: function(retval) {
                var newFd = retval.toInt32();
                if (newFd > 0) {
                    log(YELLOW, 'ACCEPT', '==== accept(fd=' + this.fd + ') = ' + newFd + ' NEW CONNECTION! ====');
                }
            }
        });
        log(WHITE, 'INIT', '[+] Hooked accept()');
    }
} catch (e) {}

console.log(GREEN + '\n[READY] Discovery trace active' + RESET);
console.log(CYAN + '[ACTION] Now toggle AirDrop visibility:' + RESET);
console.log(CYAN + '  1. Open Finder -> AirDrop' + RESET);
console.log(CYAN + '  2. Change "Allow me to be discovered by" to "Everyone"' + RESET);
console.log(CYAN + '  Or run: defaults write com.apple.sharingd DiscoverableMode -int 2' + RESET);
console.log(CYAN + '\n  Then try sending from iPhone!\n' + RESET);
