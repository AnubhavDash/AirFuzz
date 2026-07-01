/*
 * AirDrop Server/Receiver Complete Trace
 * ========================================
 * Monitors all functions called when acting as AirDrop server
 * to receive files from iPhone
 * 
 * Usage: frida -n sharingd -l airdrop_server_trace.js
 */

const RED = '\x1b[31m';
const GREEN = '\x1b[32m';
const YELLOW = '\x1b[33m';
const BLUE = '\x1b[34m';
const MAGENTA = '\x1b[35m';
const CYAN = '\x1b[36m';
const RESET = '\x1b[0m';

function log(color, tag, msg) {
    const ts = new Date().toISOString().substr(11, 12);
    console.log(`${color}[${ts}][${tag}]${RESET} ${msg}`);
}

function hexdumpSmall(ptr, len) {
    if (!ptr || len <= 0) return '';
    try {
        const bytes = Memory.readByteArray(ptr, Math.min(len, 64));
        return hexdump(bytes, {offset: 0, length: Math.min(len, 64), header: false, ansi: true});
    } catch (e) {
        return `<error: ${e}>`;
    }
}

if (!ObjC.available) {
    console.log('[-] ObjC not available');
} else {
    console.log(GREEN + '\n═══════════════════════════════════════════════════════════════' + RESET);
    console.log(GREEN + '  AirDrop Server/Receiver Trace - Monitoring Connection Flow' + RESET);
    console.log(GREEN + '═══════════════════════════════════════════════════════════════\n' + RESET);
    
    // =========================================================================
    // Server/Listener Setup - What creates the listening socket
    // =========================================================================
    
    const SDAirDropTransfer = ObjC.classes.SDAirDropTransfer;
    const SDAirDropConnection = ObjC.classes.SDAirDropConnection;
    const SDAirDropServer = ObjC.classes.SDAirDropServer;
    
    // Check if SDAirDropServer exists (it handles the TCP listener)
    if (SDAirDropServer) {
        console.log(CYAN + '[+] Found SDAirDropServer class' + RESET);
        
        // Hook server startup
        if (SDAirDropServer['- startServer']) {
            Interceptor.attach(SDAirDropServer['- startServer'].implementation, {
                onEnter(args) {
                    log(GREEN, 'SERVER', '████ startServer called - AirDrop listener starting ████');
                }
            });
        }
        
        if (SDAirDropServer['- stopServer']) {
            Interceptor.attach(SDAirDropServer['- stopServer'].implementation, {
                onEnter(args) {
                    log(RED, 'SERVER', '████ stopServer called - AirDrop listener stopping ████');
                }
            });
        }
    }
    
    // =========================================================================
    // Connection Acceptance - When a sender connects
    // =========================================================================
    
    // This is called when a new connection is accepted
    if (SDAirDropConnection['+ connectionWithRequest:socket:']) {
        Interceptor.attach(SDAirDropConnection['+ connectionWithRequest:socket:'].implementation, {
            onEnter(args) {
                log(CYAN, 'CONN', '══════════════════════════════════════════════════════════');
                log(CYAN, 'CONN', '████ NEW CONNECTION ACCEPTED ████');
                try {
                    const request = new ObjC.Object(args[2]);
                    const socket = new ObjC.Object(args[3]);
                    log(CYAN, 'CONN', `Request: ${request}`);
                    log(CYAN, 'CONN', `Socket: ${socket}`);
                } catch (e) {}
            }
        });
    }
    
    // Alternative init method
    if (SDAirDropConnection['- initWithRequest:socket:']) {
        Interceptor.attach(SDAirDropConnection['- initWithRequest:socket:'].implementation, {
            onEnter(args) {
                log(CYAN, 'CONN', '████ SDAirDropConnection initialized ████');
            }
        });
    }
    
    // =========================================================================
    // Request Handling - HTTP request routing
    // =========================================================================
    
    Interceptor.attach(SDAirDropConnection['- didReceiveRequest:'].implementation, {
        onEnter(args) {
            const request = new ObjC.Object(args[2]);
            log(BLUE, 'REQUEST', '──────────────────────────────────────────────────────');
            log(BLUE, 'REQUEST', 'didReceiveRequest: called');
            try {
                if (request.$className) {
                    log(BLUE, 'REQUEST', `Class: ${request.$className}`);
                }
                // Try multiple ways to get URL
                if (request.URL) {
                    const url = request.URL();
                    log(BLUE, 'REQUEST', `URL: ${url}`);
                    if (url && url.path) {
                        log(BLUE, 'REQUEST', `Path: ${url.path()}`);
                    }
                }
                if (request.HTTPMethod) {
                    log(BLUE, 'REQUEST', `Method: ${request.HTTPMethod()}`);
                }
            } catch (e) {
                log(RED, 'REQUEST', `Error getting request info: ${e}`);
            }
        }
    });
    
    // =========================================================================
    // /Discover Phase - Device discovery
    // =========================================================================
    
    Interceptor.attach(SDAirDropConnection['- parseDiscoverRequest'].implementation, {
        onEnter(args) {
            log(GREEN, 'DISCOVER', '════════════════════════════════════════════════════');
            log(GREEN, 'DISCOVER', '>>> Phase 1: parseDiscoverRequest');
            this.self = new ObjC.Object(args[0]);
        },
        onLeave(retval) {
            log(GREEN, 'DISCOVER', `Parse result: ${retval}`);
            try {
                // Read parsed sender info
                const self = this.self;
                const senderName = self.valueForKey_('senderComputerName');
                const senderModel = self.valueForKey_('senderModelName');
                if (senderName) log(GREEN, 'DISCOVER', `Sender: ${senderName}`);
                if (senderModel) log(GREEN, 'DISCOVER', `Model: ${senderModel}`);
            } catch (e) {}
        }
    });
    
    Interceptor.attach(SDAirDropConnection['- handleDiscoverRequest'].implementation, {
        onEnter(args) {
            log(GREEN, 'DISCOVER', 'handleDiscoverRequest - validating sender');
        }
    });
    
    Interceptor.attach(SDAirDropConnection['- sendDiscoverResponse:forKnownAlias:'].implementation, {
        onEnter(args) {
            log(GREEN, 'DISCOVER', 'sendDiscoverResponse - sending our identity');
        }
    });
    
    // =========================================================================
    // /Ask Phase - Permission request
    // =========================================================================
    
    Interceptor.attach(SDAirDropConnection['- parseAskRequest'].implementation, {
        onEnter(args) {
            log(YELLOW, 'ASK', '════════════════════════════════════════════════════════');
            log(YELLOW, 'ASK', '>>> Phase 2: parseAskRequest - receiving file info');
            this.self = new ObjC.Object(args[0]);
        },
        onLeave(retval) {
            log(YELLOW, 'ASK', `Parse result: ${retval}`);
            try {
                const self = this.self;
                const files = self.valueForKey_('files');
                if (files) {
                    log(YELLOW, 'ASK', `Files array: ${files}`);
                    const count = files.count();
                    log(YELLOW, 'ASK', `Number of files: ${count}`);
                    for (let i = 0; i < count; i++) {
                        const file = files.objectAtIndex_(i);
                        const name = file.valueForKey_('FileName');
                        const size = file.valueForKey_('FileSize');
                        log(YELLOW, 'ASK', `  File ${i+1}: ${name} (${size} bytes)`);
                    }
                }
            } catch (e) {
                log(RED, 'ASK', `Error reading files: ${e}`);
            }
        }
    });
    
    Interceptor.attach(SDAirDropConnection['- handleAskRequest'].implementation, {
        onEnter(args) {
            log(YELLOW, 'ASK', 'handleAskRequest - showing UI/deciding to accept');
        }
    });
    
    if (SDAirDropConnection['- sendAskResponse:']) {
        Interceptor.attach(SDAirDropConnection['- sendAskResponse:'].implementation, {
            onEnter(args) {
                const accept = args[2];
                log(YELLOW, 'ASK', `sendAskResponse: ${accept ? 'ACCEPTED' : 'REJECTED'}`);
            }
        });
    }
    
    // =========================================================================
    // /Upload Phase - File transfer
    // =========================================================================
    
    Interceptor.attach(SDAirDropConnection['- startReceivingBody:error:'].implementation, {
        onEnter(args) {
            log(RED, 'UPLOAD', '════════════════════════════════════════════════════════');
            log(RED, 'UPLOAD', '>>> Phase 3: startReceivingBody - preparing to receive');
        },
        onLeave(retval) {
            log(RED, 'UPLOAD', `Result: ${retval}`);
        }
    });
    
    Interceptor.attach(SDAirDropConnection['- startReceivingFile:error:'].implementation, {
        onEnter(args) {
            log(RED, 'UPLOAD', '████ startReceivingFile - FILE RECEIVE STARTED ████');
            try {
                const self = new ObjC.Object(args[0]);
                const dest = self.destination ? self.destination() : null;
                if (dest) log(RED, 'UPLOAD', `Destination: ${dest}`);
            } catch (e) {}
        },
        onLeave(retval) {
            log(RED, 'UPLOAD', `Result: ${retval}`);
        }
    });
    
    Interceptor.attach(SDAirDropConnection['- makeDestinationDirectory'].implementation, {
        onEnter(args) {
            log(MAGENTA, 'DEST', 'makeDestinationDirectory - creating output folder');
        },
        onLeave(retval) {
            log(MAGENTA, 'DEST', `Created: ${retval}`);
            try {
                const self = new ObjC.Object(args[0]);
                const dest = self.destination ? self.destination() : null;
                if (dest) log(MAGENTA, 'DEST', `Path: ${dest}`);
            } catch (e) {}
        }
    });
    
    // =========================================================================
    // Stream Events - Data arrival
    // =========================================================================
    
    let streamEventCount = 0;
    Interceptor.attach(SDAirDropConnection['- handleReadStreamEvent:event:'].implementation, {
        onEnter(args) {
            streamEventCount++;
            // Only log periodically to avoid spam
            if (streamEventCount === 1 || streamEventCount % 10 === 0) {
                log(BLUE, 'STREAM', `handleReadStreamEvent (call #${streamEventCount})`);
            }
        }
    });
    
    // =========================================================================
    // Decompression - CPIO/Gzip handling
    // =========================================================================
    
    const SDAirDropCompressor = ObjC.classes.SDAirDropCompressor;
    if (SDAirDropCompressor) {
        Interceptor.attach(SDAirDropCompressor['- initWithReadStream:writeStream:'].implementation, {
            onEnter(args) {
                log(MAGENTA, 'CPIO', 'SDAirDropCompressor init - setting up decompression');
            }
        });
        
        Interceptor.attach(SDAirDropCompressor['- executeReadWithAdaptiveCompression'].implementation, {
            onEnter(args) {
                log(MAGENTA, 'CPIO', 'executeReadWithAdaptiveCompression - decompressing');
            },
            onLeave(retval) {
                log(MAGENTA, 'CPIO', `Decompression result: ${retval}`);
            }
        });
    }
    
    // =========================================================================
    // Transfer Completion
    // =========================================================================
    
    Interceptor.attach(SDAirDropConnection['- finishOperation'].implementation, {
        onEnter(args) {
            log(GREEN, 'DONE', '════════════════════════════════════════════════════════');
            log(GREEN, 'DONE', '████ finishOperation - TRANSFER COMPLETE ████');
        }
    });
    
    // =========================================================================
    // Socket/Network Layer - Disabled to avoid crashes
    // =========================================================================
    
    /*
    // Hook CFSocket events to see raw connection
    const CFSocketCreateWithNative = Module.findExportByName('CoreFoundation', 'CFSocketCreateWithNative');
    if (CFSocketCreateWithNative) {
        Interceptor.attach(CFSocketCreateWithNative, {
            onEnter(args) {
                const fd = args[1].toInt32();
                log(CYAN, 'SOCKET', `CFSocketCreateWithNative fd=${fd}`);
            }
        });
    }
    */
    
    // =========================================================================
    // TLS/SSL Handshake
    // =========================================================================
    
    /*
    const SSLHandshake = Module.findExportByName('Security', 'SSLHandshake');
    if (SSLHandshake) {
        Interceptor.attach(SSLHandshake, {
            onEnter(args) {
                log(CYAN, 'TLS', 'SSLHandshake starting');
            },
            onLeave(retval) {
                const result = retval.toInt32();
                if (result === 0) {
                    log(GREEN, 'TLS', 'SSLHandshake SUCCESS');
                } else if (result === -9805) {
                    log(YELLOW, 'TLS', 'SSLHandshake in progress...');
                } else {
                    log(RED, 'TLS', `SSLHandshake result: ${result}`);
                }
            }
        });
    }
    */
    
    // =========================================================================
    // BLE/AWDL Triggers
    // =========================================================================
    
    // These might trigger AWDL activation
    const SFAirDropDiscoveryController = ObjC.classes.SFAirDropDiscoveryController;
    if (SFAirDropDiscoveryController) {
        if (SFAirDropDiscoveryController['- setDiscoverable:']) {
            Interceptor.attach(SFAirDropDiscoveryController['- setDiscoverable:'].implementation, {
                onEnter(args) {
                    const discoverable = args[2];
                    log(GREEN, 'DISC', `setDiscoverable: ${discoverable}`);
                }
            });
        }
        
        if (SFAirDropDiscoveryController['- startBrowsing']) {
            Interceptor.attach(SFAirDropDiscoveryController['- startBrowsing'].implementation, {
                onEnter(args) {
                    log(GREEN, 'DISC', 'startBrowsing - looking for nearby devices');
                }
            });
        }
    }
    
    console.log(GREEN + '\n[READY] Server trace active - waiting for incoming connections...' + RESET);
    console.log(CYAN + '[TIP] Now try sending a file from your iPhone to this Mac' + RESET);
    console.log(CYAN + '[TIP] Make sure AirDrop is set to "Everyone" in System Preferences\n' + RESET);
}
