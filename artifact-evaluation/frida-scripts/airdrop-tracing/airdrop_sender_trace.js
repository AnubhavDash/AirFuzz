/*
 * AirDrop Sender Flow Tracer
 * ==========================
 * Traces the complete send flow in sharingd:
 *   1. Discovery (finding receivers)
 *   2. Connection establishment
 *   3. /Discover, /Ask, /Upload requests
 *
 * Usage:
 *   frida -n sharingd -l airdrop_sender_trace.js
 *
 * Then trigger AirDrop send from Finder or any app.
 */

const DEBUG = true;

function log(msg) {
    console.log(`[AirDrop] ${msg}`);
}

function dumpHex(data, maxLen = 256) {
    if (!data || data.length === 0) return "(empty)";
    const len = Math.min(data.length, maxLen);
    let hex = "";
    for (let i = 0; i < len; i++) {
        hex += ("0" + data[i].toString(16)).slice(-2) + " ";
        if ((i + 1) % 16 === 0) hex += "\n";
    }
    if (data.length > maxLen) hex += `... (${data.length - maxLen} more bytes)`;
    return hex;
}

function nsDataToBytes(nsData) {
    if (!nsData || nsData.isNull()) return null;
    const length = nsData.length();
    if (length === 0) return new Uint8Array(0);
    const bytes = new Uint8Array(length);
    nsData.getBytes_length_(bytes, length);
    return bytes;
}

function dumpPlist(data) {
    try {
        const NSPropertyListSerialization = ObjC.classes.NSPropertyListSerialization;
        const plist = NSPropertyListSerialization.propertyListWithData_options_format_error_(
            data, 0, NULL, NULL
        );
        if (plist) {
            return plist.toString();
        }
    } catch (e) {}
    return "(binary data)";
}

// ============================================================================
// SDAirDropClient - Main sender class
// ============================================================================

if (ObjC.classes.SDAirDropClient) {
    const SDAirDropClient = ObjC.classes.SDAirDropClient;
    
    // Initialization
    Interceptor.attach(SDAirDropClient["- initWithPerson:items:forDiscovery:"].implementation, {
        onEnter: function(args) {
            this.person = ObjC.Object(args[2]);
            this.items = ObjC.Object(args[3]);
            this.forDiscovery = args[4];
            log("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
            log("SDAirDropClient.initWithPerson:items:forDiscovery:");
            log(`  Person: ${this.person}`);
            log(`  Items: ${this.items}`);
            log(`  ForDiscovery: ${this.forDiscovery}`);
        },
        onLeave: function(retval) {
            log(`  -> Client created: ${retval}`);
        }
    });
    
    // Start sending
    Interceptor.attach(SDAirDropClient["- startSending"].implementation, {
        onEnter: function(args) {
            log("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
            log("SDAirDropClient.startSending");
            const self = ObjC.Object(args[0]);
            log(`  Self: ${self}`);
        }
    });
    
    // Create connection
    if (SDAirDropClient["- createConnection"]) {
        Interceptor.attach(SDAirDropClient["- createConnection"].implementation, {
            onEnter: function(args) {
                log("SDAirDropClient.createConnection");
            },
            onLeave: function(retval) {
                log(`  -> Connection: ${retval}`);
            }
        });
    }
    
    // Send request (generic)
    if (SDAirDropClient["- sendRequest:"]) {
        Interceptor.attach(SDAirDropClient["- sendRequest:"].implementation, {
            onEnter: function(args) {
                const request = ObjC.Object(args[2]);
                log("━━━ SDAirDropClient.sendRequest: ━━━");
                log(`  Request: ${request}`);
                if (request && request.URL) {
                    log(`  URL: ${request.URL()}`);
                }
                if (request && request.HTTPBody) {
                    const body = request.HTTPBody();
                    if (body) {
                        log(`  Body size: ${body.length()} bytes`);
                        if (DEBUG) {
                            log(`  Body plist: ${dumpPlist(body)}`);
                        }
                    }
                }
            }
        });
    }
    
    // Discover body data
    if (SDAirDropClient["- discoverBodyDataInFormat:"]) {
        Interceptor.attach(SDAirDropClient["- discoverBodyDataInFormat:"].implementation, {
            onEnter: function(args) {
                this.format = args[2];
                log("SDAirDropClient.discoverBodyDataInFormat:");
                log(`  Format: ${this.format}`);
            },
            onLeave: function(retval) {
                const data = ObjC.Object(retval);
                if (data && !data.isNull()) {
                    log(`  -> Discover body (${data.length()} bytes):`);
                    log(`     ${dumpPlist(data)}`);
                }
            }
        });
    }
    
    // Parse discover response
    if (SDAirDropClient["- parseDiscoverResponse:"]) {
        Interceptor.attach(SDAirDropClient["- parseDiscoverResponse:"].implementation, {
            onEnter: function(args) {
                const response = ObjC.Object(args[2]);
                log("SDAirDropClient.parseDiscoverResponse:");
                log(`  Response: ${response}`);
            }
        });
    }
    
    // Ask body data
    if (SDAirDropClient["- askBodyDataInFormat:"]) {
        Interceptor.attach(SDAirDropClient["- askBodyDataInFormat:"].implementation, {
            onEnter: function(args) {
                log("SDAirDropClient.askBodyDataInFormat:");
            },
            onLeave: function(retval) {
                const data = ObjC.Object(retval);
                if (data && !data.isNull()) {
                    log(`  -> Ask body (${data.length()} bytes):`);
                    log(`     ${dumpPlist(data)}`);
                }
            }
        });
    }
    
    // Parse ask response  
    if (SDAirDropClient["- parseAskResponse:"]) {
        Interceptor.attach(SDAirDropClient["- parseAskResponse:"].implementation, {
            onEnter: function(args) {
                const response = ObjC.Object(args[2]);
                log("SDAirDropClient.parseAskResponse:");
                log(`  Response: ${response}`);
            }
        });
    }
    
    // Start zipping/archiving
    if (SDAirDropClient["- startZipping"]) {
        Interceptor.attach(SDAirDropClient["- startZipping"].implementation, {
            onEnter: function(args) {
                log("SDAirDropClient.startZipping - Creating CPIO archive");
            }
        });
    }
    
    // Finish operation
    if (SDAirDropClient["- finishOperation"]) {
        Interceptor.attach(SDAirDropClient["- finishOperation"].implementation, {
            onEnter: function(args) {
                log("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
                log("SDAirDropClient.finishOperation - Transfer complete");
            }
        });
    }
    
    // Did finish loading
    if (SDAirDropClient["- didFinishLoading"]) {
        Interceptor.attach(SDAirDropClient["- didFinishLoading"].implementation, {
            onEnter: function(args) {
                log("SDAirDropClient.didFinishLoading - Success!");
            }
        });
    }
    
    // URLSession delegate for tracking actual HTTP
    if (SDAirDropClient["- URLSession:task:didSendBodyData:totalBytesSent:totalBytesExpectedToSend:"]) {
        Interceptor.attach(SDAirDropClient["- URLSession:task:didSendBodyData:totalBytesSent:totalBytesExpectedToSend:"].implementation, {
            onEnter: function(args) {
                const sent = args[4];
                const total = args[5];
                const expected = args[6];
                log(`Upload progress: ${sent}/${expected} bytes`);
            }
        });
    }
    
    log("✓ Hooked SDAirDropClient");
} else {
    log("✗ SDAirDropClient not found");
}

// ============================================================================
// SFAirDropDiscoveryController - Discovery handling
// ============================================================================

if (ObjC.classes.SFAirDropDiscoveryController) {
    const Controller = ObjC.classes.SFAirDropDiscoveryController;
    
    // Start discovery
    if (Controller["- startDiscoveryWithOptions:timeout:queue:"]) {
        Interceptor.attach(Controller["- startDiscoveryWithOptions:timeout:queue:"].implementation, {
            onEnter: function(args) {
                const options = ObjC.Object(args[2]);
                const timeout = args[3];
                log("━━━ Discovery Started ━━━");
                log("SFAirDropDiscoveryController.startDiscoveryWithOptions:");
                log(`  Options: ${options}`);
                log(`  Timeout: ${timeout}`);
            }
        });
    }
    
    // Browser found service
    if (Controller["- browserFoundService:moreComing:"]) {
        Interceptor.attach(Controller["- browserFoundService:moreComing:"].implementation, {
            onEnter: function(args) {
                const service = ObjC.Object(args[2]);
                const more = args[3];
                log("━━━ Service Found ━━━");
                log("SFAirDropDiscoveryController.browserFoundService:");
                log(`  Service: ${service}`);
                log(`  More coming: ${more}`);
                if (service) {
                    try {
                        log(`  Name: ${service.name()}`);
                        log(`  Type: ${service.type()}`);
                        log(`  Domain: ${service.domain()}`);
                    } catch(e) {}
                }
            }
        });
    }
    
    // Resolve person from service
    if (Controller["- resolvePersonFromService:completionHandler:"]) {
        Interceptor.attach(Controller["- resolvePersonFromService:completionHandler:"].implementation, {
            onEnter: function(args) {
                const service = ObjC.Object(args[2]);
                log("SFAirDropDiscoveryController.resolvePersonFromService:");
                log(`  Service: ${service}`);
            }
        });
    }
    
    // Person discovered
    if (Controller["- personDiscovered:"]) {
        Interceptor.attach(Controller["- personDiscovered:"].implementation, {
            onEnter: function(args) {
                const person = ObjC.Object(args[2]);
                log("━━━ Person Discovered ━━━");
                log("SFAirDropDiscoveryController.personDiscovered:");
                log(`  Person: ${person}`);
            }
        });
    }
    
    log("✓ Hooked SFAirDropDiscoveryController");
}

// ============================================================================
// NSNetServiceBrowser - Bonjour browsing
// ============================================================================

if (ObjC.classes.NSNetServiceBrowser) {
    const Browser = ObjC.classes.NSNetServiceBrowser;
    
    Interceptor.attach(Browser["- searchForServicesOfType:inDomain:"].implementation, {
        onEnter: function(args) {
            const type = ObjC.Object(args[2]);
            const domain = ObjC.Object(args[3]);
            log("NSNetServiceBrowser.searchForServicesOfType:inDomain:");
            log(`  Type: ${type}`);
            log(`  Domain: ${domain}`);
        }
    });
    
    if (Browser["- setIncludesPeerToPeer:"]) {
        Interceptor.attach(Browser["- setIncludesPeerToPeer:"].implementation, {
            onEnter: function(args) {
                const p2p = args[2];
                log(`NSNetServiceBrowser.setIncludesPeerToPeer: ${p2p}`);
            }
        });
    }
    
    log("✓ Hooked NSNetServiceBrowser");
}

// ============================================================================
// NSNetService - Service resolution
// ============================================================================

if (ObjC.classes.NSNetService) {
    const Service = ObjC.classes.NSNetService;
    
    Interceptor.attach(Service["- resolveWithTimeout:"].implementation, {
        onEnter: function(args) {
            const self = ObjC.Object(args[0]);
            const timeout = args[2];
            log("NSNetService.resolveWithTimeout:");
            log(`  Service: ${self.name()} (${self.type()})`);
            log(`  Timeout: ${timeout}`);
        }
    });
    
    log("✓ Hooked NSNetService");
}

// ============================================================================
// NSURLSession - HTTP/S requests
// ============================================================================

if (ObjC.classes.NSURLSession) {
    // Track dataTaskWithRequest
    const originalMethod = ObjC.classes.NSURLSession["- dataTaskWithRequest:completionHandler:"];
    if (originalMethod) {
        Interceptor.attach(originalMethod.implementation, {
            onEnter: function(args) {
                const request = ObjC.Object(args[2]);
                if (request) {
                    const url = request.URL();
                    const urlStr = url ? url.absoluteString().toString() : "";
                    
                    // Only log AirDrop-related requests
                    if (urlStr.includes("Discover") || urlStr.includes("Ask") || urlStr.includes("Upload")) {
                        log("━━━ HTTP Request ━━━");
                        log(`NSURLSession.dataTaskWithRequest:`);
                        log(`  URL: ${urlStr}`);
                        log(`  Method: ${request.HTTPMethod()}`);
                        
                        const headers = request.allHTTPHeaderFields();
                        if (headers) {
                            log(`  Headers: ${headers}`);
                        }
                        
                        const body = request.HTTPBody();
                        if (body) {
                            log(`  Body size: ${body.length()} bytes`);
                            if (body.length() < 2000) {
                                log(`  Body: ${dumpPlist(body)}`);
                            }
                        }
                    }
                }
            }
        });
    }
    
    log("✓ Hooked NSURLSession");
}

// ============================================================================
// TLS/SecTrust for connection details
// ============================================================================

if (ObjC.classes.SDAirDropConnection) {
    const Conn = ObjC.classes.SDAirDropConnection;
    
    if (Conn["- initWithHost:port:interface:"]) {
        Interceptor.attach(Conn["- initWithHost:port:interface:"].implementation, {
            onEnter: function(args) {
                const host = ObjC.Object(args[2]);
                const port = args[3];
                const iface = ObjC.Object(args[4]);
                log("━━━ Connection Init ━━━");
                log("SDAirDropConnection.initWithHost:port:interface:");
                log(`  Host: ${host}`);
                log(`  Port: ${port}`);
                log(`  Interface: ${iface}`);
            }
        });
    }
    
    if (Conn["- connect"]) {
        Interceptor.attach(Conn["- connect"].implementation, {
            onEnter: function(args) {
                log("SDAirDropConnection.connect");
            },
            onLeave: function(retval) {
                log(`  -> Result: ${retval}`);
            }
        });
    }
    
    log("✓ Hooked SDAirDropConnection");
}

// ============================================================================
// CPIO Archive creation
// ============================================================================

if (ObjC.classes.SDAirDropCompressor) {
    const Compressor = ObjC.classes.SDAirDropCompressor;
    
    if (Compressor["- compressedStreamForItems:"]) {
        Interceptor.attach(Compressor["- compressedStreamForItems:"].implementation, {
            onEnter: function(args) {
                const items = ObjC.Object(args[2]);
                log("SDAirDropCompressor.compressedStreamForItems:");
                log(`  Items: ${items}`);
            }
        });
    }
    
    log("✓ Hooked SDAirDropCompressor");
}

if (ObjC.classes.SFBOMCopier) {
    const Copier = ObjC.classes.SFBOMCopier;
    
    if (Copier["- writeFileData:toPath:fileInfo:"]) {
        Interceptor.attach(Copier["- writeFileData:toPath:fileInfo:"].implementation, {
            onEnter: function(args) {
                const path = ObjC.Object(args[3]);
                log("SFBOMCopier.writeFileData:toPath:");
                log(`  Path: ${path}`);
            }
        });
    }
    
    log("✓ Hooked SFBOMCopier");
}

// ============================================================================
// Socket level tracing
// ============================================================================

const connect = Module.findExportByName(null, "connect");
if (connect) {
    Interceptor.attach(connect, {
        onEnter: function(args) {
            const sockfd = args[0].toInt32();
            const addr = args[1];
            const addrlen = args[2].toInt32();
            
            // Check if IPv6
            const family = addr.readU8();
            if (family === 30) { // AF_INET6
                const port = addr.add(2).readU16() >> 8 | (addr.add(2).readU16() & 0xff) << 8;
                
                // AirDrop ports
                if (port === 8770 || port === 8771) {
                    const ip = [];
                    for (let i = 0; i < 16; i++) {
                        ip.push(addr.add(8 + i).readU8());
                    }
                    const ipStr = formatIPv6(ip);
                    log("━━━ Socket Connect ━━━");
                    log(`connect() to ${ipStr}:${port}`);
                }
            }
        },
        onLeave: function(retval) {
            // Log result if it was an AirDrop connection
        }
    });
    log("✓ Hooked connect()");
}

function formatIPv6(bytes) {
    let parts = [];
    for (let i = 0; i < 16; i += 2) {
        parts.push(((bytes[i] << 8) | bytes[i+1]).toString(16));
    }
    return parts.join(':').replace(/(^|:)0(:0)+(:|$)/, '$1::$3').replace(/:{3,}/, '::');
}

// ============================================================================
// Summary
// ============================================================================

log("");
log("═══════════════════════════════════════════════════════════════");
log("AirDrop Sender Tracer Active");
log("═══════════════════════════════════════════════════════════════");
log("");
log("Now trigger an AirDrop send:");
log("  1. Open Finder");
log("  2. Right-click a file > Share > AirDrop");
log("  3. Select a recipient");
log("");
log("Tracing: Discovery, Connection, Discover/Ask/Upload requests");
log("");
