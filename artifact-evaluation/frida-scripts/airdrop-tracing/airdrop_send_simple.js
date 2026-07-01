/*
 * AirDrop Sender Tracer (Simplified)
 * ===================================
 * Traces the AirDrop send flow in sharingd
 *
 * Usage:
 *   sudo frida -n sharingd -l airdrop_send_simple.js
 *
 * Then: Right-click file > Share > AirDrop
 */

function log(msg) {
    console.log("[AirDrop] " + msg);
}

function dumpPlist(nsdata) {
    if (!nsdata || nsdata.isNull()) return "(null)";
    try {
        var NSPropertyListSerialization = ObjC.classes.NSPropertyListSerialization;
        var plist = NSPropertyListSerialization.propertyListWithData_options_format_error_(
            nsdata, 0, NULL, NULL
        );
        if (plist) {
            return plist.toString();
        }
    } catch (e) {
        return "(parse error: " + e + ")";
    }
    return "(binary)";
}

log("Starting AirDrop tracer...");

// ============================================================================
// SFAirDropDiscoveryController - Finding receivers
// ============================================================================

var DiscoveryController = ObjC.classes.SFAirDropDiscoveryController;
if (DiscoveryController) {
    
    // Start discovery
    var startDiscovery = DiscoveryController["- startDiscoveryWithOptions:timeout:queue:"];
    if (startDiscovery) {
        Interceptor.attach(startDiscovery.implementation, {
            onEnter: function(args) {
                var opts = ObjC.Object(args[2]);
                log("═══════════════════════════════════════════════════════════");
                log("DISCOVERY STARTED");
                log("  Options: " + opts);
            }
        });
    }
    
    // Browser delegate - service found
    var browserFound = DiscoveryController["- browserFoundService:moreComing:"];
    if (browserFound) {
        Interceptor.attach(browserFound.implementation, {
            onEnter: function(args) {
                var service = ObjC.Object(args[2]);
                log("───────────────────────────────────────────────────────────");
                log("SERVICE FOUND");
                if (service) {
                    try {
                        log("  Name: " + service.name());
                        log("  Type: " + service.type());
                        log("  Domain: " + service.domain());
                        log("  Port: " + service.port());
                        log("  HostName: " + service.hostName());
                    } catch(e) {}
                }
            }
        });
    }
    
    // Service resolved
    var browserResolved = DiscoveryController["- browserResolvedService:"];
    if (browserResolved) {
        Interceptor.attach(browserResolved.implementation, {
            onEnter: function(args) {
                var service = ObjC.Object(args[2]);
                log("SERVICE RESOLVED");
                if (service) {
                    try {
                        log("  Name: " + service.name());
                        log("  Port: " + service.port());
                        log("  HostName: " + service.hostName());
                        var addrs = service.addresses();
                        if (addrs) {
                            log("  Addresses count: " + addrs.count());
                        }
                    } catch(e) {}
                }
            }
        });
    }
    
    // Person discovered (after resolving)
    var personDiscovered = DiscoveryController["- personDiscovered:"];
    if (personDiscovered) {
        Interceptor.attach(personDiscovered.implementation, {
            onEnter: function(args) {
                var person = ObjC.Object(args[2]);
                log("───────────────────────────────────────────────────────────");
                log("PERSON DISCOVERED");
                log("  " + person);
            }
        });
    }
    
    log("✓ Hooked SFAirDropDiscoveryController");
}

// ============================================================================
// SDAirDropClient - Sending files
// ============================================================================

var AirDropClient = ObjC.classes.SDAirDropClient;
if (AirDropClient) {
    
    // Init with person
    var initMethod = AirDropClient["- initWithPerson:items:forDiscovery:"];
    if (initMethod) {
        Interceptor.attach(initMethod.implementation, {
            onEnter: function(args) {
                var person = ObjC.Object(args[2]);
                var items = ObjC.Object(args[3]);
                log("═══════════════════════════════════════════════════════════");
                log("AIRDROP CLIENT INIT");
                log("  Person: " + person);
                log("  Items: " + items);
            }
        });
    }
    
    // Start sending
    var startSending = AirDropClient["- startSending"];
    if (startSending) {
        Interceptor.attach(startSending.implementation, {
            onEnter: function(args) {
                log("───────────────────────────────────────────────────────────");
                log("START SENDING");
            }
        });
    }
    
    // Discover body
    var discoverBody = AirDropClient["- discoverBodyDataInFormat:"];
    if (discoverBody) {
        Interceptor.attach(discoverBody.implementation, {
            onEnter: function(args) {
                log("Creating /Discover body...");
            },
            onLeave: function(retval) {
                var data = ObjC.Object(retval);
                if (data && !data.isNull()) {
                    log("───────────────────────────────────────────────────────────");
                    log("/DISCOVER REQUEST BODY (" + data.length() + " bytes):");
                    log(dumpPlist(data));
                }
            }
        });
    }
    
    // Parse discover response
    var parseDiscover = AirDropClient["- parseDiscoverResponse:"];
    if (parseDiscover) {
        Interceptor.attach(parseDiscover.implementation, {
            onEnter: function(args) {
                var response = ObjC.Object(args[2]);
                log("───────────────────────────────────────────────────────────");
                log("/DISCOVER RESPONSE:");
                log("  " + response);
            }
        });
    }
    
    // Ask body
    var askBody = AirDropClient["- askBodyDataInFormat:"];
    if (askBody) {
        Interceptor.attach(askBody.implementation, {
            onEnter: function(args) {
                log("Creating /Ask body...");
            },
            onLeave: function(retval) {
                var data = ObjC.Object(retval);
                if (data && !data.isNull()) {
                    log("───────────────────────────────────────────────────────────");
                    log("/ASK REQUEST BODY (" + data.length() + " bytes):");
                    log(dumpPlist(data));
                }
            }
        });
    }
    
    // Parse ask response
    var parseAsk = AirDropClient["- parseAskResponse:"];
    if (parseAsk) {
        Interceptor.attach(parseAsk.implementation, {
            onEnter: function(args) {
                var response = ObjC.Object(args[2]);
                log("───────────────────────────────────────────────────────────");
                log("/ASK RESPONSE:");
                log("  " + response);
            }
        });
    }
    
    // Start zipping
    var startZipping = AirDropClient["- startZipping"];
    if (startZipping) {
        Interceptor.attach(startZipping.implementation, {
            onEnter: function(args) {
                log("───────────────────────────────────────────────────────────");
                log("START ZIPPING - Creating CPIO archive");
            }
        });
    }
    
    // URL session sent data
    var sentData = AirDropClient["- URLSession:task:didSendBodyData:totalBytesSent:totalBytesExpectedToSend:"];
    if (sentData) {
        Interceptor.attach(sentData.implementation, {
            onEnter: function(args) {
                var sent = args[5];
                var expected = args[6];
                log("Upload: " + sent + "/" + expected + " bytes");
            }
        });
    }
    
    // Finish
    var finish = AirDropClient["- didFinishLoading"];
    if (finish) {
        Interceptor.attach(finish.implementation, {
            onEnter: function(args) {
                log("═══════════════════════════════════════════════════════════");
                log("TRANSFER COMPLETE - SUCCESS");
            }
        });
    }
    
    var finishOp = AirDropClient["- finishOperation"];
    if (finishOp) {
        Interceptor.attach(finishOp.implementation, {
            onEnter: function(args) {
                log("───────────────────────────────────────────────────────────");
                log("OPERATION FINISHED");
            }
        });
    }
    
    log("✓ Hooked SDAirDropClient");
}

// ============================================================================
// SDAirDropConnection - Network connection
// ============================================================================

var AirDropConnection = ObjC.classes.SDAirDropConnection;
if (AirDropConnection) {
    
    var initConn = AirDropConnection["- initWithHost:port:interface:"];
    if (initConn) {
        Interceptor.attach(initConn.implementation, {
            onEnter: function(args) {
                var host = ObjC.Object(args[2]);
                var port = args[3];
                var iface = ObjC.Object(args[4]);
                log("───────────────────────────────────────────────────────────");
                log("CONNECTION INIT");
                log("  Host: " + host);
                log("  Port: " + port);
                log("  Interface: " + iface);
            }
        });
    }
    
    log("✓ Hooked SDAirDropConnection");
}

// ============================================================================
// NSNetService - Bonjour service resolution
// ============================================================================

var NSNetService = ObjC.classes.NSNetService;
if (NSNetService) {
    
    var resolve = NSNetService["- resolveWithTimeout:"];
    if (resolve) {
        Interceptor.attach(resolve.implementation, {
            onEnter: function(args) {
                var self = ObjC.Object(args[0]);
                log("NSNetService.resolveWithTimeout:");
                log("  Name: " + self.name());
                log("  Type: " + self.type());
            }
        });
    }
    
    log("✓ Hooked NSNetService");
}

// ============================================================================
// NSNetServiceBrowser - Bonjour browsing
// ============================================================================

var NSNetServiceBrowser = ObjC.classes.NSNetServiceBrowser;
if (NSNetServiceBrowser) {
    
    var search = NSNetServiceBrowser["- searchForServicesOfType:inDomain:"];
    if (search) {
        Interceptor.attach(search.implementation, {
            onEnter: function(args) {
                var type = ObjC.Object(args[2]);
                var domain = ObjC.Object(args[3]);
                log("NSNetServiceBrowser.searchForServicesOfType:inDomain:");
                log("  Type: " + type);
                log("  Domain: " + domain);
            }
        });
    }
    
    var setP2P = NSNetServiceBrowser["- setIncludesPeerToPeer:"];
    if (setP2P) {
        Interceptor.attach(setP2P.implementation, {
            onEnter: function(args) {
                log("NSNetServiceBrowser.setIncludesPeerToPeer: " + args[2]);
            }
        });
    }
    
    log("✓ Hooked NSNetServiceBrowser");
}

// ============================================================================
// Ready
// ============================================================================

log("");
log("═══════════════════════════════════════════════════════════════");
log(" AirDrop Sender Tracer Ready");
log("═══════════════════════════════════════════════════════════════");
log("");
log(" Now trigger AirDrop send:");
log("   1. Open Finder");
log("   2. Select a file");
log("   3. Right-click > Share > AirDrop");
log("   4. Click on your iPhone");
log("");
log(" Watch for discovery and send flow...");
log("");
