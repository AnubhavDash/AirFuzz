/*
 * AirDrop Deep Function Trace
 * ===========================
 * Traces key AirDrop server functions with full argument/return value logging.
 * Captures exact data for implementing our own server.
 * 
 * Usage: frida -n sharingd -l airdrop_deep_trace.js
 */

if (!ObjC.available) {
    console.log('[-] ObjC not available');
    throw new Error('ObjC required');
}

console.log('\n' + '='.repeat(70));
console.log('  AirDrop Deep Function Trace');
console.log('='.repeat(70) + '\n');

// Helper to dump hex bytes
function hexDump(ptr, len) {
    if (!ptr || ptr.isNull()) return '<null>';
    try {
        var maxLen = Math.min(len, 256);
        var bytes = ptr.readByteArray(maxLen);
        var arr = new Uint8Array(bytes);
        var hex = '';
        var ascii = '';
        var lines = [];
        
        for (var i = 0; i < arr.length; i++) {
            hex += arr[i].toString(16).padStart(2, '0') + ' ';
            ascii += (arr[i] >= 32 && arr[i] < 127) ? String.fromCharCode(arr[i]) : '.';
            
            if ((i + 1) % 16 === 0) {
                lines.push('    ' + hex + ' |' + ascii + '|');
                hex = '';
                ascii = '';
            }
        }
        if (hex) {
            lines.push('    ' + hex.padEnd(48, ' ') + ' |' + ascii + '|');
        }
        if (len > maxLen) {
            lines.push('    ... (' + (len - maxLen) + ' more bytes)');
        }
        return '\n' + lines.join('\n');
    } catch (e) {
        return '<error: ' + e + '>';
    }
}

// Helper to safely get ObjC object description
function objDesc(ptr) {
    if (!ptr) return '<null ptr>';
    try {
        var obj = new ObjC.Object(ptr);
        var desc = obj.toString();
        if (desc.length > 500) {
            return desc.substring(0, 500) + '...';
        }
        return desc;
    } catch (e) {
        return '<not objc: ' + ptr + '>';
    }
}

// Helper to dump NSDictionary
function dumpDict(dictPtr) {
    if (!dictPtr) return '<null>';
    try {
        var dict = new ObjC.Object(dictPtr);
        var keys = dict.allKeys();
        var count = keys.count();
        var lines = ['{'];
        
        for (var i = 0; i < count; i++) {
            var key = keys.objectAtIndex_(i);
            var val = dict.objectForKey_(key);
            var keyStr = key.toString();
            var valStr = '';
            
            // Handle NSData specially
            if (val.$className && val.$className.indexOf('Data') !== -1) {
                var len = val.length();
                if (len <= 64) {
                    var bytes = val.bytes();
                    if (bytes) {
                        var arr = [];
                        for (var j = 0; j < len; j++) {
                            arr.push(bytes.add(j).readU8().toString(16).padStart(2, '0'));
                        }
                        valStr = '<Data ' + len + ' bytes: ' + arr.join(' ') + '>';
                    } else {
                        valStr = '<Data ' + len + ' bytes>';
                    }
                } else {
                    valStr = '<Data ' + len + ' bytes>';
                }
            } else {
                valStr = val.toString();
                if (valStr.length > 100) {
                    valStr = valStr.substring(0, 100) + '...';
                }
            }
            
            lines.push('    ' + keyStr + ': ' + valStr);
        }
        lines.push('}');
        return lines.join('\n');
    } catch (e) {
        return '<dict error: ' + e + '>';
    }
}

// Helper to dump NSData
function dumpNSData(dataPtr) {
    if (!dataPtr) return '<null>';
    try {
        var data = new ObjC.Object(dataPtr);
        var len = data.length();
        var bytes = data.bytes();
        if (!bytes || len === 0) return '<empty>';
        
        return hexDump(bytes, len);
    } catch (e) {
        return '<data error: ' + e + '>';
    }
}

// ============================================================================
// SFAirDropDiscoveryController
// ============================================================================

var SFAirDropDiscoveryController = ObjC.classes.SFAirDropDiscoveryController;
if (SFAirDropDiscoveryController) {
    console.log('[+] Hooking SFAirDropDiscoveryController');
    
    // setDiscoverableMode: - Called when changing visibility
    try {
        Interceptor.attach(SFAirDropDiscoveryController['- setDiscoverableMode:'].implementation, {
            onEnter: function(args) {
                var mode = args[2].toInt32();
                var modeNames = {0: 'Off', 1: 'ContactsOnly', 2: 'Everyone'};
                console.log('\n[DISCOVERY] setDiscoverableMode: ' + mode + ' (' + (modeNames[mode] || 'Unknown') + ')');
            }
        });
        console.log('    - setDiscoverableMode:');
    } catch (e) {}
    
    // setDiscoverable: - boolean flag
    try {
        Interceptor.attach(SFAirDropDiscoveryController['- setDiscoverable:'].implementation, {
            onEnter: function(args) {
                var discoverable = args[2].toInt32();
                console.log('\n[DISCOVERY] setDiscoverable: ' + (discoverable ? 'YES' : 'NO'));
            }
        });
        console.log('    - setDiscoverable:');
    } catch (e) {}
    
    // startAdvertising - when we begin advertising
    try {
        Interceptor.attach(SFAirDropDiscoveryController['- startAdvertising'].implementation, {
            onEnter: function(args) {
                console.log('\n[DISCOVERY] startAdvertising called');
                console.log('    self: ' + objDesc(args[0]));
            }
        });
        console.log('    - startAdvertising');
    } catch (e) {}
    
    // stopAdvertising
    try {
        Interceptor.attach(SFAirDropDiscoveryController['- stopAdvertising'].implementation, {
            onEnter: function(args) {
                console.log('\n[DISCOVERY] stopAdvertising called');
            }
        });
        console.log('    - stopAdvertising');
    } catch (e) {}
}

// ============================================================================
// SDAirDropServer
// ============================================================================

var SDAirDropServer = ObjC.classes.SDAirDropServer;
if (SDAirDropServer) {
    console.log('[+] Hooking SDAirDropServer');
    
    // startServer - server initialization
    try {
        Interceptor.attach(SDAirDropServer['- startServer'].implementation, {
            onEnter: function(args) {
                console.log('\n[SERVER] startServer called');
                var self = new ObjC.Object(args[0]);
                try {
                    // Try to get port if available
                    if (self.port) {
                        console.log('    port: ' + self.port());
                    }
                } catch (e) {}
            }
        });
        console.log('    - startServer');
    } catch (e) {}
    
    // startServerOnInterface: 
    try {
        Interceptor.attach(SDAirDropServer['- startServerOnInterface:'].implementation, {
            onEnter: function(args) {
                console.log('\n[SERVER] startServerOnInterface:');
                console.log('    interface: ' + objDesc(args[2]));
            }
        });
        console.log('    - startServerOnInterface:');
    } catch (e) {}
    
    // port getter
    try {
        Interceptor.attach(SDAirDropServer['- port'].implementation, {
            onLeave: function(retval) {
                console.log('[SERVER] port = ' + retval.toInt32());
            }
        });
        console.log('    - port');
    } catch (e) {}
}

// ============================================================================
// SDAirDropConnection - Request Handling
// ============================================================================

var SDAirDropConnection = ObjC.classes.SDAirDropConnection;
if (SDAirDropConnection) {
    console.log('[+] Hooking SDAirDropConnection');
    
    // didReceiveRequest: - entry point for all requests
    try {
        Interceptor.attach(SDAirDropConnection['- didReceiveRequest:'].implementation, {
            onEnter: function(args) {
                console.log('\n[CONN] didReceiveRequest:');
                console.log('    request: ' + objDesc(args[2]));
            }
        });
        console.log('    - didReceiveRequest:');
    } catch (e) {}
    
    // parseDiscoverRequest - parse incoming discover
    try {
        Interceptor.attach(SDAirDropConnection['- parseDiscoverRequest'].implementation, {
            onEnter: function(args) {
                console.log('\n[CONN] parseDiscoverRequest called');
            },
            onLeave: function(retval) {
                console.log('    result: ' + (retval.toInt32() ? 'success' : 'failed'));
            }
        });
        console.log('    - parseDiscoverRequest');
    } catch (e) {}
    
    // handleDiscoverRequest - process the request
    try {
        Interceptor.attach(SDAirDropConnection['- handleDiscoverRequest'].implementation, {
            onEnter: function(args) {
                console.log('\n[CONN] handleDiscoverRequest called');
            }
        });
        console.log('    - handleDiscoverRequest');
    } catch (e) {}
    
    // sendDiscoverResponse:forKnownAlias: - send response back
    try {
        Interceptor.attach(SDAirDropConnection['- sendDiscoverResponse:forKnownAlias:'].implementation, {
            onEnter: function(args) {
                console.log('\n[CONN] sendDiscoverResponse:forKnownAlias:');
                console.log('    response dict: ' + dumpDict(args[2]));
                console.log('    knownAlias: ' + (args[3].toInt32() ? 'YES' : 'NO'));
            }
        });
        console.log('    - sendDiscoverResponse:forKnownAlias:');
    } catch (e) {}
}

// ============================================================================
// NSNetService - mDNS Registration (CRITICAL)
// ============================================================================

var NSNetService = ObjC.classes.NSNetService;
if (NSNetService) {
    console.log('[+] Hooking NSNetService');
    
    // initWithDomain:type:name:port: - service creation
    try {
        Interceptor.attach(NSNetService['- initWithDomain:type:name:port:'].implementation, {
            onEnter: function(args) {
                console.log('\n[mDNS] NSNetService initWithDomain:type:name:port:');
                console.log('    domain: ' + objDesc(args[2]));
                console.log('    type: ' + objDesc(args[3]));
                console.log('    name: ' + objDesc(args[4]));
                console.log('    port: ' + parseInt(args[5]));
            },
            onLeave: function(retval) {
                console.log('    -> created: ' + objDesc(retval));
            }
        });
        console.log('    - initWithDomain:type:name:port:');
    } catch (e) {}
    
    // publish - make service visible
    try {
        Interceptor.attach(NSNetService['- publish'].implementation, {
            onEnter: function(args) {
                var self = new ObjC.Object(args[0]);
                console.log('\n[mDNS] publish called');
                try {
                    console.log('    name: ' + self.name());
                    console.log('    type: ' + self.type());
                    console.log('    port: ' + self.port());
                    console.log('    domain: ' + self.domain());
                } catch (e) {}
            }
        });
        console.log('    - publish');
    } catch (e) {}
    
    // publishWithOptions: 
    try {
        Interceptor.attach(NSNetService['- publishWithOptions:'].implementation, {
            onEnter: function(args) {
                console.log('\n[mDNS] publishWithOptions:');
                console.log('    options: ' + args[2].toInt32());
            }
        });
        console.log('    - publishWithOptions:');
    } catch (e) {}
    
    // setTXTRecordData: - THE KEY DATA
    try {
        Interceptor.attach(NSNetService['- setTXTRecordData:'].implementation, {
            onEnter: function(args) {
                console.log('\n[mDNS] setTXTRecordData:');
                console.log('    TXT Data: ' + dumpNSData(args[2]));
                
                // Also try to parse as dictionary
                try {
                    var data = new ObjC.Object(args[2]);
                    var dict = ObjC.classes.NSNetService.dictionaryFromTXTRecordData_(data);
                    if (dict) {
                        console.log('    Parsed TXT Record:');
                        console.log(dumpDict(dict));
                    }
                } catch (e) {}
            }
        });
        console.log('    - setTXTRecordData:');
    } catch (e) {}
}

// ============================================================================
// CBPeripheralManager - BLE Advertisement (CRITICAL)
// ============================================================================

var CBPeripheralManager = ObjC.classes.CBPeripheralManager;
if (CBPeripheralManager) {
    console.log('[+] Hooking CBPeripheralManager');
    
    // startAdvertising: - THE KEY METHOD
    try {
        Interceptor.attach(CBPeripheralManager['- startAdvertising:'].implementation, {
            onEnter: function(args) {
                console.log('\n[BLE] startAdvertising:');
                console.log('    Advertisement Data:');
                console.log(dumpDict(args[2]));
                
                // Try to get raw bytes of any NSData values
                try {
                    var dict = new ObjC.Object(args[2]);
                    var keys = dict.allKeys();
                    var count = keys.count();
                    
                    for (var i = 0; i < count; i++) {
                        var key = keys.objectAtIndex_(i);
                        var val = dict.objectForKey_(key);
                        
                        if (val.$className && val.$className.indexOf('Data') !== -1) {
                            console.log('    ' + key + ' hex: ' + dumpNSData(val));
                        }
                        
                        // If it's an array of CBUUID
                        if (val.$className && val.$className.indexOf('Array') !== -1) {
                            var arr = val;
                            console.log('    ' + key + ' UUIDs:');
                            for (var j = 0; j < arr.count(); j++) {
                                var uuid = arr.objectAtIndex_(j);
                                console.log('        ' + uuid.UUIDString());
                            }
                        }
                    }
                } catch (e) {
                    console.log('    (parse error: ' + e + ')');
                }
            }
        });
        console.log('    - startAdvertising:');
    } catch (e) {}
    
    // stopAdvertising
    try {
        Interceptor.attach(CBPeripheralManager['- stopAdvertising'].implementation, {
            onEnter: function(args) {
                console.log('\n[BLE] stopAdvertising');
            }
        });
        console.log('    - stopAdvertising');
    } catch (e) {}
}

// ============================================================================
// Additional: SFBLEAdvertiser (if available)
// ============================================================================

var SFBLEAdvertiser = ObjC.classes.SFBLEAdvertiser;
if (SFBLEAdvertiser) {
    console.log('[+] Hooking SFBLEAdvertiser');
    
    // List all methods
    var methods = SFBLEAdvertiser.$ownMethods;
    console.log('    Methods: ' + methods.length);
    
    // Hook key methods
    var bleMethodsToHook = [
        '- startAdvertisingWithData:',
        '- startAdvertising',
        '- buildAdvertisementData',
        '- airdropAdvertisementData'
    ];
    
    bleMethodsToHook.forEach(function(m) {
        if (methods.indexOf(m) !== -1) {
            try {
                Interceptor.attach(SFBLEAdvertiser[m].implementation, {
                    onEnter: function(args) {
                        console.log('\n[SFBLEAdvertiser] ' + m);
                        if (m.indexOf(':') !== -1 && args[2]) {
                            console.log('    arg: ' + dumpDict(args[2]));
                        }
                    },
                    onLeave: function(retval) {
                        if (m === '- buildAdvertisementData' || m === '- airdropAdvertisementData') {
                            console.log('    returned: ' + dumpDict(retval));
                        }
                    }
                });
                console.log('    - ' + m);
            } catch (e) {}
        }
    });
}

// ============================================================================
// SDAirDropPerson - Identity/Contact info
// ============================================================================

var SDAirDropPerson = ObjC.classes.SDAirDropPerson;
if (SDAirDropPerson) {
    console.log('[+] Found SDAirDropPerson');
    
    // Hook record data methods
    try {
        Interceptor.attach(SDAirDropPerson['- recordData'].implementation, {
            onLeave: function(retval) {
                console.log('\n[PERSON] recordData:');
                console.log(dumpNSData(retval));
            }
        });
        console.log('    - recordData');
    } catch (e) {}
}

// ============================================================================
// Complete
// ============================================================================

console.log('\n' + '='.repeat(70));
console.log('  Hooks installed! Now trigger AirDrop:');
console.log('  1. Open Finder -> Go -> AirDrop (Cmd+Shift+R)');
console.log('  2. Change visibility to "Everyone"');
console.log('  3. Try to send a file from iPhone');
console.log('='.repeat(70) + '\n');
