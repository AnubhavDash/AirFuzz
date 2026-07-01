/*
 * Deep Framework Analysis - Find and dump actual implementations
 * Usage: frida -n rapportd -l deep_analysis.js
 */

function log(msg) {
    console.log(msg);
}

console.log('\n========================================================================');
console.log('  Deep AirDrop Framework Analysis');
console.log('========================================================================\n');

if (ObjC.available) {
    
    // Find which modules contain AirDrop classes
    log('[1] Searching for AirDrop implementation modules...\n');
    
    var classLocations = {};
    
    var targetClasses = [
        'SFAirDropDiscoveryController',
        'SFBLEAdvertiser',
        'CUBonjourAdvertiser',
        'SFCompanionAdvertiser',
        'RPPrivateAdvertiser',
        'RPServer',
        'NSNetService'
    ];
    
    targetClasses.forEach(function(className) {
        var cls = ObjC.classes[className];
        if (cls) {
            try {
                // Get a method implementation and find its module
                var methods = cls.$ownMethods;
                if (methods.length > 0) {
                    var impl = cls[methods[0]].implementation;
                    var module = Process.findModuleByAddress(impl);
                    if (module) {
                        classLocations[className] = module.name;
                        log('  ' + className + ' -> ' + module.name + ' at ' + module.base);
                    }
                }
            } catch (e) {}
        }
    });
    
    // =======================================================================
    // Analyze CUBonjourAdvertiser in detail - this is key for mDNS
    // =======================================================================
    
    log('\n[2] CUBonjourAdvertiser Deep Analysis\n');
    
    var CUBonjourAdvertiser = ObjC.classes.CUBonjourAdvertiser;
    if (CUBonjourAdvertiser) {
        // Dump all instance variables
        log('Instance variables:');
        var ivars = CUBonjourAdvertiser.$ivars;
        for (var ivar in ivars) {
            log('  @property ' + ivar);
        }
        
        // Get property values from a live instance if we can
        log('\nKey methods implementation analysis:');
        
        // Analyze _activateLocked method
        var activateLocked = CUBonjourAdvertiser['- _activateLocked'];
        if (activateLocked) {
            var impl = activateLocked.implementation;
            log('\n_activateLocked at: ' + impl);
            
            // Find what this method calls
            var module = Process.findModuleByAddress(impl);
            log('In module: ' + (module ? module.name : 'unknown'));
            
            // Trace it
            Interceptor.attach(impl, {
                onEnter: function(args) {
                    log('>>> _activateLocked called');
                    var self = new ObjC.Object(args[0]);
                    try {
                        log('  serviceType: ' + self.serviceType());
                        log('  name: ' + self.name());
                        log('  port: ' + self.port());
                        log('  interfaceName: ' + self.interfaceName());
                        log('  interfaceIndex: ' + self.interfaceIndex());
                        log('  advertiseFlags: ' + self.advertiseFlags());
                        var txt = self.txtDictionary();
                        if (txt) {
                            log('  txtDictionary: ' + txt);
                        }
                    } catch (e) {
                        log('  Error reading properties: ' + e);
                    }
                }
            });
        }
        
        // Analyze _updateTXTDictionary
        var updateTXT = CUBonjourAdvertiser['- _updateTXTDictionary'];
        if (updateTXT) {
            Interceptor.attach(updateTXT.implementation, {
                onEnter: function(args) {
                    log('>>> _updateTXTDictionary called');
                    var self = new ObjC.Object(args[0]);
                    try {
                        var txt = self.txtDictionary();
                        if (txt) {
                            log('  txtDictionary: ' + txt);
                            // Dump contents
                            var keys = txt.allKeys();
                            for (var i = 0; i < keys.count(); i++) {
                                var key = keys.objectAtIndex_(i);
                                var val = txt.objectForKey_(key);
                                log('    ' + key + ' = ' + val);
                            }
                        }
                    } catch (e) {}
                }
            });
        }
    }
    
    // =======================================================================
    // Analyze SFBLEAdvertiser payload building
    // =======================================================================
    
    log('\n[3] SFBLEAdvertiser Payload Analysis\n');
    
    var SFBLEAdvertiser = ObjC.classes.SFBLEAdvertiser;
    if (SFBLEAdvertiser) {
        // _preparePayload:
        var preparePayload = SFBLEAdvertiser['- _preparePayload:'];
        if (preparePayload) {
            Interceptor.attach(preparePayload.implementation, {
                onEnter: function(args) {
                    log('>>> _preparePayload called');
                    var self = new ObjC.Object(args[0]);
                    try {
                        // Get payload data if available
                    } catch (e) {}
                },
                onLeave: function(retval) {
                    log('  returned: ' + retval);
                }
            });
        }
        
        // _preparePayloadNearbyAction:
        var preparePayloadNearby = SFBLEAdvertiser['- _preparePayloadNearbyAction:'];
        if (preparePayloadNearby) {
            Interceptor.attach(preparePayloadNearby.implementation, {
                onEnter: function(args) {
                    log('>>> _preparePayloadNearbyAction called');
                },
                onLeave: function(retval) {
                    if (retval && !retval.isNull()) {
                        var data = new ObjC.Object(retval);
                        log('  payload: ' + data);
                        if (data.length) {
                            log('  length: ' + data.length());
                            // Hex dump
                            var bytes = data.bytes();
                            var hex = '';
                            for (var i = 0; i < data.length() && i < 32; i++) {
                                hex += ('0' + Memory.readU8(bytes.add(i)).toString(16)).slice(-2) + ' ';
                            }
                            log('  hex: ' + hex);
                        }
                    }
                }
            });
        }
        
        // setPayloadData:
        var setPayload = SFBLEAdvertiser['- setPayloadData:'];
        if (setPayload) {
            Interceptor.attach(setPayload.implementation, {
                onEnter: function(args) {
                    log('>>> setPayloadData called');
                    var data = new ObjC.Object(args[2]);
                    if (data && data.length) {
                        log('  length: ' + data.length());
                        var bytes = data.bytes();
                        var hex = '';
                        for (var i = 0; i < data.length() && i < 64; i++) {
                            hex += ('0' + Memory.readU8(bytes.add(i)).toString(16)).slice(-2) + ' ';
                        }
                        log('  hex: ' + hex);
                    }
                }
            });
        }
    }
    
    // =======================================================================
    // Low-level DNS-SD hooks
    // =======================================================================
    
    log('\n[4] DNSServiceRegister Analysis\n');
    
    var dnssdModule = Process.findModuleByName('libsystem_dnssd.dylib');
    if (dnssdModule) {
        log('Found libsystem_dnssd.dylib at ' + dnssdModule.base);
        
        var DNSServiceRegister = Module.findExportByName('libsystem_dnssd.dylib', 'DNSServiceRegister');
        if (DNSServiceRegister) {
            log('DNSServiceRegister at ' + DNSServiceRegister);
            
            Interceptor.attach(DNSServiceRegister, {
                onEnter: function(args) {
                    var flags = args[1].toInt32();
                    var ifIndex = args[2].toInt32();
                    var name = args[3].isNull() ? '<default>' : args[3].readCString();
                    var regtype = args[4].readCString();
                    var domain = args[5].isNull() ? '<default>' : args[5].readCString();
                    var host = args[6].isNull() ? '<default>' : args[6].readCString();
                    var portBE = args[7].toInt32();
                    var port = ((portBE & 0xff) << 8) | ((portBE >> 8) & 0xff);
                    var txtLen = args[8].toInt32();
                    var txtRecord = args[9];
                    
                    log('\n>>> DNSServiceRegister <<<');
                    log('  name: ' + name);
                    log('  regtype: ' + regtype);
                    log('  domain: ' + domain);
                    log('  host: ' + host);
                    log('  port: ' + port);
                    log('  flags: 0x' + flags.toString(16));
                    log('    kDNSServiceFlagsNoAutoRename: ' + ((flags & 0x1) ? 'YES' : 'no'));
                    log('    kDNSServiceFlagsShared: ' + ((flags & 0x2) ? 'YES' : 'no'));
                    log('    kDNSServiceFlagsUnique: ' + ((flags & 0x4) ? 'YES' : 'no'));
                    log('    kDNSServiceFlagsIncludeP2P: ' + ((flags & 0x100) ? 'YES' : 'no'));
                    log('    kDNSServiceFlagsIncludeAWDL: ' + ((flags & 0x200) ? 'YES' : 'no'));
                    log('  ifIndex: ' + ifIndex + ' (0=any, -1=local only)');
                    log('  txtLen: ' + txtLen);
                    
                    if (txtLen > 0 && !txtRecord.isNull()) {
                        // Parse TXT record
                        var offset = 0;
                        while (offset < txtLen) {
                            var len = Memory.readU8(txtRecord.add(offset));
                            if (len > 0 && offset + 1 + len <= txtLen) {
                                var str = txtRecord.add(offset + 1).readCString(len);
                                log('  TXT: "' + str + '"');
                            }
                            offset += 1 + len;
                        }
                    }
                    
                    // Backtrace
                    log('\n  Call stack:');
                    var bt = Thread.backtrace(this.context, Backtracer.ACCURATE);
                    for (var i = 0; i < Math.min(bt.length, 10); i++) {
                        var sym = DebugSymbol.fromAddress(bt[i]);
                        log('    ' + i + ': ' + bt[i] + ' ' + (sym ? sym.name : ''));
                    }
                },
                onLeave: function(retval) {
                    log('  result: ' + retval.toInt32() + ' (0=success)');
                }
            });
        }
    }
    
    // =======================================================================
    // Socket options for AWDL
    // =======================================================================
    
    log('\n[5] Socket AWDL Option Analysis\n');
    
    var setsockopt = Module.findExportByName('libsystem_c.dylib', 'setsockopt');
    if (setsockopt) {
        Interceptor.attach(setsockopt, {
            onEnter: function(args) {
                this.fd = args[0].toInt32();
                this.level = args[1].toInt32();
                this.optname = args[2].toInt32();
                this.optval = args[3];
            },
            onLeave: function(retval) {
                // SO_RECV_ANYIF = 0x1104 (enables receiving on any interface including AWDL)
                if (this.optname === 0x1104) {
                    var val = this.optval.isNull() ? 0 : Memory.readInt(this.optval);
                    log('>>> setsockopt SO_RECV_ANYIF (0x1104) <<<');
                    log('  fd: ' + this.fd);
                    log('  value: ' + val);
                    log('  result: ' + retval.toInt32());
                    
                    // Backtrace
                    var bt = Thread.backtrace(this.context, Backtracer.ACCURATE);
                    log('  Call stack:');
                    for (var i = 0; i < Math.min(bt.length, 5); i++) {
                        var sym = DebugSymbol.fromAddress(bt[i]);
                        log('    ' + bt[i] + ' ' + (sym ? sym.name : ''));
                    }
                }
            }
        });
    }
}

log('\n========================================================================');
log('  Analysis hooks installed - trigger AirDrop now!');
log('========================================================================');
log('\nOpen Finder AirDrop: Cmd+Shift+R');
log('Set visibility to Everyone');
log('Try sending from iPhone\n');
