/*
 * AirDrop Discovery & Advertising Complete Analysis
 * This script captures everything needed to replicate the server
 * Usage: frida -n rapportd -l capture_discovery.js
 */

function log(tag, msg) {
    console.log('[' + new Date().toISOString().substr(11, 12) + '][' + tag + '] ' + msg);
}

function hexBytes(ptr, len) {
    if (!ptr || ptr.isNull()) return '<null>';
    try {
        var result = '';
        for (var i = 0; i < Math.min(len, 256); i++) {
            result += ('0' + Memory.readU8(ptr.add(i)).toString(16)).slice(-2) + ' ';
            if ((i + 1) % 16 === 0) result += '\n                ';
        }
        return result;
    } catch (e) {
        return '<error>';
    }
}

console.log('\n' + '='.repeat(80));
console.log('  AirDrop Discovery & Advertising Analysis');
console.log('  Capturing: mDNS registration, TXT records, BLE payloads');
console.log('='.repeat(80) + '\n');

if (ObjC.available) {
    
    // ========================================================================
    // 1. DNSServiceRegister - CRITICAL for mDNS visibility
    // ========================================================================
    
    log('INIT', 'Setting up DNSServiceRegister hook...');
    
    var dnssdModule = Process.getModuleByName('libsystem_dnssd.dylib');
    if (dnssdModule) {
        var exports = dnssdModule.enumerateExports();
        var dnsRegister = null;
        
        exports.forEach(function(exp) {
            if (exp.name === 'DNSServiceRegister') {
                dnsRegister = exp.address;
            }
        });
        
        if (dnsRegister) {
            log('INIT', 'Found DNSServiceRegister at ' + dnsRegister);
            
            Interceptor.attach(dnsRegister, {
                onEnter: function(args) {
                    this.sdRef = args[0];
                    this.flags = args[1].toInt32();
                    this.ifIndex = args[2].toInt32();
                    this.name = args[3].isNull() ? '<auto>' : args[3].readCString();
                    this.regtype = args[4].readCString();
                    this.domain = args[5].isNull() ? '' : args[5].readCString();
                    this.host = args[6].isNull() ? '' : args[6].readCString();
                    this.portBE = args[7].toInt32();
                    this.port = ((this.portBE & 0xff) << 8) | ((this.portBE >> 8) & 0xff);
                    this.txtLen = args[8].toInt32();
                    this.txtRecord = args[9];
                    
                    // Only log AirDrop services
                    if (this.regtype.indexOf('airdrop') !== -1) {
                        log('DNS', '');
                        log('DNS', '╔══════════════════════════════════════════════════════════════════╗');
                        log('DNS', '║  DNSServiceRegister - AIRDROP SERVICE                           ║');
                        log('DNS', '╚══════════════════════════════════════════════════════════════════╝');
                        log('DNS', '  name:      "' + this.name + '"');
                        log('DNS', '  regtype:   "' + this.regtype + '"');
                        log('DNS', '  domain:    "' + this.domain + '"');
                        log('DNS', '  host:      "' + this.host + '"');
                        log('DNS', '  port:      ' + this.port);
                        log('DNS', '  flags:     0x' + this.flags.toString(16) + ' (' + this.flags + ')');
                        log('DNS', '             kDNSServiceFlagsNoAutoRename: ' + ((this.flags & 0x1) ? 'YES' : 'no'));
                        log('DNS', '             kDNSServiceFlagsShared: ' + ((this.flags & 0x2) ? 'YES' : 'no'));  
                        log('DNS', '             kDNSServiceFlagsIncludeP2P: ' + ((this.flags & 0x100) ? 'YES' : 'no'));
                        log('DNS', '             kDNSServiceFlagsIncludeAWDL: ' + ((this.flags & 0x200) ? 'YES' : 'no'));
                        log('DNS', '  ifIndex:   ' + this.ifIndex + ' (0=any)');
                        log('DNS', '  txtLen:    ' + this.txtLen);
                        
                        if (this.txtLen > 0 && !this.txtRecord.isNull()) {
                            log('DNS', '');
                            log('DNS', '  TXT Record (RAW):');
                            log('DNS', '  ' + hexBytes(this.txtRecord, this.txtLen));
                            log('DNS', '');
                            log('DNS', '  TXT Record (PARSED):');
                            
                            var offset = 0;
                            while (offset < this.txtLen) {
                                var len = Memory.readU8(this.txtRecord.add(offset));
                                if (len > 0 && offset + 1 + len <= this.txtLen) {
                                    var str = this.txtRecord.add(offset + 1).readCString(len);
                                    log('DNS', '    "' + str + '"');
                                    
                                    // Parse key=value
                                    if (str.indexOf('=') !== -1) {
                                        var parts = str.split('=');
                                        var key = parts[0];
                                        var val = parts.slice(1).join('=');
                                        
                                        if (key === 'flags') {
                                            var flagVal = parseInt(val);
                                            log('DNS', '      -> flags = ' + flagVal + ' (0x' + flagVal.toString(16) + ')');
                                            log('DNS', '         SUPPORTS_URL:        ' + ((flagVal & 0x01) ? 'YES' : 'no'));
                                            log('DNS', '         SUPPORTS_DVZIP:      ' + ((flagVal & 0x02) ? 'YES' : 'no'));
                                            log('DNS', '         SUPPORTS_PIPELINING: ' + ((flagVal & 0x04) ? 'YES' : 'no'));
                                            log('DNS', '         SUPPORTS_MIXED:      ' + ((flagVal & 0x08) ? 'YES' : 'no'));
                                            log('DNS', '         UNKNOWN_0x10:        ' + ((flagVal & 0x10) ? 'YES' : 'no'));
                                            log('DNS', '         UNKNOWN_0x20:        ' + ((flagVal & 0x20) ? 'YES' : 'no'));
                                            log('DNS', '         SUPPORTS_IRIS:       ' + ((flagVal & 0x40) ? 'YES' : 'no'));
                                            log('DNS', '         SUPPORTS_DISCOVER:   ' + ((flagVal & 0x80) ? 'YES' : 'no'));
                                            log('DNS', '         UNKNOWN_0x100:       ' + ((flagVal & 0x100) ? 'YES' : 'no'));
                                            log('DNS', '         SUPPORTS_ASSET:      ' + ((flagVal & 0x200) ? 'YES' : 'no'));
                                        }
                                    }
                                }
                                offset += 1 + len;
                            }
                        }
                        log('DNS', '');
                    }
                },
                onLeave: function(retval) {
                    if (this.regtype && this.regtype.indexOf('airdrop') !== -1) {
                        log('DNS', '  result: ' + retval.toInt32() + ' (0=success)');
                    }
                }
            });
        }
    }
    
    // ========================================================================
    // 2. NSNetService - setIncludesPeerToPeer (CRITICAL for AWDL)
    // ========================================================================
    
    var NSNetService = ObjC.classes.NSNetService;
    if (NSNetService) {
        try {
            Interceptor.attach(NSNetService['- setIncludesPeerToPeer:'].implementation, {
                onEnter: function(args) {
                    var self = new ObjC.Object(args[0]);
                    var p2p = args[2].toInt32();
                    log('P2P', '');
                    log('P2P', '>>> setIncludesPeerToPeer: ' + (p2p ? 'YES' : 'NO') + ' <<<');
                    log('P2P', '  THIS ENABLES AWDL INTERFACE!');
                    try {
                        log('P2P', '  Service: ' + self.name() + '.' + self.type());
                    } catch (e) {}
                }
            });
            log('INIT', 'Hooked NSNetService setIncludesPeerToPeer:');
        } catch (e) {}
        
        try {
            Interceptor.attach(NSNetService['- setTXTRecordData:'].implementation, {
                onEnter: function(args) {
                    var self = new ObjC.Object(args[0]);
                    var data = new ObjC.Object(args[2]);
                    
                    try {
                        var type = self.type().toString();
                        if (type.indexOf('airdrop') !== -1) {
                            log('TXT', '');
                            log('TXT', '>>> setTXTRecordData <<<');
                            log('TXT', '  Service: ' + self.name() + '.' + type);
                            
                            if (data && data.length) {
                                var len = data.length();
                                var bytes = data.bytes();
                                log('TXT', '  Length: ' + len);
                                log('TXT', '  Data: ' + hexBytes(bytes, len));
                            }
                        }
                    } catch (e) {}
                }
            });
            log('INIT', 'Hooked NSNetService setTXTRecordData:');
        } catch (e) {}
    }
    
    // ========================================================================
    // 3. CBPeripheralManager - BLE Advertisement
    // ========================================================================
    
    var CBPeripheralManager = ObjC.classes.CBPeripheralManager;
    if (CBPeripheralManager) {
        try {
            Interceptor.attach(CBPeripheralManager['- startAdvertising:'].implementation, {
                onEnter: function(args) {
                    var advData = new ObjC.Object(args[2]);
                    
                    log('BLE', '');
                    log('BLE', '╔══════════════════════════════════════════════════════════════════╗');
                    log('BLE', '║  CBPeripheralManager startAdvertising                           ║');
                    log('BLE', '╚══════════════════════════════════════════════════════════════════╝');
                    log('BLE', '  Advertisement Data:');
                    
                    try {
                        var keys = advData.allKeys();
                        for (var i = 0; i < keys.count(); i++) {
                            var key = keys.objectAtIndex_(i);
                            var value = advData.objectForKey_(key);
                            
                            log('BLE', '    ' + key + ':');
                            
                            if (value && value.isKindOfClass_(ObjC.classes.NSData)) {
                                var bytes = value.bytes();
                                var len = value.length();
                                log('BLE', '      Length: ' + len + ' bytes');
                                log('BLE', '      Hex: ' + hexBytes(bytes, len));
                                
                                // Try to parse Apple manufacturer data
                                if (key.toString().indexOf('Manufacturer') !== -1 && len >= 2) {
                                    var companyId = Memory.readU16(bytes);
                                    log('BLE', '      Company ID: 0x' + companyId.toString(16) + ' (0x004c = Apple)');
                                    if (len > 2) {
                                        var type = Memory.readU8(bytes.add(2));
                                        log('BLE', '      Type: 0x' + type.toString(16));
                                    }
                                }
                            } else if (value && value.isKindOfClass_(ObjC.classes.NSArray)) {
                                for (var j = 0; j < value.count(); j++) {
                                    log('BLE', '      [' + j + ']: ' + value.objectAtIndex_(j));
                                }
                            } else {
                                log('BLE', '      ' + value);
                            }
                        }
                    } catch (e) {
                        log('BLE', '  Error: ' + e);
                    }
                    log('BLE', '');
                }
            });
            log('INIT', 'Hooked CBPeripheralManager startAdvertising:');
        } catch (e) {}
    }
    
    // ========================================================================
    // 4. SFBLEAdvertiser - AirDrop-specific BLE
    // ========================================================================
    
    var SFBLEAdvertiser = ObjC.classes.SFBLEAdvertiser;
    if (SFBLEAdvertiser) {
        log('INIT', 'Found SFBLEAdvertiser');
        
        ['- setPayloadData:', '- _preparePayload:', '- _preparePayloadNearbyAction:', '- setPayloadFields:'].forEach(function(methodName) {
            try {
                if (SFBLEAdvertiser[methodName]) {
                    Interceptor.attach(SFBLEAdvertiser[methodName].implementation, {
                        onEnter: function(args) {
                            log('SF-BLE', 'SFBLEAdvertiser ' + methodName);
                            if (methodName.indexOf(':') !== -1 && args[2]) {
                                try {
                                    var arg = new ObjC.Object(args[2]);
                                    log('SF-BLE', '  arg: ' + arg);
                                    if (arg.isKindOfClass_(ObjC.classes.NSData)) {
                                        var bytes = arg.bytes();
                                        var len = arg.length();
                                        log('SF-BLE', '  Hex: ' + hexBytes(bytes, len));
                                    } else if (arg.isKindOfClass_(ObjC.classes.NSDictionary)) {
                                        var keys = arg.allKeys();
                                        for (var i = 0; i < keys.count(); i++) {
                                            var key = keys.objectAtIndex_(i);
                                            log('SF-BLE', '    ' + key + ' = ' + arg.objectForKey_(key));
                                        }
                                    }
                                } catch (e) {}
                            }
                        }
                    });
                }
            } catch (e) {}
        });
    }
    
    // ========================================================================
    // 5. CUBonjourAdvertiser - Main Bonjour advertiser
    // ========================================================================
    
    var CUBonjourAdvertiser = ObjC.classes.CUBonjourAdvertiser;
    if (CUBonjourAdvertiser) {
        log('INIT', 'Found CUBonjourAdvertiser');
        
        try {
            Interceptor.attach(CUBonjourAdvertiser['- _activateLocked'].implementation, {
                onEnter: function(args) {
                    var self = new ObjC.Object(args[0]);
                    
                    log('CU-ADV', '');
                    log('CU-ADV', '>>> CUBonjourAdvertiser _activateLocked <<<');
                    try {
                        log('CU-ADV', '  serviceType: ' + self.serviceType());
                        log('CU-ADV', '  name: ' + self.name());
                        log('CU-ADV', '  port: ' + self.port());
                        log('CU-ADV', '  domain: ' + self.domain());
                        log('CU-ADV', '  interfaceName: ' + self.interfaceName());
                        log('CU-ADV', '  interfaceIndex: ' + self.interfaceIndex());
                        log('CU-ADV', '  advertiseFlags: 0x' + self.advertiseFlags().toString(16));
                        
                        var txt = self.txtDictionary();
                        if (txt) {
                            log('CU-ADV', '  txtDictionary:');
                            var keys = txt.allKeys();
                            for (var i = 0; i < keys.count(); i++) {
                                var key = keys.objectAtIndex_(i);
                                var val = txt.objectForKey_(key);
                                log('CU-ADV', '    ' + key + ' = ' + val);
                            }
                        }
                    } catch (e) {
                        log('CU-ADV', '  Error: ' + e);
                    }
                }
            });
        } catch (e) {}
    }
    
    // ========================================================================
    // 6. SFAirDropDiscoveryController
    // ========================================================================
    
    var SFAirDropDiscoveryController = ObjC.classes.SFAirDropDiscoveryController;
    if (SFAirDropDiscoveryController) {
        log('INIT', 'Found SFAirDropDiscoveryController');
        
        try {
            Interceptor.attach(SFAirDropDiscoveryController['- setDiscoverableMode:'].implementation, {
                onEnter: function(args) {
                    var mode = args[2].toInt32();
                    var modes = ['OFF (0)', 'CONTACTS_ONLY (1)', 'EVERYONE (2)'];
                    log('DISC', '');
                    log('DISC', '>>> setDiscoverableMode: ' + (modes[mode] || 'UNKNOWN') + ' <<<');
                }
            });
        } catch (e) {}
    }
}

log('INIT', '');
log('INIT', '='.repeat(60));
log('INIT', '  READY - Now trigger AirDrop discovery!');
log('INIT', '='.repeat(60));
log('INIT', '');
log('INIT', 'Options:');
log('INIT', '  1. Open Finder -> Go -> AirDrop (Cmd+Shift+R)');
log('INIT', '  2. Set visibility to "Everyone"');
log('INIT', '  3. From iPhone: try to AirDrop to this Mac');
log('INIT', '');
