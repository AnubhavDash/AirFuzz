/*
 * AirDrop Trace ALL Methods
 * ==========================
 * Hooks EVERY method on AirDrop-related classes to see what's called
 */

if (!ObjC.available) {
    console.log('[-] ObjC not available');
    throw new Error('ObjC required');
}

console.log('\n[*] AirDrop Full Method Trace\n');

// Classes to trace
var classNames = [
    'SFAirDropDiscoveryController',
    'SDAirDropServer', 
    'SDAirDropConnection',
    'SDAirDropTransferManager',
    'SFBLEScanner',
    'SFBLEAdvertiser'
];

classNames.forEach(function(className) {
    var cls = ObjC.classes[className];
    if (!cls) {
        console.log('[-] ' + className + ' not found');
        return;
    }
    
    console.log('[+] Hooking all methods on ' + className);
    var methods = cls.$ownMethods;
    console.log('    (' + methods.length + ' methods)');
    
    methods.forEach(function(methodName) {
        try {
            Interceptor.attach(cls[methodName].implementation, {
                onEnter: function(args) {
                    console.log('[' + className + '] ' + methodName);
                    
                    // Log first argument if it exists
                    if (methodName.indexOf(':') !== -1) {
                        try {
                            if (args[2]) {
                                var argObj = new ObjC.Object(args[2]);
                                console.log('    arg[0]: ' + argObj.toString().substring(0, 200));
                            }
                        } catch (e) {
                            console.log('    arg[0]: ' + args[2]);
                        }
                    }
                }
            });
        } catch (e) {
            // Skip if can't hook
        }
    });
});

// Also hook NSNetService
var NSNetService = ObjC.classes.NSNetService;
if (NSNetService) {
    console.log('[+] Hooking NSNetService');
    
    var nsnsHooks = [
        '- initWithDomain:type:name:port:',
        '- initWithDomain:type:name:',
        '- publishWithOptions:',
        '- publish',
        '- setTXTRecordData:',
        '- resolve',
        '- resolveWithTimeout:'
    ];
    
    nsnsHooks.forEach(function(m) {
        try {
            if (NSNetService.$ownMethods.indexOf(m) !== -1) {
                Interceptor.attach(NSNetService[m].implementation, {
                    onEnter: function(args) {
                        console.log('[NSNetService] ' + m);
                        
                        if (m.indexOf('initWithDomain') !== -1) {
                            try {
                                var domain = new ObjC.Object(args[2]).toString();
                                var type = new ObjC.Object(args[3]).toString();
                                var name = new ObjC.Object(args[4]).toString();
                                console.log('    domain: ' + domain);
                                console.log('    type: ' + type);
                                console.log('    name: ' + name);
                                if (args[5]) {
                                    console.log('    port: ' + parseInt(args[5]));
                                }
                            } catch (e) {}
                        }
                        
                        if (m === '- setTXTRecordData:') {
                            try {
                                var data = new ObjC.Object(args[2]);
                                console.log('    TXT data length: ' + data.length());
                                var bytes = data.bytes();
                                if (bytes) {
                                    var len = Math.min(data.length(), 64);
                                    var arr = [];
                                    for (var i = 0; i < len; i++) {
                                        arr.push(bytes.add(i).readU8().toString(16).padStart(2, '0'));
                                    }
                                    console.log('    TXT hex: ' + arr.join(' '));
                                }
                            } catch (e) {
                                console.log('    TXT error: ' + e);
                            }
                        }
                    }
                });
            }
        } catch (e) {}
    });
}

// Hook CBPeripheralManager  
var CBPeripheralManager = ObjC.classes.CBPeripheralManager;
if (CBPeripheralManager) {
    console.log('[+] Hooking CBPeripheralManager');
    
    var cbHooks = [
        '- initWithDelegate:queue:',
        '- initWithDelegate:queue:options:',
        '- startAdvertising:',
        '- stopAdvertising',
        '- updateValue:forCharacteristic:onSubscribedCentrals:'
    ];
    
    cbHooks.forEach(function(m) {
        try {
            Interceptor.attach(CBPeripheralManager[m].implementation, {
                onEnter: function(args) {
                    console.log('[CBPeripheralManager] ' + m);
                    
                    if (m === '- startAdvertising:') {
                        try {
                            var advData = new ObjC.Object(args[2]);
                            console.log('    Advertisement: ' + advData);
                        } catch (e) {}
                    }
                }
            });
        } catch (e) {}
    });
}

console.log('\n[*] Ready - now trigger AirDrop (open Finder -> AirDrop)\n');
