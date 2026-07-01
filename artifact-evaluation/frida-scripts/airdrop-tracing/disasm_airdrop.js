/*
 * AirDrop Function Disassembler
 * Dumps actual ARM64 disassembly of key AirDrop functions
 * Usage: frida -n rapportd -l disasm_airdrop.js
 */

function log(msg) {
    console.log(msg);
}

function disasmFunction(addr, name, maxInstructions) {
    maxInstructions = maxInstructions || 100;
    
    log('\n' + '='.repeat(80));
    log('DISASSEMBLY: ' + name);
    log('Address: ' + addr);
    log('='.repeat(80));
    
    try {
        var instructions = Instruction.parse(addr);
        var currentAddr = addr;
        var count = 0;
        
        while (count < maxInstructions) {
            try {
                var insn = Instruction.parse(currentAddr);
                var addrStr = currentAddr.toString().padEnd(18);
                var bytesHex = '';
                
                // Read instruction bytes (4 bytes for ARM64)
                for (var i = 0; i < 4; i++) {
                    bytesHex += ('0' + Memory.readU8(currentAddr.add(i)).toString(16)).slice(-2) + ' ';
                }
                
                log(addrStr + bytesHex.padEnd(14) + insn.mnemonic.padEnd(10) + ' ' + insn.opStr);
                
                // Stop at RET
                if (insn.mnemonic === 'ret' || insn.mnemonic === 'b') {
                    // Continue a bit after ret to catch multiple returns
                    if (insn.mnemonic === 'ret') {
                        count += 90; // Will stop soon
                    }
                }
                
                currentAddr = insn.next;
                count++;
            } catch (e) {
                log('  <error parsing at ' + currentAddr + ': ' + e + '>');
                break;
            }
        }
    } catch (e) {
        log('Error disassembling: ' + e);
    }
}

function dumpObjCMethod(className, methodName, maxInstructions) {
    try {
        var cls = ObjC.classes[className];
        if (!cls) {
            log('[-] Class not found: ' + className);
            return;
        }
        
        var method = cls[methodName];
        if (!method) {
            log('[-] Method not found: ' + className + ' ' + methodName);
            return;
        }
        
        var impl = method.implementation;
        disasmFunction(impl, className + ' ' + methodName, maxInstructions);
        
    } catch (e) {
        log('Error: ' + e);
    }
}

function dumpMethodWithPseudocode(className, methodName) {
    log('\n' + '='.repeat(80));
    log('ANALYZING: ' + className + ' ' + methodName);
    log('='.repeat(80));
    
    try {
        var cls = ObjC.classes[className];
        if (!cls) {
            log('[-] Class not found: ' + className);
            return;
        }
        
        var method = cls[methodName];
        if (!method) {
            log('[-] Method not found: ' + methodName);
            return;
        }
        
        var impl = method.implementation;
        log('Implementation at: ' + impl);
        
        // Get method signature
        log('Method type encoding: ' + method.types);
        
        // Disassemble
        var currentAddr = impl;
        var instructions = [];
        var maxInstr = 150;
        
        for (var i = 0; i < maxInstr; i++) {
            try {
                var insn = Instruction.parse(currentAddr);
                instructions.push({
                    addr: currentAddr,
                    mnemonic: insn.mnemonic,
                    opStr: insn.opStr,
                    size: currentAddr.sub(impl).toInt32()
                });
                
                // Track interesting patterns
                var addrStr = ('+' + (currentAddr.sub(impl).toInt32())).padStart(6);
                var line = addrStr + '  ' + insn.mnemonic.padEnd(8) + ' ' + insn.opStr;
                
                // Annotate
                if (insn.mnemonic === 'bl' || insn.mnemonic === 'b') {
                    // Try to resolve target
                    try {
                        var target = insn.operands[0].value;
                        var sym = DebugSymbol.fromAddress(ptr(target));
                        if (sym && sym.name) {
                            line += '  ; ' + sym.name;
                        }
                    } catch (e) {}
                }
                
                if (insn.mnemonic === 'adrp' || insn.mnemonic === 'ldr' || insn.mnemonic === 'str') {
                    // Memory access - try to identify selectors
                }
                
                log(line);
                
                if (insn.mnemonic === 'ret') {
                    log('  --- return ---');
                }
                
                currentAddr = insn.next;
            } catch (e) {
                break;
            }
        }
        
    } catch (e) {
        log('Error: ' + e);
    }
}

// Analyze selector references in a method
function analyzeMethodCalls(className, methodName) {
    log('\n' + '='.repeat(80));
    log('METHOD CALLS IN: ' + className + ' ' + methodName);
    log('='.repeat(80));
    
    try {
        var cls = ObjC.classes[className];
        var method = cls[methodName];
        var impl = method.implementation;
        
        var currentAddr = impl;
        var calls = [];
        
        for (var i = 0; i < 200; i++) {
            try {
                var insn = Instruction.parse(currentAddr);
                
                if (insn.mnemonic === 'bl') {
                    try {
                        var target = ptr(insn.operands[0].value);
                        var sym = DebugSymbol.fromAddress(target);
                        if (sym && sym.name) {
                            var offset = currentAddr.sub(impl).toInt32();
                            calls.push({offset: offset, target: sym.name});
                        }
                    } catch (e) {}
                }
                
                if (insn.mnemonic === 'ret') break;
                currentAddr = insn.next;
            } catch (e) {
                break;
            }
        }
        
        calls.forEach(function(c) {
            log('  +' + c.offset.toString().padStart(4) + '  call ' + c.target);
        });
        
    } catch (e) {
        log('Error: ' + e);
    }
}

console.log('\n' + '='.repeat(80));
console.log('  AirDrop Function Disassembler');
console.log('='.repeat(80) + '\n');

if (ObjC.available) {
    
    // ========================================================================
    // Key functions to reverse engineer:
    // ========================================================================
    
    // 1. SFAirDropDiscoveryController - setDiscoverableMode:
    log('\n[1] SFAirDropDiscoveryController - Discovery Mode Setting');
    dumpMethodWithPseudocode('SFAirDropDiscoveryController', '- setDiscoverableMode:');
    analyzeMethodCalls('SFAirDropDiscoveryController', '- setDiscoverableMode:');
    
    // 2. SFBLEAdvertiser methods
    var SFBLEAdvertiser = ObjC.classes.SFBLEAdvertiser;
    if (SFBLEAdvertiser) {
        log('\n[2] SFBLEAdvertiser - BLE Advertisement');
        
        var bleMethods = SFBLEAdvertiser.$ownMethods;
        log('Available methods:');
        bleMethods.forEach(function(m) { log('  ' + m); });
        
        // Find and disassemble start method
        bleMethods.forEach(function(m) {
            if (m.indexOf('start') !== -1 || m.indexOf('advertis') !== -1) {
                dumpMethodWithPseudocode('SFBLEAdvertiser', m);
                analyzeMethodCalls('SFBLEAdvertiser', m);
            }
        });
    }
    
    // 3. CUBonjourAdvertiser - Bonjour/mDNS
    var CUBonjourAdvertiser = ObjC.classes.CUBonjourAdvertiser;
    if (CUBonjourAdvertiser) {
        log('\n[3] CUBonjourAdvertiser - Bonjour/mDNS');
        
        var bonjourMethods = CUBonjourAdvertiser.$ownMethods;
        log('Available methods:');
        bonjourMethods.forEach(function(m) { log('  ' + m); });
        
        bonjourMethods.forEach(function(m) {
            if (m.indexOf('start') !== -1 || m.indexOf('TXT') !== -1 || m.indexOf('init') !== -1) {
                dumpMethodWithPseudocode('CUBonjourAdvertiser', m);
            }
        });
    }
    
    // 4. NSNetService - setTXTRecordData (critical for mDNS)
    log('\n[4] NSNetService - TXT Record');
    analyzeMethodCalls('NSNetService', '- setTXTRecordData:');
    
    // 5. Look for SFCompanionAdvertiser
    var SFCompanionAdvertiser = ObjC.classes.SFCompanionAdvertiser;
    if (SFCompanionAdvertiser) {
        log('\n[5] SFCompanionAdvertiser');
        var compMethods = SFCompanionAdvertiser.$ownMethods;
        log('Available methods:');
        compMethods.forEach(function(m) { log('  ' + m); });
    }
    
    // 6. Look for RPPrivateAdvertiser
    var RPPrivateAdvertiser = ObjC.classes.RPPrivateAdvertiser;
    if (RPPrivateAdvertiser) {
        log('\n[6] RPPrivateAdvertiser');
        var rpMethods = RPPrivateAdvertiser.$ownMethods;
        log('Available methods:');
        rpMethods.forEach(function(m) { log('  ' + m); });
        
        rpMethods.forEach(function(m) {
            if (m.indexOf('start') !== -1 || m.indexOf('advertis') !== -1) {
                dumpMethodWithPseudocode('RPPrivateAdvertiser', m);
            }
        });
    }
    
    // 7. RPServer - The actual server
    var RPServer = ObjC.classes.RPServer;
    if (RPServer) {
        log('\n[7] RPServer');
        var srvMethods = RPServer.$ownMethods;
        log('Available methods:');
        srvMethods.forEach(function(m) { log('  ' + m); });
        
        srvMethods.forEach(function(m) {
            if (m.indexOf('start') !== -1 || m.indexOf('listen') !== -1) {
                dumpMethodWithPseudocode('RPServer', m);
            }
        });
    }
}

console.log('\n' + '='.repeat(80));
console.log('  Disassembly complete');
console.log('='.repeat(80) + '\n');
