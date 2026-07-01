/*
 * AirDrop Function Disassembler & Exporter (ARM64e with PAC)
 * Properly handles PAC pointers on Apple Silicon
 * Usage: frida -n sharingd -l export_disasm.js
 */

var outputDir = '/tmp/airdrop_disasm';

function log(msg) {
    console.log(msg);
}

function writeFile(filename, content) {
    var f = new File(filename, 'w');
    f.write(content);
    f.close();
    return true;
}

// ARM64e PAC pointer stripping using Frida's built-in
function stripPAC(addr) {
    try {
        // Use Frida's sign stripping - for ARM64e
        return addr.strip();
    } catch (e) {
        // Fallback: manual strip - clear upper bits
        // PAC uses bits 47+ typically
        var str = addr.toString(16);
        // Remove 0x prefix if present
        if (str.startsWith('0x')) str = str.substring(2);
        // Pad to 16 chars
        str = str.padStart(16, '0');
        // Keep lower 48 bits (12 hex chars)
        var lower = str.substring(4);
        return ptr('0x' + lower);
    }
}

function hexdump_custom(addr, length) {
    var result = '';
    try {
        for (var i = 0; i < length; i += 16) {
            var hexPart = '';
            var asciiPart = '';
            var offset = i.toString(16).padStart(8, '0');
            
            for (var j = 0; j < 16 && i + j < length; j++) {
                try {
                    var b = Memory.readU8(addr.add(i + j));
                    hexPart += b.toString(16).padStart(2, '0') + ' ';
                    asciiPart += (b >= 32 && b < 127) ? String.fromCharCode(b) : '.';
                } catch (e) {
                    hexPart += '?? ';
                    asciiPart += '?';
                }
            }
            result += offset + '  ' + hexPart.padEnd(48) + '  ' + asciiPart + '\n';
        }
    } catch (e) {
        result = 'Error reading memory: ' + e + '\n';
    }
    return result;
}

function disassembleARM64(addr, maxBytes) {
    maxBytes = maxBytes || 512;
    var result = '';
    
    try {
        // ARM64 instructions are 4 bytes each
        for (var i = 0; i < maxBytes; i += 4) {
            var instrAddr = addr.add(i);
            var instr;
            try {
                instr = Memory.readU32(instrAddr);
            } catch (e) {
                result += '+' + i.toString().padStart(5) + '  ' + instrAddr + '  <unreadable>\n';
                break;
            }
            
            // Reverse bytes for display (little endian)
            var b0 = (instr & 0xff).toString(16).padStart(2, '0');
            var b1 = ((instr >> 8) & 0xff).toString(16).padStart(2, '0');
            var b2 = ((instr >> 16) & 0xff).toString(16).padStart(2, '0');
            var b3 = ((instr >> 24) & 0xff).toString(16).padStart(2, '0');
            var bytesStr = b0 + ' ' + b1 + ' ' + b2 + ' ' + b3;
            
            // Decode instruction
            var decoded = decodeARM64Instruction(instr, instrAddr);
            
            var line = '+' + i.toString().padStart(5) + '  ' + instrAddr + '  ' + 
                       bytesStr + '  ' + decoded;
            result += line + '\n';
            
            // Stop on ret (but continue a bit more for alternate paths)
            if ((instr & 0xfffffc1f) === 0xd65f0000) {
                result += '  ; --- return ---\n';
                if (i > maxBytes / 2) break;
            }
        }
    } catch (e) {
        result += 'Error: ' + e + '\n';
    }
    
    return result;
}

function decodeARM64Instruction(instr, addr) {
    // RET
    if ((instr & 0xfffffc1f) === 0xd65f0000) {
        var rn = (instr >> 5) & 0x1f;
        return rn === 30 ? 'ret' : 'ret x' + rn;
    }
    
    // RETAB/RETAA (authenticated return)
    if (instr === 0xd65f0bff) return 'retab';
    if (instr === 0xd65f0fff) return 'retaa';
    
    // BL (branch with link)
    if ((instr & 0xfc000000) === 0x94000000) {
        var imm26 = instr & 0x3ffffff;
        if (imm26 & 0x2000000) imm26 = imm26 - 0x4000000; // sign extend
        var target = addr.add(imm26 * 4);
        var sym = DebugSymbol.fromAddress(target);
        var symName = sym && sym.name ? ' ; ' + sym.name : '';
        return 'bl ' + target + symName;
    }
    
    // B (unconditional branch)
    if ((instr & 0xfc000000) === 0x14000000) {
        var imm26 = instr & 0x3ffffff;
        if (imm26 & 0x2000000) imm26 = imm26 - 0x4000000;
        var target = addr.add(imm26 * 4);
        return 'b ' + target;
    }
    
    // B.cond (conditional branch)
    if ((instr & 0xff000010) === 0x54000000) {
        var imm19 = (instr >> 5) & 0x7ffff;
        if (imm19 & 0x40000) imm19 = imm19 - 0x80000;
        var cond = instr & 0xf;
        var condNames = ['eq', 'ne', 'cs', 'cc', 'mi', 'pl', 'vs', 'vc', 
                         'hi', 'ls', 'ge', 'lt', 'gt', 'le', 'al', 'nv'];
        var target = addr.add(imm19 * 4);
        return 'b.' + condNames[cond] + ' ' + target;
    }
    
    // CBZ/CBNZ
    if ((instr & 0x7e000000) === 0x34000000) {
        var sf = (instr >> 31) & 1;
        var op = (instr >> 24) & 1;
        var imm19 = (instr >> 5) & 0x7ffff;
        if (imm19 & 0x40000) imm19 = imm19 - 0x80000;
        var rt = instr & 0x1f;
        var target = addr.add(imm19 * 4);
        var reg = sf ? 'x' : 'w';
        return (op ? 'cbnz' : 'cbz') + ' ' + reg + rt + ', ' + target;
    }
    
    // TBZ/TBNZ
    if ((instr & 0x7e000000) === 0x36000000) {
        var b5 = (instr >> 31) & 1;
        var op = (instr >> 24) & 1;
        var b40 = (instr >> 19) & 0x1f;
        var imm14 = (instr >> 5) & 0x3fff;
        if (imm14 & 0x2000) imm14 = imm14 - 0x4000;
        var rt = instr & 0x1f;
        var bit = (b5 << 5) | b40;
        var target = addr.add(imm14 * 4);
        var reg = b5 ? 'x' : 'w';
        return (op ? 'tbnz' : 'tbz') + ' ' + reg + rt + ', #' + bit + ', ' + target;
    }
    
    // STP pre-index
    if ((instr & 0x7fc00000) === 0xa9800000) {
        var imm7 = (instr >> 15) & 0x7f;
        if (imm7 & 0x40) imm7 = imm7 - 0x80;
        var rt2 = (instr >> 10) & 0x1f;
        var rn = (instr >> 5) & 0x1f;
        var rt = instr & 0x1f;
        var rnStr = rn === 31 ? 'sp' : 'x' + rn;
        return 'stp x' + rt + ', x' + rt2 + ', [' + rnStr + ', #' + (imm7 * 8) + ']!';
    }
    
    // STP signed offset
    if ((instr & 0x7fc00000) === 0xa9000000) {
        var imm7 = (instr >> 15) & 0x7f;
        if (imm7 & 0x40) imm7 = imm7 - 0x80;
        var rt2 = (instr >> 10) & 0x1f;
        var rn = (instr >> 5) & 0x1f;
        var rt = instr & 0x1f;
        var rnStr = rn === 31 ? 'sp' : 'x' + rn;
        return 'stp x' + rt + ', x' + rt2 + ', [' + rnStr + ', #' + (imm7 * 8) + ']';
    }
    
    // LDP post-index
    if ((instr & 0x7fc00000) === 0xa8c00000) {
        var imm7 = (instr >> 15) & 0x7f;
        if (imm7 & 0x40) imm7 = imm7 - 0x80;
        var rt2 = (instr >> 10) & 0x1f;
        var rn = (instr >> 5) & 0x1f;
        var rt = instr & 0x1f;
        var rnStr = rn === 31 ? 'sp' : 'x' + rn;
        return 'ldp x' + rt + ', x' + rt2 + ', [' + rnStr + '], #' + (imm7 * 8);
    }
    
    // LDP signed offset  
    if ((instr & 0x7fc00000) === 0xa9400000) {
        var imm7 = (instr >> 15) & 0x7f;
        if (imm7 & 0x40) imm7 = imm7 - 0x80;
        var rt2 = (instr >> 10) & 0x1f;
        var rn = (instr >> 5) & 0x1f;
        var rt = instr & 0x1f;
        var rnStr = rn === 31 ? 'sp' : 'x' + rn;
        return 'ldp x' + rt + ', x' + rt2 + ', [' + rnStr + ', #' + (imm7 * 8) + ']';
    }
    
    // STR (immediate unsigned offset)
    if ((instr & 0xffc00000) === 0xf9000000) {
        var imm12 = (instr >> 10) & 0xfff;
        var rn = (instr >> 5) & 0x1f;
        var rt = instr & 0x1f;
        var rnStr = rn === 31 ? 'sp' : 'x' + rn;
        return 'str x' + rt + ', [' + rnStr + ', #' + (imm12 * 8) + ']';
    }
    
    // LDR (immediate unsigned offset)
    if ((instr & 0xffc00000) === 0xf9400000) {
        var imm12 = (instr >> 10) & 0xfff;
        var rn = (instr >> 5) & 0x1f;
        var rt = instr & 0x1f;
        var rnStr = rn === 31 ? 'sp' : 'x' + rn;
        return 'ldr x' + rt + ', [' + rnStr + ', #' + (imm12 * 8) + ']';
    }
    
    // STRB
    if ((instr & 0xffc00000) === 0x39000000) {
        var imm12 = (instr >> 10) & 0xfff;
        var rn = (instr >> 5) & 0x1f;
        var rt = instr & 0x1f;
        var rnStr = rn === 31 ? 'sp' : 'x' + rn;
        return 'strb w' + rt + ', [' + rnStr + ', #' + imm12 + ']';
    }
    
    // LDRB
    if ((instr & 0xffc00000) === 0x39400000) {
        var imm12 = (instr >> 10) & 0xfff;
        var rn = (instr >> 5) & 0x1f;
        var rt = instr & 0x1f;
        var rnStr = rn === 31 ? 'sp' : 'x' + rn;
        return 'ldrb w' + rt + ', [' + rnStr + ', #' + imm12 + ']';
    }
    
    // ADD immediate
    if ((instr & 0x7f800000) === 0x11000000) {
        var sf = (instr >> 31) & 1;
        var sh = (instr >> 22) & 1;
        var imm12 = (instr >> 10) & 0xfff;
        var rn = (instr >> 5) & 0x1f;
        var rd = instr & 0x1f;
        var reg = sf ? 'x' : 'w';
        var rnStr = rn === 31 ? 'sp' : reg + rn;
        var rdStr = rd === 31 ? 'sp' : reg + rd;
        var imm = sh ? (imm12 << 12) : imm12;
        return 'add ' + rdStr + ', ' + rnStr + ', #0x' + imm.toString(16);
    }
    
    // SUB immediate
    if ((instr & 0x7f800000) === 0x51000000) {
        var sf = (instr >> 31) & 1;
        var sh = (instr >> 22) & 1;
        var imm12 = (instr >> 10) & 0xfff;
        var rn = (instr >> 5) & 0x1f;
        var rd = instr & 0x1f;
        var reg = sf ? 'x' : 'w';
        var rnStr = rn === 31 ? 'sp' : reg + rn;
        var rdStr = rd === 31 ? 'sp' : reg + rd;
        var imm = sh ? (imm12 << 12) : imm12;
        return 'sub ' + rdStr + ', ' + rnStr + ', #0x' + imm.toString(16);
    }
    
    // MOV register (ORR with ZR)
    if ((instr & 0x7fe0ffe0) === 0x2a0003e0) {
        var sf = (instr >> 31) & 1;
        var rm = (instr >> 16) & 0x1f;
        var rd = instr & 0x1f;
        var reg = sf ? 'x' : 'w';
        return 'mov ' + reg + rd + ', ' + reg + rm;
    }
    
    // MOVZ
    if ((instr & 0x7f800000) === 0x52800000) {
        var sf = (instr >> 31) & 1;
        var hw = (instr >> 21) & 3;
        var imm16 = (instr >> 5) & 0xffff;
        var rd = instr & 0x1f;
        var reg = sf ? 'x' : 'w';
        var shift = hw * 16;
        if (shift === 0) {
            return 'mov ' + reg + rd + ', #0x' + imm16.toString(16);
        }
        return 'movz ' + reg + rd + ', #0x' + imm16.toString(16) + ', lsl #' + shift;
    }
    
    // MOVK
    if ((instr & 0x7f800000) === 0x72800000) {
        var sf = (instr >> 31) & 1;
        var hw = (instr >> 21) & 3;
        var imm16 = (instr >> 5) & 0xffff;
        var rd = instr & 0x1f;
        var reg = sf ? 'x' : 'w';
        var shift = hw * 16;
        return 'movk ' + reg + rd + ', #0x' + imm16.toString(16) + ', lsl #' + shift;
    }
    
    // ADRP
    if ((instr & 0x9f000000) === 0x90000000) {
        var rd = instr & 0x1f;
        var immlo = (instr >> 29) & 3;
        var immhi = (instr >> 5) & 0x7ffff;
        var imm = ((immhi << 2) | immlo) << 12;
        // Sign extend
        if (imm & 0x100000000) imm = imm - 0x200000000;
        return 'adrp x' + rd + ', #0x' + (imm >>> 0).toString(16);
    }
    
    // ADR
    if ((instr & 0x9f000000) === 0x10000000) {
        var rd = instr & 0x1f;
        var immlo = (instr >> 29) & 3;
        var immhi = (instr >> 5) & 0x7ffff;
        var imm = (immhi << 2) | immlo;
        if (imm & 0x100000) imm = imm - 0x200000;
        var target = addr.add(imm);
        return 'adr x' + rd + ', ' + target;
    }
    
    // BLR
    if ((instr & 0xfffffc1f) === 0xd63f0000) {
        var rn = (instr >> 5) & 0x1f;
        return 'blr x' + rn;
    }
    
    // BLRAA/BLRAB (authenticated)
    if ((instr & 0xfefff800) === 0xd63f0800) {
        var rn = (instr >> 5) & 0x1f;
        var rm = instr & 0x1f;
        var m = (instr >> 10) & 1;
        return (m ? 'blrab' : 'blraa') + ' x' + rn + ', x' + rm;
    }
    
    // BR
    if ((instr & 0xfffffc1f) === 0xd61f0000) {
        var rn = (instr >> 5) & 0x1f;
        return 'br x' + rn;
    }
    
    // NOP
    if (instr === 0xd503201f) {
        return 'nop';
    }
    
    // PACIBSP/AUTIBSP
    if (instr === 0xd503237f) return 'pacibsp';
    if (instr === 0xd50323bf) return 'autibsp';
    
    // CMP immediate
    if ((instr & 0x7f800000) === 0x71000000) {
        var sf = (instr >> 31) & 1;
        var imm12 = (instr >> 10) & 0xfff;
        var rn = (instr >> 5) & 0x1f;
        var reg = sf ? 'x' : 'w';
        return 'cmp ' + reg + rn + ', #' + imm12;
    }
    
    // CMP register
    if ((instr & 0x7fe0fc1f) === 0x6b00001f) {
        var sf = (instr >> 31) & 1;
        var rm = (instr >> 16) & 0x1f;
        var rn = (instr >> 5) & 0x1f;
        var reg = sf ? 'x' : 'w';
        return 'cmp ' + reg + rn + ', ' + reg + rm;
    }
    
    // CSEL
    if ((instr & 0x7fe00c00) === 0x1a800000) {
        var sf = (instr >> 31) & 1;
        var rm = (instr >> 16) & 0x1f;
        var cond = (instr >> 12) & 0xf;
        var rn = (instr >> 5) & 0x1f;
        var rd = instr & 0x1f;
        var reg = sf ? 'x' : 'w';
        var condNames = ['eq', 'ne', 'cs', 'cc', 'mi', 'pl', 'vs', 'vc', 
                         'hi', 'ls', 'ge', 'lt', 'gt', 'le', 'al', 'nv'];
        return 'csel ' + reg + rd + ', ' + reg + rn + ', ' + reg + rm + ', ' + condNames[cond];
    }
    
    // AND immediate
    if ((instr & 0x7f800000) === 0x12000000) {
        var sf = (instr >> 31) & 1;
        var rd = instr & 0x1f;
        var rn = (instr >> 5) & 0x1f;
        var reg = sf ? 'x' : 'w';
        return 'and ' + reg + rd + ', ' + reg + rn + ', #<imm>';
    }
    
    // ORR immediate  
    if ((instr & 0x7f800000) === 0x32000000) {
        var sf = (instr >> 31) & 1;
        var rd = instr & 0x1f;
        var rn = (instr >> 5) & 0x1f;
        var reg = sf ? 'x' : 'w';
        if (rn === 31) {
            return 'mov ' + reg + rd + ', #<imm>';
        }
        return 'orr ' + reg + rd + ', ' + reg + rn + ', #<imm>';
    }
    
    // Return hex if unknown
    return '.inst 0x' + instr.toString(16).padStart(8, '0');
}

function analyzeObjCMethod(className, methodName) {
    var result = '';
    result += '='.repeat(80) + '\n';
    result += 'Class: ' + className + '\n';
    result += 'Method: ' + methodName + '\n';
    result += '='.repeat(80) + '\n\n';
    
    try {
        var cls = ObjC.classes[className];
        if (!cls) {
            result += 'ERROR: Class not found\n';
            return result;
        }
        
        var method = cls[methodName];
        if (!method) {
            result += 'ERROR: Method not found\n';
            return result;
        }
        
        var rawImpl = method.implementation;
        var impl = stripPAC(rawImpl);
        
        result += 'Raw Implementation: ' + rawImpl + '\n';
        result += 'Stripped Address: ' + impl + '\n';
        result += 'Type Encoding: ' + method.types + '\n';
        
        // Find module
        var module = Process.findModuleByAddress(impl);
        if (module) {
            result += 'Module: ' + module.name + '\n';
            result += 'Module Base: ' + module.base + '\n';
            var offset = impl.sub(module.base);
            result += 'Offset in Module: 0x' + offset.toString(16) + '\n';
        }
        
        result += '\n--- DISASSEMBLY (ARM64) ---\n\n';
        result += disassembleARM64(impl, 400);
        
        result += '\n--- RAW HEXDUMP ---\n\n';
        result += hexdump_custom(impl, 128);
        
    } catch (e) {
        result += 'ERROR: ' + e + '\n' + (e.stack || '') + '\n';
    }
    
    return result;
}

function analyzeCFunction(moduleName, funcName) {
    var result = '';
    result += '='.repeat(80) + '\n';
    result += 'Module: ' + moduleName + '\n';
    result += 'Function: ' + funcName + '\n';
    result += '='.repeat(80) + '\n\n';
    
    try {
        var addr = Module.findExportByName(moduleName, funcName);
        if (!addr) {
            result += 'ERROR: Function not found\n';
            return result;
        }
        
        var impl = stripPAC(addr);
        result += 'Address: ' + addr + '\n';
        result += 'Stripped: ' + impl + '\n';
        
        var module = Process.findModuleByAddress(impl);
        if (module) {
            var offset = impl.sub(module.base);
            result += 'Offset: 0x' + offset.toString(16) + '\n';
        }
        
        result += '\n--- DISASSEMBLY (ARM64) ---\n\n';
        result += disassembleARM64(impl, 600);
        
        result += '\n--- RAW HEXDUMP ---\n\n';
        result += hexdump_custom(impl, 256);
        
    } catch (e) {
        result += 'ERROR: ' + e + '\n';
    }
    
    return result;
}

function sanitizeName(name) {
    return name.replace(/[^a-zA-Z0-9_]/g, '_');
}

// ============================================================================
// Main Analysis
// ============================================================================

console.log('\n' + '='.repeat(80));
console.log('  AirDrop Function Disassembler & Exporter (ARM64e)');
console.log('  Output directory: ' + outputDir);
console.log('='.repeat(80) + '\n');

var importantFunctions = [];
var allOutput = '';

if (ObjC.available) {
    
    // ========================================================================
    // 1. SFAirDropDiscoveryController
    // ========================================================================
    
    var SFAirDropDiscoveryController = ObjC.classes.SFAirDropDiscoveryController;
    if (SFAirDropDiscoveryController) {
        log('[1] Analyzing SFAirDropDiscoveryController...');
        var methods = SFAirDropDiscoveryController.$ownMethods;
        log('    Found ' + methods.length + ' methods');
        
        ['- setDiscoverableMode:', '- discoverableMode', '- isVisible', '- invalidate', '- init'].forEach(function(m) {
            if (SFAirDropDiscoveryController[m]) {
                importantFunctions.push({ class: 'SFAirDropDiscoveryController', method: m, priority: 'HIGH' });
                var content = analyzeObjCMethod('SFAirDropDiscoveryController', m);
                allOutput += content + '\n\n';
                writeFile(outputDir + '/SFAirDropDiscoveryController_' + sanitizeName(m) + '.txt', content);
                log('    Exported: ' + m);
            }
        });
    }
    
    // ========================================================================
    // 2. SFBLEAdvertiser
    // ========================================================================
    
    var SFBLEAdvertiser = ObjC.classes.SFBLEAdvertiser;
    if (SFBLEAdvertiser) {
        log('\n[2] Analyzing SFBLEAdvertiser...');
        var methods = SFBLEAdvertiser.$ownMethods;
        log('    Found ' + methods.length + ' methods');
        
        ['- initWithType:', '- activateWithCompletion:', '- setPayloadData:', '- setPayloadFields:', 
         '- _preparePayload:', '- _preparePayloadNearbyAction:', '- _preparePayloadNearbyInfo:'].forEach(function(m) {
            if (SFBLEAdvertiser[m]) {
                importantFunctions.push({ class: 'SFBLEAdvertiser', method: m, priority: 'HIGH' });
                var content = analyzeObjCMethod('SFBLEAdvertiser', m);
                allOutput += content + '\n\n';
                writeFile(outputDir + '/SFBLEAdvertiser_' + sanitizeName(m) + '.txt', content);
                log('    Exported: ' + m);
            }
        });
    }
    
    // ========================================================================
    // 3. CUBonjourAdvertiser
    // ========================================================================
    
    var CUBonjourAdvertiser = ObjC.classes.CUBonjourAdvertiser;
    if (CUBonjourAdvertiser) {
        log('\n[3] Analyzing CUBonjourAdvertiser...');
        var methods = CUBonjourAdvertiser.$ownMethods;
        log('    Found ' + methods.length + ' methods');
        
        ['- init', '- activate', '- _activateLocked', '- _updateLocked', '- _updateTXTDictionary',
         '- setTxtDictionary:', '- setServiceType:', '- setName:', '- setPort:', '- setAdvertiseFlags:'].forEach(function(m) {
            if (CUBonjourAdvertiser[m]) {
                importantFunctions.push({ class: 'CUBonjourAdvertiser', method: m, priority: 'HIGH' });
                var content = analyzeObjCMethod('CUBonjourAdvertiser', m);
                allOutput += content + '\n\n';
                writeFile(outputDir + '/CUBonjourAdvertiser_' + sanitizeName(m) + '.txt', content);
                log('    Exported: ' + m);
            }
        });
    }
    
    // ========================================================================
    // 4. SDAirDropServer
    // ========================================================================
    
    var SDAirDropServer = ObjC.classes.SDAirDropServer;
    if (SDAirDropServer) {
        log('\n[4] Analyzing SDAirDropServer...');
        var methods = SDAirDropServer.$ownMethods;
        log('    Found ' + methods.length + ' methods');
        
        ['- init', '- start', '- startServer', '- startHTTPServer:', '- startProximityScanner',
         '- discoverableModeChanged:', '- discoverableByEveryone', '- discoverableByContactsOnly'].forEach(function(m) {
            if (SDAirDropServer[m]) {
                importantFunctions.push({ class: 'SDAirDropServer', method: m, priority: 'HIGH' });
                var content = analyzeObjCMethod('SDAirDropServer', m);
                allOutput += content + '\n\n';
                writeFile(outputDir + '/SDAirDropServer_' + sanitizeName(m) + '.txt', content);
                log('    Exported: ' + m);
            }
        });
    }
    
    // ========================================================================
    // 5. SDAirDropConnection
    // ========================================================================
    
    var SDAirDropConnection = ObjC.classes.SDAirDropConnection;
    if (SDAirDropConnection) {
        log('\n[5] Analyzing SDAirDropConnection...');
        var methods = SDAirDropConnection.$ownMethods;
        log('    Found ' + methods.length + ' methods');
        
        ['- handleDiscoverRequest', '- parseDiscoverRequest', '- sendDiscoverResponse:forKnownAlias:',
         '- handleAskRequest', '- parseAskRequest', '- sendAskResponse:', '- sendUploadResponse:', '- start'].forEach(function(m) {
            if (SDAirDropConnection[m]) {
                importantFunctions.push({ class: 'SDAirDropConnection', method: m, priority: 'HIGH' });
                var content = analyzeObjCMethod('SDAirDropConnection', m);
                allOutput += content + '\n\n';
                writeFile(outputDir + '/SDAirDropConnection_' + sanitizeName(m) + '.txt', content);
                log('    Exported: ' + m);
            }
        });
    }
    
    // ========================================================================
    // 6. NSNetService
    // ========================================================================
    
    var NSNetService = ObjC.classes.NSNetService;
    if (NSNetService) {
        log('\n[6] Analyzing NSNetService...');
        
        ['- setTXTRecordData:', '- publish', '- publishWithOptions:', '- setIncludesPeerToPeer:'].forEach(function(m) {
            if (NSNetService[m]) {
                importantFunctions.push({ class: 'NSNetService', method: m, priority: 'HIGH' });
                var content = analyzeObjCMethod('NSNetService', m);
                allOutput += content + '\n\n';
                writeFile(outputDir + '/NSNetService_' + sanitizeName(m) + '.txt', content);
                log('    Exported: ' + m);
            }
        });
    }
    
    // ========================================================================
    // 7. CBPeripheralManager
    // ========================================================================
    
    var CBPeripheralManager = ObjC.classes.CBPeripheralManager;
    if (CBPeripheralManager) {
        log('\n[7] Analyzing CBPeripheralManager...');
        
        ['- startAdvertising:', '- stopAdvertising'].forEach(function(m) {
            if (CBPeripheralManager[m]) {
                importantFunctions.push({ class: 'CBPeripheralManager', method: m, priority: 'HIGH' });
                var content = analyzeObjCMethod('CBPeripheralManager', m);
                allOutput += content + '\n\n';
                writeFile(outputDir + '/CBPeripheralManager_' + sanitizeName(m) + '.txt', content);
                log('    Exported: ' + m);
            }
        });
    }
}

// ========================================================================
// C Functions
// ========================================================================

log('\n[C] Analyzing C functions...');

[['libsystem_dnssd.dylib', 'DNSServiceRegister'],
 ['libsystem_dnssd.dylib', 'DNSServiceBrowse'],
 ['libsystem_dnssd.dylib', 'TXTRecordSetValue']].forEach(function(func) {
    importantFunctions.push({ module: func[0], function: func[1], priority: 'HIGH' });
    var content = analyzeCFunction(func[0], func[1]);
    allOutput += content + '\n\n';
    writeFile(outputDir + '/' + func[1] + '.txt', content);
    log('    Exported: ' + func[1]);
});

// ========================================================================
// Write summary
// ========================================================================

log('\n[SUMMARY] Writing summary files...');

var funcList = 'IMPORTANT AIRDROP FUNCTIONS FOR ANALYSIS\n';
funcList += '=' .repeat(60) + '\n\n';
funcList += 'Generated: ' + new Date().toISOString() + '\n';
funcList += 'Total functions: ' + importantFunctions.length + '\n\n';

funcList += '=== DISCOVERY ===\n';
funcList += 'SFAirDropDiscoveryController - setDiscoverableMode:\n';
funcList += 'SFAirDropDiscoveryController - isVisible\n\n';

funcList += '=== BLE ADVERTISING ===\n';
funcList += 'SFBLEAdvertiser - _preparePayloadNearbyAction:\n';
funcList += 'SFBLEAdvertiser - _preparePayloadNearbyInfo:\n';
funcList += 'CBPeripheralManager - startAdvertising:\n\n';

funcList += '=== BONJOUR/mDNS ===\n';
funcList += 'CUBonjourAdvertiser - _activateLocked\n';
funcList += 'CUBonjourAdvertiser - _updateTXTDictionary\n';
funcList += 'NSNetService - setIncludesPeerToPeer:\n';
funcList += 'DNSServiceRegister\n\n';

funcList += '=== HTTP SERVER ===\n';
funcList += 'SDAirDropServer - startHTTPServer:\n';
funcList += 'SDAirDropConnection - handleDiscoverRequest\n';
funcList += 'SDAirDropConnection - sendDiscoverResponse:\n\n';

funcList += '=== ALL FUNCTIONS ===\n\n';
importantFunctions.forEach(function(f) {
    if (f.class) {
        funcList += f.class + ' ' + f.method + '\n';
    } else {
        funcList += f.module + '!' + f.function + '\n';
    }
});

writeFile(outputDir + '/IMPORTANT_FUNCTIONS.txt', funcList);
writeFile(outputDir + '/ALL_DISASSEMBLY.txt', allOutput);

log('\n' + '='.repeat(80));
log('  EXPORT COMPLETE - ' + importantFunctions.length + ' functions');
log('  Output: ' + outputDir + '/');
log('='.repeat(80));
