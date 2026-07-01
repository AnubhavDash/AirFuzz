/*
 * Frida script to trace AirDrop file SEND functions in sharingd
 * 
 * Usage:
 *   frida -U sharingd -l airdrop_send_trace.js
 *   or
 *   frida -n sharingd -l airdrop_send_trace.js
 * 
 * This hooks the key functions involved in SENDING AirDrop transfers
 */

const RED = '\x1b[31m';
const GREEN = '\x1b[32m';
const YELLOW = '\x1b[33m';
const BLUE = '\x1b[34m';
const MAGENTA = '\x1b[35m';
const CYAN = '\x1b[36m';
const RESET = '\x1b[0m';

function log(color, tag, msg) {
    console.log(`${color}[${tag}]${RESET} ${msg}`);
}

if (ObjC.available) {
    
    // ============================================================================
    // Hook SDAirDropClient - Client for sending files
    // ============================================================================
    
    const SDAirDropClient = ObjC.classes.SDAirDropClient;
    if (SDAirDropClient) {
        log(GREEN, 'INIT', 'SDAirDropClient found - hooking send methods');
        
        // List all methods to find send-related ones
        const methods = SDAirDropClient.$ownMethods;
        const sendMethods = methods.filter(m => 
            m.toLowerCase().includes('send') || 
            m.toLowerCase().includes('transfer') ||
            m.toLowerCase().includes('upload'));
        
        log(BLUE, 'METHODS', `Found ${sendMethods.length} send-related methods:`);
        sendMethods.forEach(m => log(BLUE, 'METHOD', m));
        
        // Hook common send methods if they exist
        ['sendFileWithPath:', 'sendFiles:', 'startTransfer:', 'uploadFile:'].forEach(sel => {
            const method = SDAirDropClient['- ' + sel];
            if (method) {
                Interceptor.attach(method.implementation, {
                    onEnter(args) {
                        log(CYAN, 'SEND', `=== ${sel} called ===`);
                        try {
                            const param = new ObjC.Object(args[2]);
                            log(CYAN, 'SEND', `Parameter: ${param.toString()}`);
                        } catch (e) {}
                    }
                });
            }
        });
    }
    
    // ============================================================================
    // Hook SDAirDropSendStateMachine
    // ============================================================================
    
    // This is a Swift class, need to find it differently
    const classes = ObjC.classes;
    Object.keys(classes).forEach(className => {
        if (className.includes('SDAirDropSend') && !className.includes('$')) {
            log(GREEN, 'FOUND', `Send class: ${className}`);
            
            const cls = classes[className];
            if (cls.$ownMethods) {
                cls.$ownMethods.forEach(m => {
                    if (m.includes('send') || m.includes('Send') || 
                        m.includes('upload') || m.includes('Upload') ||
                        m.includes('start') || m.includes('Start')) {
                        log(BLUE, className, m);
                    }
                });
            }
        }
    });
    
    // ============================================================================
    // Hook SDAirDropCompressor for send compression
    // ============================================================================
    
    const SDAirDropCompressor = ObjC.classes.SDAirDropCompressor;
    if (SDAirDropCompressor) {
        log(GREEN, 'INIT', 'SDAirDropCompressor found');
        
        // Hook init to see what's being compressed
        const initMethods = SDAirDropCompressor.$ownMethods.filter(m => m.includes('init'));
        initMethods.forEach(sel => {
            const method = SDAirDropCompressor[sel];
            if (method) {
                Interceptor.attach(method.implementation, {
                    onEnter(args) {
                        log(MAGENTA, 'COMPRESS', `${sel} called`);
                        
                        // Try to get parameters
                        for (let i = 2; i < 6; i++) {
                            try {
                                const obj = new ObjC.Object(args[i]);
                                if (obj && obj.toString) {
                                    log(MAGENTA, 'COMPRESS', `  arg${i}: ${obj.toString()}`);
                                }
                            } catch (e) {}
                        }
                    }
                });
            }
        });
        
        // Hook write methods
        const writeMethods = SDAirDropCompressor.$ownMethods.filter(m => 
            m.includes('write') || m.includes('Write'));
        writeMethods.forEach(sel => {
            const method = SDAirDropCompressor[sel];
            if (method) {
                Interceptor.attach(method.implementation, {
                    onEnter(args) {
                        log(YELLOW, 'COMPRESS', `${sel} called`);
                    }
                });
            }
        });
    }
    
    // ============================================================================
    // Hook SDAirDropConnection for outgoing requests
    // ============================================================================
    
    const SDAirDropConnection = ObjC.classes.SDAirDropConnection;
    if (SDAirDropConnection) {
        // Hook sendDiscoverRequest
        const sendDiscover = SDAirDropConnection['- sendDiscoverRequest:'];
        if (sendDiscover) {
            Interceptor.attach(sendDiscover.implementation, {
                onEnter(args) {
                    log(GREEN, 'DISCOVER', '=== sendDiscoverRequest called ===');
                    try {
                        const data = new ObjC.Object(args[2]);
                        if (data && data.bytes) {
                            log(GREEN, 'DISCOVER', `Data length: ${data.length()}`);
                        }
                    } catch (e) {}
                }
            });
        }
        
        // Hook sendAskRequest  
        const sendAsk = SDAirDropConnection['- sendAskRequest:'];
        if (sendAsk) {
            Interceptor.attach(sendAsk.implementation, {
                onEnter(args) {
                    log(YELLOW, 'ASK', '=== sendAskRequest called ===');
                    try {
                        const data = new ObjC.Object(args[2]);
                        log(YELLOW, 'ASK', `Request: ${data.toString()}`);
                    } catch (e) {}
                }
            });
        }
        
        // Hook sendUploadRequest
        const sendUpload = SDAirDropConnection['- sendUploadRequest:'];
        if (sendUpload) {
            Interceptor.attach(sendUpload.implementation, {
                onEnter(args) {
                    log(RED, 'UPLOAD', '=== sendUploadRequest called ===');
                }
            });
        }
    }
    
    // ============================================================================
    // Hook file reading for send
    // ============================================================================
    
    const NSData = ObjC.classes.NSData;
    if (NSData) {
        // Hook dataWithContentsOfURL:
        const dataWithURL = NSData['+ dataWithContentsOfURL:'];
        if (dataWithURL) {
            Interceptor.attach(dataWithURL.implementation, {
                onEnter(args) {
                    try {
                        const url = new ObjC.Object(args[2]);
                        const path = url.path().toString();
                        
                        // Log if it looks like a file being sent
                        if (!path.includes('Library/Caches') && 
                            !path.includes('.plist') &&
                            !path.includes('com.apple')) {
                            log(BLUE, 'FILE_READ', `Reading file: ${path}`);
                        }
                    } catch (e) {}
                }
            });
        }
    }
    
    // ============================================================================
    // Hook CFWriteStreamWrite to see outgoing data
    // ============================================================================
    
    const CFWriteStreamWrite = Module.findExportByName(null, 'CFWriteStreamWrite');
    if (CFWriteStreamWrite) {
        Interceptor.attach(CFWriteStreamWrite, {
            onEnter(args) {
                const buffer = args[1];
                const len = args[2].toInt32();
                
                if (len > 0 && len < 1000) {
                    try {
                        const preview = Memory.readByteArray(buffer, Math.min(len, 32));
                        const header = Array.from(new Uint8Array(preview))
                            .map(b => String.fromCharCode(b)).join('');
                        
                        // Check for HTTP or CPIO
                        if (header.startsWith('POST') || header.startsWith('HTTP') ||
                            header.startsWith('070701')) {
                            log(RED, 'STREAM_WRITE', `Writing ${len} bytes`);
                            log(RED, 'STREAM_WRITE', hexdump(preview, {length: 32, header: false}));
                        }
                    } catch (e) {}
                }
            }
        });
    }
    
    // ============================================================================
    // Trace CPIO creation
    // ============================================================================
    
    // Look for BOM/CPIO related functions
    const bomCreate = Module.findExportByName(null, 'BOMCopierNew');
    if (bomCreate) {
        Interceptor.attach(bomCreate, {
            onEnter(args) {
                log(MAGENTA, 'BOM', 'BOMCopierNew called - CPIO archive being created');
            }
        });
    }
    
    const bomCopy = Module.findExportByName(null, 'BOMCopierCopy');
    if (bomCopy) {
        Interceptor.attach(bomCopy, {
            onEnter(args) {
                log(MAGENTA, 'BOM', 'BOMCopierCopy called');
            }
        });
    }
    
} else {
    log(RED, 'ERROR', 'Objective-C runtime not available');
}

log(GREEN, 'READY', 'AirDrop SEND trace script loaded');
log(GREEN, 'READY', 'Now send a file via AirDrop to see the trace...');
