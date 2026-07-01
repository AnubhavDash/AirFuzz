/*
 * Frida script to trace AirDrop file receive functions in sharingd
 * 
 * Usage:
 *   frida -U sharingd -l airdrop_receive_trace.js
 *   or
 *   frida -n sharingd -l airdrop_receive_trace.js
 * 
 * This hooks the key functions involved in receiving AirDrop transfers
 */

// Color helpers for output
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

// ============================================================================
// Hook SDAirDropConnection - Main connection handler
// ============================================================================

if (ObjC.available) {
    const SDAirDropConnection = ObjC.classes.SDAirDropConnection;
    
    if (SDAirDropConnection) {
        log(GREEN, 'INIT', 'SDAirDropConnection found - hooking methods');
        
        // Hook didReceiveRequest: - Main entry point for requests
        const didReceiveRequest = SDAirDropConnection['- didReceiveRequest:'];
        if (didReceiveRequest) {
            Interceptor.attach(didReceiveRequest.implementation, {
                onEnter(args) {
                    const self = new ObjC.Object(args[0]);
                    const request = args[2];
                    log(CYAN, 'REQUEST', '='.repeat(60));
                    log(CYAN, 'REQUEST', 'didReceiveRequest called');
                    
                    // Try to get request info
                    try {
                        const reqObj = new ObjC.Object(request);
                        log(CYAN, 'REQUEST', `Request class: ${reqObj.$className}`);
                        log(CYAN, 'REQUEST', `Request: ${reqObj.toString()}`);
                    } catch (e) {
                        log(RED, 'ERROR', `Could not parse request: ${e}`);
                    }
                },
                onLeave(retval) {
                    log(CYAN, 'REQUEST', 'didReceiveRequest returned');
                }
            });
        }
        
        // Hook startReceivingFile: - Where file receive begins
        const startReceiving = SDAirDropConnection['- startReceivingFile:'];
        if (startReceiving) {
            Interceptor.attach(startReceiving.implementation, {
                onEnter(args) {
                    log(MAGENTA, 'RECEIVE', '='.repeat(60));
                    log(MAGENTA, 'RECEIVE', 'startReceivingFile called');
                    
                    try {
                        const destination = new ObjC.Object(args[2]);
                        log(MAGENTA, 'RECEIVE', `Destination: ${destination.toString()}`);
                    } catch (e) {}
                }
            });
        }
        
        // Hook parseAskRequest: - Parse the /Ask request
        const parseAsk = SDAirDropConnection['- parseAskRequest:'];
        if (parseAsk) {
            Interceptor.attach(parseAsk.implementation, {
                onEnter(args) {
                    log(YELLOW, 'ASK', '='.repeat(60));
                    log(YELLOW, 'ASK', 'parseAskRequest called');
                    
                    try {
                        const data = new ObjC.Object(args[2]);
                        if (data && data.bytes) {
                            const length = data.length();
                            log(YELLOW, 'ASK', `Data length: ${length} bytes`);
                            
                            // Dump first 200 bytes
                            if (length > 0) {
                                const bytes = data.bytes();
                                const preview = Memory.readByteArray(bytes, Math.min(length, 200));
                                log(YELLOW, 'ASK', `Data preview: ${hexdump(preview, {length: 200, header: false})}`);
                            }
                        }
                    } catch (e) {
                        log(RED, 'ERROR', `Parse ask error: ${e}`);
                    }
                }
            });
        }
        
        // Hook parseDiscoverRequest: - Parse the /Discover request
        const parseDiscover = SDAirDropConnection['- parseDiscoverRequest:'];
        if (parseDiscover) {
            Interceptor.attach(parseDiscover.implementation, {
                onEnter(args) {
                    log(GREEN, 'DISCOVER', '='.repeat(60));
                    log(GREEN, 'DISCOVER', 'parseDiscoverRequest called');
                }
            });
        }
        
        // Hook handleAskRequest: - Handle the /Ask request  
        const handleAsk = SDAirDropConnection['- handleAskRequest:'];
        if (handleAsk) {
            Interceptor.attach(handleAsk.implementation, {
                onEnter(args) {
                    log(YELLOW, 'ASK', 'handleAskRequest called');
                    
                    try {
                        const askReq = new ObjC.Object(args[2]);
                        log(YELLOW, 'ASK', `AskRequest: ${askReq.toString()}`);
                    } catch (e) {}
                }
            });
        }
    } else {
        log(RED, 'ERROR', 'SDAirDropConnection not found');
    }
    
    // ============================================================================
    // Hook SDAirDropReceiveHandler - File receive handler
    // ============================================================================
    
    const SDAirDropReceiveHandler = ObjC.classes.SDAirDropReceiveHandler;
    if (SDAirDropReceiveHandler) {
        log(GREEN, 'INIT', 'SDAirDropReceiveHandler found');
        
        // List all methods
        const methods = SDAirDropReceiveHandler.$ownMethods;
        log(BLUE, 'METHODS', `SDAirDropReceiveHandler has ${methods.length} methods`);
        methods.forEach(m => {
            log(BLUE, 'METHOD', m);
        });
    }
    
    // ============================================================================
    // Hook SDAirDropCompressor - Compression/decompression
    // ============================================================================
    
    const SDAirDropCompressor = ObjC.classes.SDAirDropCompressor;
    if (SDAirDropCompressor) {
        log(GREEN, 'INIT', 'SDAirDropCompressor found - hooking methods');
        
        // List all methods
        const methods = SDAirDropCompressor.$ownMethods;
        methods.forEach(m => {
            log(BLUE, 'COMPRESSOR', `Method: ${m}`);
        });
        
        // Hook execute method
        const execute = SDAirDropCompressor['- executeWithError:'];
        if (execute) {
            Interceptor.attach(execute.implementation, {
                onEnter(args) {
                    log(MAGENTA, 'COMPRESS', 'executeWithError called');
                }
            });
        }
    }
    
    // ============================================================================
    // Hook SDAirDropReceiveManager
    // ============================================================================
    
    const SDAirDropReceiveManager = ObjC.classes.SDAirDropReceiveManager;
    if (SDAirDropReceiveManager) {
        log(GREEN, 'INIT', 'SDAirDropReceiveManager found');
        
        const didReceiveNew = SDAirDropReceiveManager['- listener:didReceiveNewRequest:'];
        if (didReceiveNew) {
            Interceptor.attach(didReceiveNew.implementation, {
                onEnter(args) {
                    log(CYAN, 'MANAGER', '='.repeat(60));
                    log(CYAN, 'MANAGER', 'listener:didReceiveNewRequest: called');
                    
                    try {
                        const request = new ObjC.Object(args[3]);
                        log(CYAN, 'MANAGER', `Request: ${request.toString()}`);
                    } catch (e) {}
                }
            });
        }
    }
    
    // ============================================================================
    // Hook NSFileManager for file writes
    // ============================================================================
    
    const NSFileManager = ObjC.classes.NSFileManager;
    if (NSFileManager) {
        // Hook createFileAtPath:contents:attributes:
        const createFile = NSFileManager['- createFileAtPath:contents:attributes:'];
        if (createFile) {
            Interceptor.attach(createFile.implementation, {
                onEnter(args) {
                    try {
                        const path = new ObjC.Object(args[2]).toString();
                        const contents = new ObjC.Object(args[3]);
                        
                        // Only log AirDrop related paths
                        if (path.includes('AirDrop') || path.includes('airdrop') || 
                            path.includes('/tmp/') || path.includes('Downloads')) {
                            log(RED, 'FILE_WRITE', '='.repeat(60));
                            log(RED, 'FILE_WRITE', `Path: ${path}`);
                            log(RED, 'FILE_WRITE', `Contents length: ${contents ? contents.length() : 0}`);
                        }
                    } catch (e) {}
                }
            });
        }
        
        // Hook createDirectoryAtURL:withIntermediateDirectories:attributes:error:
        const createDir = NSFileManager['- createDirectoryAtURL:withIntermediateDirectories:attributes:error:'];
        if (createDir) {
            Interceptor.attach(createDir.implementation, {
                onEnter(args) {
                    try {
                        const url = new ObjC.Object(args[2]);
                        const path = url.path().toString();
                        
                        if (path.includes('AirDrop') || path.includes('airdrop') || 
                            path.includes('/tmp/') || path.includes('Downloads')) {
                            log(YELLOW, 'MKDIR', `Creating directory: ${path}`);
                        }
                    } catch (e) {}
                }
            });
        }
    }
    
    // ============================================================================
    // Hook CFReadStreamRead to see raw data
    // ============================================================================
    
    const CFReadStreamRead = Module.findExportByName(null, 'CFReadStreamRead');
    if (CFReadStreamRead) {
        let uploadDataCapture = false;
        
        Interceptor.attach(CFReadStreamRead, {
            onEnter(args) {
                this.buffer = args[1];
                this.maxLen = args[2].toInt32();
            },
            onLeave(retval) {
                const bytesRead = retval.toInt32();
                if (bytesRead > 0 && bytesRead < 10000) {
                    // Check if it looks like CPIO data
                    try {
                        const preview = Memory.readByteArray(this.buffer, Math.min(bytesRead, 16));
                        const header = Array.from(new Uint8Array(preview)).map(b => 
                            String.fromCharCode(b)).join('');
                        
                        if (header.startsWith('070701') || header.includes('PK')) {
                            log(RED, 'STREAM_READ', `=== CPIO/Archive data detected ===`);
                            log(RED, 'STREAM_READ', `Read ${bytesRead} bytes`);
                            log(RED, 'STREAM_READ', hexdump(preview, {length: 16, header: false}));
                        }
                    } catch (e) {}
                }
            }
        });
    }
    
} else {
    log(RED, 'ERROR', 'Objective-C runtime not available');
}

log(GREEN, 'READY', 'AirDrop receive trace script loaded');
log(GREEN, 'READY', 'Waiting for AirDrop transfers...');
