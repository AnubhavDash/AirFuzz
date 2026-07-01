/*
 * AirDrop Complete Receive Flow Tracer
 * =====================================
 * Hooks all key methods to trace file receive from start to finish
 * 
 * Usage: frida -n sharingd -l airdrop_receive_full.js
 */

const RED = '\x1b[31m';
const GREEN = '\x1b[32m';
const YELLOW = '\x1b[33m';
const BLUE = '\x1b[34m';
const MAGENTA = '\x1b[35m';
const CYAN = '\x1b[36m';
const RESET = '\x1b[0m';

function log(color, tag, msg) {
    const ts = new Date().toISOString().substr(11, 12);
    console.log(`${color}[${ts}][${tag}]${RESET} ${msg}`);
}

function hexPreview(ptr, len) {
    if (!ptr || len <= 0) return '';
    try {
        const bytes = Memory.readByteArray(ptr, Math.min(len, 64));
        return '\n' + hexdump(bytes, {offset: 0, length: Math.min(len, 64), header: false});
    } catch (e) {
        return `<error reading: ${e}>`;
    }
}

if (!ObjC.available) {
    console.log('[-] ObjC not available');
} else {
    console.log(GREEN + '\n========================================' + RESET);
    console.log(GREEN + ' AirDrop Receive Flow Tracer' + RESET);
    console.log(GREEN + '========================================\n' + RESET);
    
    const SDAirDropConnection = ObjC.classes.SDAirDropConnection;
    
    // =========================================================================
    // 1. didReceiveRequest: - Entry point for all incoming requests
    // =========================================================================
    Interceptor.attach(SDAirDropConnection['- didReceiveRequest:'].implementation, {
        onEnter(args) {
            const request = new ObjC.Object(args[2]);
            log(CYAN, 'ENTRY', '══════════════════════════════════════════════════════════');
            log(CYAN, 'ENTRY', 'didReceiveRequest: called');
            try {
                // Try to get the request method/path
                if (request.URL) {
                    log(CYAN, 'ENTRY', `URL: ${request.URL()}`);
                }
            } catch (e) {}
        }
    });
    
    // =========================================================================
    // 2. parseDiscoverRequest - Parsing the /Discover plist
    // =========================================================================
    Interceptor.attach(SDAirDropConnection['- parseDiscoverRequest'].implementation, {
        onEnter(args) {
            log(GREEN, 'DISCOVER', '──────────────────────────────────────────────────────');
            log(GREEN, 'DISCOVER', 'parseDiscoverRequest called');
        },
        onLeave(retval) {
            log(GREEN, 'DISCOVER', `Result: ${retval}`);
        }
    });
    
    // =========================================================================
    // 3. handleDiscoverRequest - Handling the /Discover request
    // =========================================================================
    Interceptor.attach(SDAirDropConnection['- handleDiscoverRequest'].implementation, {
        onEnter(args) {
            log(GREEN, 'DISCOVER', 'handleDiscoverRequest called');
        }
    });
    
    // =========================================================================
    // 4. parseAskRequest - Parsing the /Ask plist (file metadata)
    // =========================================================================
    Interceptor.attach(SDAirDropConnection['- parseAskRequest'].implementation, {
        onEnter(args) {
            log(YELLOW, 'ASK', '──────────────────────────────────────────────────────');
            log(YELLOW, 'ASK', 'parseAskRequest called');
            
            // Get self to read properties after parsing
            this.self = new ObjC.Object(args[0]);
        },
        onLeave(retval) {
            log(YELLOW, 'ASK', `Parse result: ${retval}`);
            
            // Try to read parsed properties
            try {
                const self = this.self;
                
                // These might be set after parsing
                const props = ['_senderComputerName', '_senderModelName', '_bundleID'];
                props.forEach(prop => {
                    try {
                        const val = self.valueForKey_(prop.substring(1));
                        if (val) {
                            log(YELLOW, 'ASK', `  ${prop}: ${val}`);
                        }
                    } catch (e) {}
                });
            } catch (e) {}
        }
    });
    
    // =========================================================================
    // 5. handleAskRequest - Handling the /Ask request (decides accept/reject)
    // =========================================================================
    Interceptor.attach(SDAirDropConnection['- handleAskRequest'].implementation, {
        onEnter(args) {
            log(YELLOW, 'ASK', 'handleAskRequest called');
        }
    });
    
    // =========================================================================
    // 6. makeDestinationDirectory - Creates the folder for received files
    // =========================================================================
    Interceptor.attach(SDAirDropConnection['- makeDestinationDirectory'].implementation, {
        onEnter(args) {
            log(MAGENTA, 'MKDIR', '──────────────────────────────────────────────────────');
            log(MAGENTA, 'MKDIR', 'makeDestinationDirectory called');
        },
        onLeave(retval) {
            log(MAGENTA, 'MKDIR', `Result: ${retval}`);
            
            // Try to get the destination URL
            try {
                const self = new ObjC.Object(args[0]);
                const dest = self.destination();
                if (dest) {
                    log(MAGENTA, 'MKDIR', `Destination: ${dest}`);
                }
            } catch (e) {}
        }
    });
    
    // =========================================================================
    // 7. startReceivingBody:error: - Starts receiving request body
    // =========================================================================
    Interceptor.attach(SDAirDropConnection['- startReceivingBody:error:'].implementation, {
        onEnter(args) {
            log(RED, 'BODY', '──────────────────────────────────────────────────────');
            log(RED, 'BODY', 'startReceivingBody:error: called');
        }
    });
    
    // =========================================================================
    // 8. startReceivingFile:error: - Actually starts file receive
    // =========================================================================
    Interceptor.attach(SDAirDropConnection['- startReceivingFile:error:'].implementation, {
        onEnter(args) {
            log(RED, 'FILE', '══════════════════════════════════════════════════════════');
            log(RED, 'FILE', '*** startReceivingFile:error: called ***');
            
            try {
                const self = new ObjC.Object(args[0]);
                const dest = self.destination();
                log(RED, 'FILE', `Destination: ${dest}`);
            } catch (e) {}
        }
    });
    
    // =========================================================================
    // 9. compressionType - Get the compression type (CPIO/ZIP)
    // =========================================================================
    Interceptor.attach(SDAirDropConnection['- compressionType'].implementation, {
        onLeave(retval) {
            log(BLUE, 'COMPRESS', `Compression type: ${retval}`);
        }
    });
    
    // =========================================================================
    // 10. handleReadStreamEvent:event: - Reads data from stream
    // =========================================================================
    Interceptor.attach(SDAirDropConnection['- handleReadStreamEvent:event:'].implementation, {
        onEnter(args) {
            const event = args[3];
            // Only log interesting events
            if (event != 0) {
                log(BLUE, 'STREAM', `handleReadStreamEvent event=${event}`);
            }
        }
    });
    
    // =========================================================================
    // 11. finishOperation - Completes the receive
    // =========================================================================
    Interceptor.attach(SDAirDropConnection['- finishOperation'].implementation, {
        onEnter(args) {
            log(GREEN, 'FINISH', '══════════════════════════════════════════════════════════');
            log(GREEN, 'FINISH', '*** finishOperation called - Transfer complete ***');
        }
    });
    
    // =========================================================================
    // Compressor Hooks
    // =========================================================================
    
    const SDAirDropCompressor = ObjC.classes.SDAirDropCompressor;
    if (SDAirDropCompressor) {
        Interceptor.attach(SDAirDropCompressor['- initWithReadStream:writeStream:'].implementation, {
            onEnter(args) {
                log(MAGENTA, 'DECOMP', 'SDAirDropCompressor init');
            }
        });
        
        Interceptor.attach(SDAirDropCompressor['- readIncomingChunk'].implementation, {
            onEnter(args) {
                // Called many times, so just log once per transfer
                if (!this.logged) {
                    log(MAGENTA, 'DECOMP', 'readIncomingChunk (first call)');
                    this.logged = true;
                }
            }
        });
        
        Interceptor.attach(SDAirDropCompressor['- executeReadWithAdaptiveCompression'].implementation, {
            onEnter(args) {
                log(MAGENTA, 'DECOMP', 'executeReadWithAdaptiveCompression');
            },
            onLeave(retval) {
                log(MAGENTA, 'DECOMP', `Decompression result: ${retval}`);
            }
        });
    }
    
    // =========================================================================
    // File Write Detection - NSFileManager
    // =========================================================================
    
    const NSFileManager = ObjC.classes.NSFileManager;
    
    Interceptor.attach(NSFileManager['- createFileAtPath:contents:attributes:'].implementation, {
        onEnter(args) {
            try {
                const path = new ObjC.Object(args[2]).toString();
                if (path.includes('AirDrop') || path.includes('Downloads') || 
                    path.includes('/tmp/') || path.includes('airdrop')) {
                    const contents = new ObjC.Object(args[3]);
                    log(RED, 'WRITE', '══════════════════════════════════════════════════════════');
                    log(RED, 'WRITE', `*** FILE WRITTEN: ${path} ***`);
                    log(RED, 'WRITE', `Size: ${contents ? contents.length() : 0} bytes`);
                }
            } catch (e) {}
        }
    });
    
    Interceptor.attach(NSFileManager['- moveItemAtURL:toURL:error:'].implementation, {
        onEnter(args) {
            try {
                const src = new ObjC.Object(args[2]);
                const dst = new ObjC.Object(args[3]);
                const srcPath = src.path ? src.path().toString() : src.toString();
                const dstPath = dst.path ? dst.path().toString() : dst.toString();
                
                if (srcPath.includes('AirDrop') || dstPath.includes('AirDrop') ||
                    srcPath.includes('Downloads') || dstPath.includes('Downloads')) {
                    log(YELLOW, 'MOVE', `Move: ${srcPath} -> ${dstPath}`);
                }
            } catch (e) {}
        }
    });
    
    console.log(GREEN + '\n[READY] Waiting for AirDrop transfers...' + RESET);
    console.log(CYAN + '[TIP] Send a file to this Mac via AirDrop to see the trace\n' + RESET);
}
