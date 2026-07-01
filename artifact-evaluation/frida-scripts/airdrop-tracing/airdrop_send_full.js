/**
 * AirDrop Send Function Complete Tracer
 * 
 * Traces the complete file send flow in sharingd
 * 
 * Usage:
 *   frida -n sharingd -l airdrop_send_full.js
 *   Then share a file via AirDrop
 */

console.log("[*] AirDrop Send Tracer loaded");
console.log("[*] Share a file via AirDrop to see the send flow...\n");

// Color codes for terminal output
const colors = {
    reset: "\x1b[0m",
    red: "\x1b[31m",
    green: "\x1b[32m",
    yellow: "\x1b[33m",
    blue: "\x1b[34m",
    magenta: "\x1b[35m",
    cyan: "\x1b[36m",
    white: "\x1b[37m"
};

function log(level, message) {
    const timestamp = new Date().toISOString().substr(11, 12);
    let color = colors.white;
    switch(level) {
        case "INIT": color = colors.cyan; break;
        case "DISCOVER": color = colors.blue; break;
        case "ASK": color = colors.yellow; break;
        case "UPLOAD": color = colors.green; break;
        case "PROGRESS": color = colors.white; break;
        case "COMPLETE": color = colors.green; break;
        case "ERROR": color = colors.red; break;
        case "DATA": color = colors.magenta; break;
    }
    console.log(`${color}[${timestamp}][${level}]${colors.reset} ${message}`);
}

function hexDump(data, maxLen) {
    maxLen = maxLen || 256;
    if (data && data.bytes) {
        const bytes = data.bytes();
        const len = Math.min(data.length(), maxLen);
        let hex = "";
        for (let i = 0; i < len; i++) {
            hex += ("0" + bytes.add(i).readU8().toString(16)).slice(-2) + " ";
            if ((i + 1) % 16 === 0) hex += "\n          ";
        }
        if (data.length() > maxLen) hex += `... (${data.length() - maxLen} more bytes)`;
        return hex;
    }
    return "<null>";
}

// ============== SDAirDropClient ==============

// Initialization
Interceptor.attach(ObjC.classes.SDAirDropClient["- initWithPerson:items:forDiscovery:"].implementation, {
    onEnter: function(args) {
        this.person = ObjC.Object(args[2]);
        this.items = ObjC.Object(args[3]);
        this.forDiscovery = args[4];
        log("INIT", "Creating SDAirDropClient:");
        log("INIT", `  Person: ${this.person}`);
        log("INIT", `  Items: ${this.items}`);
        log("INIT", `  For Discovery: ${this.forDiscovery}`);
    },
    onLeave: function(retval) {
        log("INIT", `  Client created: ${ObjC.Object(retval)}`);
    }
});

// Start sending
if (ObjC.classes.SDAirDropClient["- startSending"]) {
    Interceptor.attach(ObjC.classes.SDAirDropClient["- startSending"].implementation, {
        onEnter: function(args) {
            log("INIT", "━━━━━━━━━━━━━ SEND STARTED ━━━━━━━━━━━━━");
            log("INIT", "startSending called");
        }
    });
}

// Validate items
if (ObjC.classes.SDAirDropClient["- validateAirDropItemsWithCompletionHandler:"]) {
    Interceptor.attach(ObjC.classes.SDAirDropClient["- validateAirDropItemsWithCompletionHandler:"].implementation, {
        onEnter: function(args) {
            log("INIT", "Validating AirDrop items...");
        }
    });
}

// Discover body data
if (ObjC.classes.SDAirDropClient["- discoverBodyDataInFormat:"]) {
    Interceptor.attach(ObjC.classes.SDAirDropClient["- discoverBodyDataInFormat:"].implementation, {
        onEnter: function(args) {
            this.format = args[2];
            log("DISCOVER", "Creating /Discover request body");
        },
        onLeave: function(retval) {
            const data = ObjC.Object(retval);
            if (data) {
                log("DATA", `Discover body (${data.length()} bytes):`);
                // Try to parse as plist
                try {
                    const plist = ObjC.classes.NSPropertyListSerialization.propertyListWithData_options_format_error_(data, 0, NULL, NULL);
                    if (plist) {
                        log("DATA", `  Plist: ${plist.description()}`);
                    }
                } catch (e) {
                    log("DATA", `  Raw: ${hexDump(data, 128)}`);
                }
            }
        }
    });
}

// Parse discover response
if (ObjC.classes.SDAirDropClient["- parseDiscoverResponse:"]) {
    Interceptor.attach(ObjC.classes.SDAirDropClient["- parseDiscoverResponse:"].implementation, {
        onEnter: function(args) {
            const response = ObjC.Object(args[2]);
            log("DISCOVER", "Parsing /Discover response");
            if (response) {
                log("DATA", `  Response: ${response.description()}`);
            }
        }
    });
}

// Ask body data
if (ObjC.classes.SDAirDropClient["- askBodyDataInFormat:"]) {
    Interceptor.attach(ObjC.classes.SDAirDropClient["- askBodyDataInFormat:"].implementation, {
        onEnter: function(args) {
            log("ASK", "Creating /Ask request body (file metadata)");
        },
        onLeave: function(retval) {
            const data = ObjC.Object(retval);
            if (data) {
                log("DATA", `Ask body (${data.length()} bytes):`);
                try {
                    const plist = ObjC.classes.NSPropertyListSerialization.propertyListWithData_options_format_error_(data, 0, NULL, NULL);
                    if (plist) {
                        log("DATA", `  Plist: ${plist.description()}`);
                    }
                } catch (e) {
                    log("DATA", `  Raw: ${hexDump(data, 256)}`);
                }
            }
        }
    });
}

// Ask request bundle ID
if (ObjC.classes.SDAirDropClient["- askRequestClientBundleID"]) {
    Interceptor.attach(ObjC.classes.SDAirDropClient["- askRequestClientBundleID"].implementation, {
        onLeave: function(retval) {
            const bundleId = ObjC.Object(retval);
            log("ASK", `  Sending app bundle ID: ${bundleId}`);
        }
    });
}

// Parse ask response
if (ObjC.classes.SDAirDropClient["- parseAskResponse:"]) {
    Interceptor.attach(ObjC.classes.SDAirDropClient["- parseAskResponse:"].implementation, {
        onEnter: function(args) {
            const response = ObjC.Object(args[2]);
            log("ASK", "Parsing /Ask response");
            if (response) {
                log("DATA", `  Response: ${response.description()}`);
            }
        }
    });
}

// Send request (generic HTTP sender)
if (ObjC.classes.SDAirDropClient["- sendRequest:"]) {
    Interceptor.attach(ObjC.classes.SDAirDropClient["- sendRequest:"].implementation, {
        onEnter: function(args) {
            const request = ObjC.Object(args[2]);
            log("UPLOAD", `Sending HTTP request:`);
            if (request && request.URL) {
                log("UPLOAD", `  URL: ${request.URL()}`);
                log("UPLOAD", `  Method: ${request.HTTPMethod()}`);
            }
        }
    });
}

// Start zipping
if (ObjC.classes.SDAirDropClient["- startZipping"]) {
    Interceptor.attach(ObjC.classes.SDAirDropClient["- startZipping"].implementation, {
        onEnter: function(args) {
            log("UPLOAD", "Starting CPIO/zip creation...");
        }
    });
}

// File zipper events
if (ObjC.classes.SDAirDropClient["- fileZipper:event:withProperty:"]) {
    Interceptor.attach(ObjC.classes.SDAirDropClient["- fileZipper:event:withProperty:"].implementation, {
        onEnter: function(args) {
            const event = args[3];
            log("UPLOAD", `  FileZipper event: ${event}`);
        }
    });
}

// URL Session progress
if (ObjC.classes.SDAirDropClient["- URLSession:task:didSendBodyData:totalBytesSent:totalBytesExpectedToSend:"]) {
    let lastProgress = 0;
    Interceptor.attach(ObjC.classes.SDAirDropClient["- URLSession:task:didSendBodyData:totalBytesSent:totalBytesExpectedToSend:"].implementation, {
        onEnter: function(args) {
            const bytesSent = parseInt(args[4]);
            const totalSent = parseInt(args[5]);
            const totalExpected = parseInt(args[6]);
            const progress = Math.round((totalSent / totalExpected) * 100);
            
            // Only log every 10%
            if (progress >= lastProgress + 10 || progress === 100) {
                log("PROGRESS", `  Upload: ${totalSent}/${totalExpected} bytes (${progress}%)`);
                lastProgress = progress;
            }
        }
    });
}

// Notify client of progress
if (ObjC.classes.SDAirDropClient["- notifyClientOfBytesCopied:timeRemaining:"]) {
    Interceptor.attach(ObjC.classes.SDAirDropClient["- notifyClientOfBytesCopied:timeRemaining:"].implementation, {
        onEnter: function(args) {
            const bytesCopied = parseInt(args[2]);
            const timeRemaining = parseInt(args[3]);
            // log("PROGRESS", `  Bytes copied: ${bytesCopied}, Time remaining: ${timeRemaining}s`);
        }
    });
}

// Did finish loading
if (ObjC.classes.SDAirDropClient["- didFinishLoading"]) {
    Interceptor.attach(ObjC.classes.SDAirDropClient["- didFinishLoading"].implementation, {
        onEnter: function(args) {
            log("COMPLETE", "━━━━━━━━━━━━━ TRANSFER COMPLETE ━━━━━━━━━━━━━");
        }
    });
}

// Did fail
if (ObjC.classes.SDAirDropClient["- didFail:"]) {
    Interceptor.attach(ObjC.classes.SDAirDropClient["- didFail:"].implementation, {
        onEnter: function(args) {
            const error = ObjC.Object(args[2]);
            log("ERROR", `Transfer failed: ${error}`);
        }
    });
}

// Finish operation
if (ObjC.classes.SDAirDropClient["- finishOperation"]) {
    Interceptor.attach(ObjC.classes.SDAirDropClient["- finishOperation"].implementation, {
        onEnter: function(args) {
            log("COMPLETE", "finishOperation called - cleanup");
        }
    });
}

// ============== SDAirDropCompressor ==============

// Execute read with adaptive compression
if (ObjC.classes.SDAirDropCompressor && ObjC.classes.SDAirDropCompressor["- executeReadWithAdaptiveCompression"]) {
    Interceptor.attach(ObjC.classes.SDAirDropCompressor["- executeReadWithAdaptiveCompression"].implementation, {
        onEnter: function(args) {
            log("UPLOAD", "Compressor: executeReadWithAdaptiveCompression");
        }
    });
}

// ============== HTTP/TLS Layer ==============

// TLS challenges
if (ObjC.classes.SDAirDropClient["- URLSession:didReceiveChallenge:completionHandler:"]) {
    Interceptor.attach(ObjC.classes.SDAirDropClient["- URLSession:didReceiveChallenge:completionHandler:"].implementation, {
        onEnter: function(args) {
            const challenge = ObjC.Object(args[3]);
            log("UPLOAD", `TLS Challenge received`);
        }
    });
}

// URL Session did receive response
if (ObjC.classes.SDAirDropClient["- URLSession:dataTask:didReceiveResponse:completionHandler:"]) {
    Interceptor.attach(ObjC.classes.SDAirDropClient["- URLSession:dataTask:didReceiveResponse:completionHandler:"].implementation, {
        onEnter: function(args) {
            const response = ObjC.Object(args[4]);
            if (response && response.statusCode) {
                log("UPLOAD", `  HTTP Response: ${response.statusCode()}`);
            }
        }
    });
}

// ============== Add hashes for validation ==============

if (ObjC.classes.SDAirDropClient["- addHashesAndValidationRecordToRequest:"]) {
    Interceptor.attach(ObjC.classes.SDAirDropClient["- addHashesAndValidationRecordToRequest:"].implementation, {
        onEnter: function(args) {
            log("ASK", "Adding cryptographic hashes and validation record");
        }
    });
}

// ============== Where From Info ==============

if (ObjC.classes.SDAirDropClient["- whereFromInfo"]) {
    Interceptor.attach(ObjC.classes.SDAirDropClient["- whereFromInfo"].implementation, {
        onLeave: function(retval) {
            const info = ObjC.Object(retval);
            if (info) {
                log("DATA", `  WhereFrom info: ${info}`);
            }
        }
    });
}

console.log("[*] Send flow tracer ready. Waiting for AirDrop send...");
console.log("[*] Try sharing a file via Finder or another app.\n");
