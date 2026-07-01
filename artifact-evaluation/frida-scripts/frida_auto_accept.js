/*
 * Frida script to auto-accept ALL AirDrop transfers on macOS sharingd.
 *
 * Hooks the accept/reject decision path in sharingd and forces acceptance
 * so the fuzzer can reach the /Upload archive parsing code.
 *
 * Deploy: scp to target, then:
 *   sudo frida -n sharingd -l frida_auto_accept.js --no-pause
 */

"use strict";

var sharingd = Process.getModuleByName("sharingd");
var base = sharingd.base;
console.log("[*] sharingd base: " + base);
console.log("[*] sharingd size: " + sharingd.size);

// ─────────────────────────────────────────────────────────────
//  Strategy 1: Hook Swift/ObjC accept-related methods
// ─────────────────────────────────────────────────────────────

// Search for all symbols related to accept/prompt decision
var exports = sharingd.enumerateExports();
var acceptSymbols = [];
var allSymbols = [];

exports.forEach(function(exp) {
    allSymbols.push(exp);
    var n = exp.name.toLowerCase();
    if (n.indexOf("accept") !== -1 || n.indexOf("prompt") !== -1 ||
        n.indexOf("canautoacc") !== -1 || n.indexOf("alwaysauto") !== -1 ||
        n.indexOf("showprompt") !== -1 || n.indexOf("useraccept") !== -1 ||
        n.indexOf("askresponse") !== -1 || n.indexOf("preaccept") !== -1) {
        acceptSymbols.push(exp);
        console.log("[+] Accept symbol: " + exp.name + " @ " + exp.address);
    }
});

console.log("[*] Found " + acceptSymbols.length + " accept-related exports");

// ─────────────────────────────────────────────────────────────
//  Strategy 2: Hook ObjC methods on AirDrop classes
// ─────────────────────────────────────────────────────────────

if (ObjC.available) {
    var classNames = Object.keys(ObjC.classes);
    var hooked = 0;

    classNames.forEach(function(cls) {
        if (cls.indexOf("AirDrop") === -1 && cls.indexOf("Sharing") === -1 &&
            cls.indexOf("SDAirDrop") === -1 && cls.indexOf("SFAirDrop") === -1)
            return;

        try {
            var methods = ObjC.classes[cls].$ownMethods;
            methods.forEach(function(method) {
                var ml = method.toLowerCase();

                // Hook canAutoAccept / shouldAutoAccept
                if (ml.indexOf("canautoacc") !== -1 || ml.indexOf("shouldautoacc") !== -1 ||
                    ml.indexOf("alwaysautoacc") !== -1) {
                    console.log("[*] Hooking " + cls + " " + method);
                    var impl = ObjC.classes[cls][method].implementation;
                    Interceptor.attach(impl, {
                        onLeave: function(retval) {
                            console.log("[!] " + cls + " " + method + " => forcing TRUE");
                            retval.replace(ptr(1));
                        }
                    });
                    hooked++;
                }

                // Hook shouldShowPrompt / showPrompt / needsUserAcceptance
                if (ml.indexOf("showprompt") !== -1 || ml.indexOf("needsuser") !== -1 ||
                    ml.indexOf("shouldprompt") !== -1 || ml.indexOf("requiresuser") !== -1) {
                    console.log("[*] Hooking " + cls + " " + method);
                    var impl2 = ObjC.classes[cls][method].implementation;
                    Interceptor.attach(impl2, {
                        onLeave: function(retval) {
                            console.log("[!] " + cls + " " + method + " => forcing FALSE (no prompt)");
                            retval.replace(ptr(0));
                        }
                    });
                    hooked++;
                }

                // Hook disableAutoAccept
                if (ml.indexOf("disableautoacc") !== -1) {
                    console.log("[*] Hooking " + cls + " " + method);
                    var impl3 = ObjC.classes[cls][method].implementation;
                    Interceptor.attach(impl3, {
                        onLeave: function(retval) {
                            console.log("[!] " + cls + " " + method + " => forcing FALSE");
                            retval.replace(ptr(0));
                        }
                    });
                    hooked++;
                }
            });
        } catch (e) {}
    });

    console.log("[*] Hooked " + hooked + " ObjC methods");
}

// ─────────────────────────────────────────────────────────────
//  Strategy 3: Hook the Swift accept decision at known offsets
//  canAutoAccept @ sharingd+0x041f10
//  adjustPropertiesForAutoAcceptSenderIsMe: @ 0x14e000
// ─────────────────────────────────────────────────────────────

// canAutoAccept — returns bool in AL register
var canAutoAcceptAddr = base.add(0x041f10);
try {
    Interceptor.attach(canAutoAcceptAddr, {
        onLeave: function(retval) {
            console.log("[!] canAutoAccept @ +0x041f10 => forcing TRUE (was " + retval + ")");
            retval.replace(ptr(1));
        }
    });
    console.log("[*] Hooked canAutoAccept @ " + canAutoAcceptAddr);
} catch (e) {
    console.log("[-] Failed to hook canAutoAccept: " + e);
}

// ─────────────────────────────────────────────────────────────
//  Strategy 4: Hook the prompt/notification presentation
//  Find and intercept UNUserNotificationCenter or NSUserNotification
// ─────────────────────────────────────────────────────────────

if (ObjC.available) {
    // Hook UNUserNotificationCenter addNotificationRequest to auto-respond
    try {
        var UNCenter = ObjC.classes.UNUserNotificationCenter;
        if (UNCenter) {
            var addReq = UNCenter["- addNotificationRequest:withCompletionHandler:"];
            if (addReq) {
                Interceptor.attach(addReq.implementation, {
                    onEnter: function(args) {
                        var req = ObjC.Object(args[2]);
                        console.log("[!] UNUserNotificationCenter addNotificationRequest: " + req.identifier());
                    }
                });
                console.log("[*] Hooked UNUserNotificationCenter addNotificationRequest");
            }
        }
    } catch (e) {
        console.log("[-] UNUserNotificationCenter hook: " + e);
    }

    // Hook the XPC-based accept/reject response
    // sharingd sends accept via XPC to Sharing framework
    try {
        // Look for methods with "respondToAsk" or "acceptTransfer" or "handleAsk"
        var classNames2 = Object.keys(ObjC.classes);
        classNames2.forEach(function(cls) {
            if (cls.indexOf("AirDrop") === -1 && cls.indexOf("SDAirDrop") === -1 &&
                cls.indexOf("SFAirDrop") === -1)
                return;
            try {
                var methods = ObjC.classes[cls].$ownMethods;
                methods.forEach(function(method) {
                    var ml = method.toLowerCase();
                    if (ml.indexOf("respondtoask") !== -1 || ml.indexOf("accepttransfer") !== -1 ||
                        ml.indexOf("handleask") !== -1 || ml.indexOf("askresponse") !== -1 ||
                        ml.indexOf("didaccept") !== -1 || ml.indexOf("userresponse") !== -1 ||
                        ml.indexOf("completeask") !== -1 || ml.indexOf("preacceptresult") !== -1) {
                        console.log("[+] Found: " + cls + " " + method);
                    }
                });
            } catch (e2) {}
        });
    } catch (e) {}
}

// ─────────────────────────────────────────────────────────────
//  Strategy 5: Scan for the actual accept/reject branching code
//  From logs: "Receive StateMachine PreAccept END" 
//  The state machine transitions: PreAccept -> (prompt) -> PostAccept
//  We need to force the transition to PostAccept without prompting
// ─────────────────────────────────────────────────────────────

// Search for "PreAccept" string in memory to find the state machine
var results = Memory.scanSync(base, sharingd.size, "50 72 65 41 63 63 65 70 74"); // "PreAccept"
console.log("[*] Found " + results.length + " 'PreAccept' string references");

results.forEach(function(match, idx) {
    var offset = match.address.sub(base);
    console.log("  PreAccept string at offset: " + offset);
});

// Search for "PostAccept"
var results2 = Memory.scanSync(base, sharingd.size, "50 6F 73 74 41 63 63 65 70 74"); // "PostAccept"
console.log("[*] Found " + results2.length + " 'PostAccept' string references");

// Search for "User did not accept" to find the rejection code path
var rejectStr = "55 73 65 72 20 64 69 64 20 6E 6F 74 20 61 63 63 65 70 74"; // "User did not accept"
var results3 = Memory.scanSync(base, sharingd.size, rejectStr);
console.log("[*] Found " + results3.length + " 'User did not accept' string references");
results3.forEach(function(match) {
    var offset = match.address.sub(base);
    console.log("  Reject string at offset: " + offset);
});

console.log("\n[*] Auto-accept hooks installed. Waiting for AirDrop transfers...");
