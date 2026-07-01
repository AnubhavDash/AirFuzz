#!/usr/bin/env python3
"""
Frida auto-accept for AirDrop on macOS sharingd.
Hooks the Sharing framework's canAutoAccept getter to force true.
Run with: sudo python3 frida_auto_accept_daemon.py
"""
import sys
import os

# Ensure user site-packages is on path (needed when running under sudo)
_user_site = os.path.expanduser("~/Library/Python/3.9/lib/python/site-packages")
if os.path.isdir(_user_site) and _user_site not in sys.path:
    sys.path.insert(0, _user_site)
# Also check SUDO_USER's home
_sudo_user = os.environ.get("SUDO_USER")
if _sudo_user:
    _sudo_site = f"/Users/{_sudo_user}/Library/Python/3.9/lib/python/site-packages"
    if os.path.isdir(_sudo_site) and _sudo_site not in sys.path:
        sys.path.insert(0, _sudo_site)

import frida
import time
import signal
import subprocess

FRIDA_SCRIPT = r"""
"use strict";

var sharing = Process.getModuleByName("Sharing");
var sBase = sharing.base;
send("[*] Sharing framework: " + sBase + " size: " + sharing.size);

var sharingd = Process.getModuleByName("sharingd");
var dBase = sharingd.base;
send("[*] sharingd: " + dBase + " size: " + sharingd.size);

var hookCount = 0;

// ---- Hook Sharing framework exports ----
var exports = sharing.enumerateExports();
for (var i = 0; i < exports.length; i++) {
    var exp = exports[i];

    // canAutoAccept getter — force TRUE
    // Symbol: SFAirDropReceiveO10AskRequestV13canAutoAcceptSbvg
    if (exp.name.indexOf("canAutoAccept") !== -1 && exp.name.indexOf("vg") !== -1) {
        (function(e) {
            Interceptor.attach(e.address, {
                onEnter: function(args) {
                    send("[HOOK] canAutoAccept CALLED @ " + e.address);
                },
                onLeave: function(retval) {
                    send("[HOOK] canAutoAccept was: " + retval.toInt32() + " -> forcing TRUE");
                    retval.replace(ptr(1));
                }
            });
            send("[+] Hooked canAutoAccept: " + e.name + " @ " + e.address);
            hookCount++;
        })(exp);
    }

    // didAutoAccept getter — TRACE ONLY (don't force, it breaks upload flow)
    if (exp.name.indexOf("didAutoAccept") !== -1 && exp.name.indexOf("vg") !== -1) {
        (function(e) {
            Interceptor.attach(e.address, {
                onEnter: function(args) {
                    send("[TRACE] didAutoAccept CALLED");
                },
                onLeave: function(retval) {
                    send("[TRACE] didAutoAccept = " + retval.toInt32());
                }
            });
            send("[+] Trace didAutoAccept: " + e.name + " @ " + e.address);
            hookCount++;
        })(exp);
    }

    // didReceiverAccept getter — TRACE ONLY
    if (exp.name.indexOf("didReceiverAccept") !== -1 && exp.name.indexOf("vg") !== -1) {
        (function(e) {
            Interceptor.attach(e.address, {
                onEnter: function(args) {
                    send("[TRACE] didReceiverAccept CALLED");
                },
                onLeave: function(retval) {
                    send("[TRACE] didReceiverAccept = " + retval.toInt32());
                }
            });
            send("[+] Trace didReceiverAccept: " + e.name + " @ " + e.address);
            hookCount++;
        })(exp);
    }

    // answeredPermissionRequest — trace
    if (exp.name.indexOf("answeredPermissionRequest") !== -1) {
        (function(e) {
            Interceptor.attach(e.address, {
                onEnter: function(args) {
                    send("[TRACE] answeredPermissionRequest CALLED @ " + e.address);
                    send("[TRACE]   arg0=" + args[0] + " arg1=" + args[1] + " arg2=" + args[2]);
                }
            });
            send("[+] Hooked answeredPermissionRequest: " + e.name + " @ " + e.address);
            hookCount++;
        })(exp);
    }

    // becomeTransferPresenter — trace and potentially skip
    if (exp.name.indexOf("becomeTransferPresenter") !== -1) {
        (function(e) {
            Interceptor.attach(e.address, {
                onEnter: function(args) {
                    send("[TRACE] becomeTransferPresenter CALLED @ " + e.address);
                    send("[TRACE]   arg0=" + args[0] + " arg1=" + args[1]);
                }
            });
            send("[+] Hooked becomeTransferPresenter: " + e.name + " @ " + e.address);
            hookCount++;
        })(exp);
    }

    // update(askResponse:) — trace
    if (exp.name.indexOf("update") !== -1 && exp.name.indexOf("askResponse") !== -1) {
        (function(e) {
            Interceptor.attach(e.address, {
                onEnter: function(args) {
                    send("[TRACE] update(askResponse:) CALLED @ " + e.address);
                    send("[TRACE]   arg0=" + args[0] + " arg1=" + args[1] + " arg2=" + args[2]);
                }
            });
            send("[+] Hooked update(askResponse:): " + e.name + " @ " + e.address);
            hookCount++;
        })(exp);
    }
}

// ---- Also check sharingd exports for canAutoAccept ----
var dExports = sharingd.enumerateExports();
for (var j = 0; j < dExports.length; j++) {
    var de = dExports[j];
    if (de.name.indexOf("canAutoAccept") !== -1 || de.name.indexOf("contentCanAutoAccept") !== -1) {
        (function(e) {
            Interceptor.attach(e.address, {
                onEnter: function(args) {
                    send("[HOOK-D] sharingd canAutoAccept CALLED @ " + e.address);
                },
                onLeave: function(retval) {
                    send("[HOOK-D] sharingd canAutoAccept was: " + retval.toInt32() + " -> forcing TRUE");
                    retval.replace(ptr(1));
                }
            });
            send("[+] Hooked sharingd: " + e.name + " @ " + e.address);
            hookCount++;
        })(de);
    }
}

send("[*] Total hooks installed: " + hookCount);

// ---- Fallback: hook by known offset in Sharing framework ----
// canAutoAccept getter at Sharing+0x1c5750 (0x7ff81673a750 - 0x7ff816575000)
var canAutoAcceptOffset = 0x1c5750;
var canAutoAcceptAddr = sBase.add(canAutoAcceptOffset);
try {
    var existing = false;
    // Check if we already hooked this address
    exports.forEach(function(exp) {
        if (exp.name.indexOf("canAutoAccept") !== -1 && exp.address.equals(canAutoAcceptAddr)) {
            existing = true;
        }
    });
    if (!existing) {
        Interceptor.attach(canAutoAcceptAddr, {
            onEnter: function(args) {
                send("[HOOK-OFFSET] canAutoAccept @ Sharing+" + canAutoAcceptOffset.toString(16) + " CALLED");
            },
            onLeave: function(retval) {
                send("[HOOK-OFFSET] canAutoAccept was: " + retval.toInt32() + " -> forcing TRUE");
                retval.replace(ptr(1));
            }
        });
        send("[+] Hooked canAutoAccept by offset: Sharing+" + canAutoAcceptOffset.toString(16));
        hookCount++;
    }
} catch(err) {
    send("[!] Offset hook failed: " + err);
}

send("[*] All hooks ready. Waiting for AirDrop requests...");
"""


def on_message(message, data):
    if message["type"] == "send":
        ts = time.strftime("%H:%M:%S")
        print(f"[{ts}] {message['payload']}", flush=True)
    elif message["type"] == "error":
        print(f"[ERROR] {message['description']}", flush=True)
        if "stack" in message:
            print(f"  Stack: {message['stack']}", flush=True)


def get_sharingd_pid():
    """Get sharingd PID."""
    result = subprocess.run(["pgrep", "-x", "sharingd"], capture_output=True, text=True)
    if result.returncode == 0:
        return int(result.stdout.strip().split("\n")[0])
    return None


def main():
    print("[*] Frida Auto-Accept Daemon for AirDrop", flush=True)
    print("[*] Looking for sharingd...", flush=True)

    pid = get_sharingd_pid()
    if pid is None:
        print("[!] sharingd not found", flush=True)
        sys.exit(1)

    print(f"[*] Found sharingd PID: {pid}", flush=True)
    print("[*] Attaching Frida...", flush=True)

    session = frida.attach(pid)
    script = session.create_script(FRIDA_SCRIPT)
    script.on("message", on_message)
    script.load()

    print("[*] Hooks installed. Press Ctrl+C to stop.", flush=True)
    print("[*] Monitoring for AirDrop accept events...")

    stop = False

    def handle_signal(sig, frame):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    try:
        while not stop:
            time.sleep(1)
            # Check if sharingd is still alive
            new_pid = get_sharingd_pid()
            if new_pid != pid:
                print(f"[!] sharingd PID changed: {pid} -> {new_pid}")
                if new_pid:
                    print("[*] Re-attaching to new sharingd...")
                    try:
                        session.detach()
                    except:
                        pass
                    pid = new_pid
                    session = frida.attach(pid)
                    script = session.create_script(FRIDA_SCRIPT)
                    script.on("message", on_message)
                    script.load()
                    print("[*] Re-attached successfully")
                else:
                    print("[!] sharingd died, waiting for restart...")
                    while not stop:
                        time.sleep(2)
                        new_pid = get_sharingd_pid()
                        if new_pid:
                            pid = new_pid
                            print(f"[*] sharingd restarted as PID {pid}")
                            session = frida.attach(pid)
                            script = session.create_script(FRIDA_SCRIPT)
                            script.on("message", on_message)
                            script.load()
                            print("[*] Re-attached successfully")
                            break
    except KeyboardInterrupt:
        pass
    finally:
        print("[*] Detaching...")
        try:
            session.detach()
        except:
            pass
        print("[*] Done.")


if __name__ == "__main__":
    main()
