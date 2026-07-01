# ============================================================================
# Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
#          AirDrop and Android Quick Share Proximity Transfer Protocols
# Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
# Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
# ============================================================================
"""
macOS XPC target executor — fuzzes sharingd via XPC (no AWDL dependency).

Instead of connecting over AWDL port 8770, this executor sends fuzz data
directly to sharingd's XPC Mach services:

  - com.apple.sharing.airdrop.service  (AirDrop XPC interface)
  - com.apple.sharingd.nsxpc          (sharingd NSXPC interface)
  - com.apple.sharing.sharesheet      (share sheet interface)

Benefits over HTTPS/AWDL mode:
  1. No AWDL dependency — works without nearby BLE devices
  2. Instant crash recovery — launchd restarts sharingd, XPC reconnects
  3. Much faster — no TLS handshake overhead
  4. Different code paths — XPC handlers parse the same data structures
     but through a different entry point

Coverage:
  Real code coverage via Frida Interceptor hooks on sharingd's C import
  stubs (stalker_targeted_v2.js).  Uses AFL-style edge pairs
  (prev_location XOR cur_location) across ~800 function-level hooks.
  Falls back to coarse virtual coverage if Frida cannot attach.

Crash detection:
  Same PID monitoring as macos_safe.py.
"""

from __future__ import annotations

import os
import plistlib
import subprocess
import time
from pathlib import Path
from typing import Optional, Tuple

import numpy as np

from ..core.corpus import AirDropInput
from ..core.coverage import Bitmap
from ..protocol.decoder import FuzzResponse, Outcome


# ─── XPC helpers using PyObjC ─────────────────────────────────

def _check_pyobjc():
    """Verify PyObjC is available for NSXPCConnection."""
    try:
        import Foundation  # noqa: F401
        return True
    except ImportError:
        return False


def _ensure_pyobjc():
    if not _check_pyobjc():
        raise ImportError(
            "XPC mode requires PyObjC. Install with:\n"
            "  pip install pyobjc-framework-Cocoa pyobjc-core"
        )


class XPCLocalExecutor:
    """
    Fuzzes sharingd via local XPC/Mach messages — no AWDL needed.

    Uses NSXPCConnection + low-level Mach messaging to deliver fuzzed
    plist data to sharingd's XPC service endpoints.

    Coverage is collected via Frida Interceptor hooks on sharingd's
    C import stubs (~800 functions).  Falls back to coarse virtual
    coverage (response-based heuristics) when Frida can't attach.
    """

    # XPC service names to fuzz
    SERVICES = [
        "com.apple.sharing.airdrop.service",
        "com.apple.sharingd.nsxpc",
        "com.apple.sharing.sharesheet",
    ]

    # Methods observed in sharingd's AirDrop XPC interface
    XPC_METHODS = {
        "Discover": "handleDiscoverRequestWithData:completion:",
        "Ask": "handleAskRequestWithData:completion:",
        "Upload": "handleUploadRequestWithData:completion:",
    }

    def __init__(self, target: str = None, port: int = 8770,
                 interface: str = "awdl0", timeout: float = 2.5):
        self.target = target
        self.port = port
        self.interface = interface
        self.timeout = timeout
        self._sharingd_pid: Optional[int] = None
        self._crash_count = 0
        self._total_execs = 0
        self._consecutive_failures = 0
        self._last_xpc_error: Optional[str] = None
        self._xpc_conn = None
        self._use_raw_mach = False  # Fall back to raw Mach messages

        # ── Frida integration ──
        self._frida_session = None
        self._frida_script = None
        self._frida_api = None
        self._frida_hooks = 0
        self._frida_available = False
        self._stalker_js = str(
            Path(__file__).parent.parent / "stalker_targeted_v2.js"
        )

    # ─── Frida Attach / Detach ───────────────────────────────

    def _attach_frida(self, settle_time: float = 2.0) -> bool:
        """Attach Frida to sharingd and load coverage hooks.

        Returns True if Frida is attached and coverage is working.
        Falls back gracefully to virtual-only coverage on failure.
        """
        try:
            import frida
        except ImportError:
            print("  [!] Frida not installed — using virtual coverage only")
            return False

        if self._sharingd_pid is None:
            return False

        try:
            self._frida_session = frida.attach(self._sharingd_pid)
            time.sleep(0.5)

            with open(self._stalker_js) as f:
                source = f.read()

            self._frida_script = self._frida_session.create_script(source)
            self._frida_script.on("message", self._on_frida_message)
            self._frida_script.load()

            # Let hooks settle (ARM64e trampoline setup)
            time.sleep(settle_time)
            self._frida_api = self._frida_script.exports_sync

            info = self._frida_api.ping()
            self._frida_hooks = info.get("hooks", 0)
            self._frida_available = self._frida_hooks > 0
            return self._frida_available
        except Exception as e:
            print(f"  [!] Frida attach failed: {e}")
            self._detach_frida()
            return False

    def _detach_frida(self):
        """Safely tear down Frida session."""
        if self._frida_api:
            try:
                self._frida_api.teardown()
            except Exception:
                pass
        if self._frida_script:
            try:
                self._frida_script.unload()
            except Exception:
                pass
        if self._frida_session:
            try:
                self._frida_session.detach()
            except Exception:
                pass
        self._frida_api = None
        self._frida_script = None
        self._frida_session = None
        self._frida_available = False
        self._frida_hooks = 0

    def _on_frida_message(self, msg, data):
        """Handle Frida script messages."""
        if msg.get("type") == "error":
            # Script error — don't crash the fuzzer
            desc = msg.get("description", "")
            if "destroyed" in desc.lower() or "detached" in desc.lower():
                self._frida_available = False

    def _reattach_frida(self, silent: bool = False, crash_type: str = None) -> bool:
        """Reattach Frida after a crash/restart cycle.

        Args:
            silent: If True, suppress status messages.
            crash_type: Optional crash type string (for logging).
        """
        self._detach_frida()

        # sharingd may have restarted — find the new PID
        new_pid = self._find_sharingd()
        if new_pid is None:
            # Wait for launchd to restart it
            self._kickstart_sharingd()
            new_pid = self._find_sharingd()
        if new_pid is None:
            if not silent:
                print("  [!] sharingd not running after reattach attempt")
            return False

        self._sharingd_pid = new_pid
        self._xpc_conn = self._connect_xpc()

        ok = self._attach_frida(settle_time=3.0)
        if ok and not silent:
            print(f"  [*] Frida reattached to PID {new_pid} ({self._frida_hooks} hooks)")
        elif not ok and not silent:
            print(f"  [!] Frida reattach failed — virtual coverage only")
        return ok

    # ─── Coverage Collection ─────────────────────────────────

    def _start_coverage(self):
        """Reset bitmap and start tracing."""
        if self._frida_available and self._frida_api:
            try:
                self._frida_api.start_coverage(False)  # Interceptor-only
            except Exception:
                self._frida_available = False

    def _stop_coverage(self) -> Optional[bytes]:
        """Stop tracing and return raw 65536-byte bitmap, or None."""
        if self._frida_available and self._frida_api:
            try:
                raw = self._frida_api.stop_coverage()
                if raw:
                    return bytes(raw)
            except Exception:
                self._frida_available = False
        return None

    def _collect_bitmap(self, raw_coverage: Optional[bytes],
                        virtual_bm: Bitmap) -> Bitmap:
        """Merge Frida coverage (if any) with virtual coverage.

        If we have real Frida coverage, use it as the primary bitmap
        and OR-in the virtual signals at high offsets (above 32768)
        so they can't collide with real edges.
        """
        if raw_coverage is None:
            return virtual_bm

        bitmap = Bitmap()
        bitmap.update_from_raw(raw_coverage)

        # OR-in virtual signals into upper half of bitmap (32768+)
        # This gives the fuzzer behavioural discrimination even when
        # the same code path is hit (e.g. different error responses).
        vmap = virtual_bm.map
        for i in range(2048):  # virtual coverage only uses indices 0-2047
            if vmap[i] > 0:
                bitmap.map[32768 + i] = vmap[i]

        return bitmap

    def setup(self) -> dict:
        """Initialize: find sharingd, attach Frida, verify XPC connectivity."""
        self._sharingd_pid = self._find_sharingd()

        if self._sharingd_pid is None:
            self._kickstart_sharingd()
            if self._sharingd_pid is None:
                raise RuntimeError("sharingd is not running")

        # Attach Frida for real code coverage
        frida_ok = self._attach_frida()
        if frida_ok:
            print(f"  Frida: {self._frida_hooks} hooks on sharingd PID {self._sharingd_pid}")
        else:
            print("  Frida: unavailable — virtual coverage only")

        # Test XPC connectivity
        self._xpc_conn = self._connect_xpc()

        # Module info from Frida if available
        mod_info = {"name": "sharingd", "base": "N/A", "size": 0}
        if self._frida_available and self._frida_api:
            try:
                info = self._frida_api.ping()
                mod = info.get("module")
                if mod:
                    mod_info = {"name": mod.get("name", "sharingd"),
                                "size": mod.get("size", 0)}
            except Exception:
                pass

        return {
            "pid": self._sharingd_pid,
            "hooks": self._frida_hooks,
            "threads": 0,
            "stalker": False,
            "target": "XPC:com.apple.sharing.airdrop.service",
            "port": 0,
            "mode": "xpc (Frida Interceptor + Mach IPC)" if frida_ok
                    else "xpc (virtual coverage, Mach IPC)",
            "module": {"main": mod_info},
        }

    def execute(self, inp: AirDropInput) -> Tuple[FuzzResponse, Bitmap]:
        """Execute one fuzz input via XPC. Returns (response, bitmap).

        Coverage collection:
          1. start_coverage() — reset Frida bitmap
          2. Send XPC message (triggers sharingd code paths)
          3. stop_coverage() — harvest real edge bitmap
          4. Merge with virtual coverage for behavioural signals
        """
        self._total_execs += 1
        pid_before = self._sharingd_pid

        # V15: Multi-method XPC sequences — send multiple messages
        if hasattr(inp, 'xpc_method_sequence') and inp.xpc_method_sequence:
            return self._execute_xpc_sequence(inp, pid_before)

        # Build XPC message from AirDropInput
        xpc_data, method_name, service_name = self._build_xpc_message(inp)

        # Start coverage tracing
        self._start_coverage()

        # Send via XPC
        t0 = time.monotonic()
        reply_data, xpc_outcome = self._send_xpc(xpc_data, method_name, service_name)
        elapsed_ms = (time.monotonic() - t0) * 1000

        # Brief settle time for GCD worker threads to complete
        if self._frida_available:
            time.sleep(0.005)  # 5ms — let dispatch queues drain

        # Stop coverage and harvest bitmap
        raw_coverage = self._stop_coverage()

        # Check for crash
        crashed = False
        if pid_before is not None:
            try:
                os.kill(pid_before, 0)
            except ProcessLookupError:
                crashed = True
                raw_coverage = None  # Frida data is unreliable after crash
                self._frida_available = False
            except PermissionError:
                pass

        # Build virtual coverage for behavioural signals
        virtual_bm = self._virtual_coverage(
            xpc_outcome, reply_data, elapsed_ms, inp.endpoint,
            method_name=method_name, service_name=service_name,
            mutations=getattr(inp, 'mutation_log', None)
        )

        # Merge real + virtual coverage
        bitmap = self._collect_bitmap(raw_coverage, virtual_bm)

        # Build response
        if crashed:
            self._crash_count += 1
            self._sharingd_pid = None
            self._xpc_conn = None  # Connection is dead
            response = FuzzResponse(
                outcome=Outcome.CRASH,
                elapsed_ms=elapsed_ms,
                error_msg=f"sharingd PID {pid_before} died (crash #{self._crash_count})",
            )
        elif xpc_outcome == "success":
            self._consecutive_failures = 0
            status = self._extract_xpc_status(reply_data)
            response = FuzzResponse(
                outcome=Outcome.NORMAL if status < 400 else Outcome.SERVER_ERROR,
                status=status,
                elapsed_ms=elapsed_ms,
                body=reply_data if isinstance(reply_data, bytes) else b"",
            )
        elif xpc_outcome == "timeout":
            response = FuzzResponse(
                outcome=Outcome.HANG,
                elapsed_ms=elapsed_ms,
                error_msg="XPC timeout",
            )
        elif xpc_outcome == "interrupted":
            # Connection interrupted — likely crash
            self._check_sharingd_alive()
            if self._sharingd_pid is None:
                self._crash_count += 1
                response = FuzzResponse(
                    outcome=Outcome.CRASH,
                    elapsed_ms=elapsed_ms,
                    error_msg=f"sharingd PID {pid_before} died via XPC interrupt (crash #{self._crash_count})",
                )
            else:
                response = FuzzResponse(
                    outcome=Outcome.CONN_RESET,
                    elapsed_ms=elapsed_ms,
                    error_msg="XPC connection interrupted",
                )
        else:
            self._consecutive_failures += 1
            response = FuzzResponse(
                outcome=Outcome.ERROR,
                elapsed_ms=elapsed_ms,
                error_msg=f"XPC error: {xpc_outcome}",
            )

        return response, bitmap

    def _execute_xpc_sequence(self, inp: AirDropInput,
                               pid_before: Optional[int]) -> Tuple[FuzzResponse, Bitmap]:
        """Execute a multi-method XPC sequence on the same connection.

        Sends multiple XPC messages in order, using the method sequence
        and per-step plists set by XPCMutator._xpc_multi_method().
        This tests state machine confusion in sharingd's XPC handlers.

        Coverage is collected across the entire sequence (one start/stop).
        """
        from ..protocol.xpc_encoder import encode_xpc_sequence

        steps = encode_xpc_sequence(inp)

        # Start coverage for the whole sequence
        self._start_coverage()

        t0 = time.monotonic()
        last_reply = None
        last_outcome = "empty_reply"

        for step_data, step_method, step_service in steps:
            reply_data, xpc_outcome = self._send_xpc(step_data, step_method, step_service)
            last_reply = reply_data
            last_outcome = xpc_outcome

            # Check for crash after each step
            if pid_before is not None:
                try:
                    os.kill(pid_before, 0)
                except ProcessLookupError:
                    elapsed_ms = (time.monotonic() - t0) * 1000
                    self._crash_count += 1
                    self._sharingd_pid = None
                    self._xpc_conn = None
                    self._frida_available = False

                    virtual_bm = self._virtual_coverage(
                        "crashed", last_reply, elapsed_ms, inp.endpoint,
                        method_name=step_method, service_name=step_service,
                        mutations=getattr(inp, 'mutation_log', None),
                    )
                    # Can't collect coverage after crash
                    return FuzzResponse(
                        outcome=Outcome.CRASH,
                        elapsed_ms=elapsed_ms,
                        error_msg=f"sharingd PID {pid_before} died during XPC sequence step (crash #{self._crash_count})",
                    ), virtual_bm
                except PermissionError:
                    pass

        elapsed_ms = (time.monotonic() - t0) * 1000

        # Settle + stop coverage
        if self._frida_available:
            time.sleep(0.005)
        raw_coverage = self._stop_coverage()

        virtual_bm = self._virtual_coverage(
            last_outcome, last_reply, elapsed_ms, inp.endpoint,
            method_name=steps[-1][1] if steps else "",
            service_name=steps[-1][2] if steps else "",
            mutations=getattr(inp, 'mutation_log', None),
        )
        bitmap = self._collect_bitmap(raw_coverage, virtual_bm)

        status = self._extract_xpc_status(last_reply)
        response = FuzzResponse(
            outcome=Outcome.NORMAL if status < 400 else Outcome.SERVER_ERROR,
            status=status,
            elapsed_ms=elapsed_ms,
            body=last_reply if isinstance(last_reply, bytes) else b"",
        )
        return response, bitmap

    def check_alive(self) -> bool:
        """Check if sharingd is running and XPC is responsive."""
        self._check_sharingd_alive()
        if self._sharingd_pid is None:
            print(f"  [*] sharingd not running. Attempting recovery...")

            # Strategy 1: Wait for launchd auto-restart
            time.sleep(2)
            self._sharingd_pid = self._find_sharingd()

            if self._sharingd_pid is None:
                # Strategy 2: kickstart
                print("  [*] Trying launchctl kickstart -kp...")
                self._kickstart_sharingd()

            if self._sharingd_pid is None:
                # Strategy 3: bootout + bootstrap
                print("  [*] Trying bootout + bootstrap...")
                uid = os.getuid()
                try:
                    subprocess.run(
                        ["launchctl", "bootout", f"gui/{uid}/com.apple.sharingd"],
                        capture_output=True, timeout=10,
                    )
                    time.sleep(3)
                    subprocess.run(
                        ["launchctl", "bootstrap", f"gui/{uid}",
                         "/System/Library/LaunchAgents/com.apple.sharingd.plist"],
                        capture_output=True, timeout=10,
                    )
                    time.sleep(5)
                    self._sharingd_pid = self._find_sharingd()
                except Exception:
                    pass

            if self._sharingd_pid is None:
                # Strategy 4: Extended wait with periodic kickstart
                print("  [*] Waiting for launchd throttle recovery...")
                for i in range(12):  # 12 × 5s = 60s
                    time.sleep(5)
                    self._sharingd_pid = self._find_sharingd()
                    if self._sharingd_pid is not None:
                        break
                    if i % 3 == 2:
                        self._kickstart_sharingd()

            if self._sharingd_pid is None:
                print("  [!] Cannot recover sharingd after 70s")
                return False

            print(f"  [*] sharingd recovered (PID {self._sharingd_pid})")

        # Reconnect XPC
        try:
            self._xpc_conn = self._connect_xpc()
        except Exception:
            pass

        # Reattach Frida to the new PID
        if not self._frida_available:
            if self._reattach_frida():
                print(f"  [*] Frida reattached ({self._frida_hooks} hooks)")
            else:
                print("  [!] Frida reattach failed — virtual coverage only")

        print(f"  [*] XPC connection ready (PID {self._sharingd_pid})")
        return True

    def teardown(self):
        """Clean up Frida and XPC connections."""
        self._detach_frida()
        self._xpc_conn = None

    def get_coverage_stats(self) -> dict:
        stats = {"mode": "xpc-frida" if self._frida_available else "xpc-virtual",
                 "crash_count": self._crash_count,
                 "frida_hooks": self._frida_hooks}
        if self._frida_available and self._frida_api:
            try:
                cov = self._frida_api.get_coverage_stats()
                stats.update(cov)
            except Exception:
                pass
        return stats

    def get_cmp_tokens(self) -> list:
        """Harvest CmpLog comparison operands from Frida for dictionary."""
        if not self._frida_available or not self._frida_api:
            return []
        try:
            entries = self._frida_api.get_cmp_log()
            tokens = []
            for e in entries:
                for key in ("op1", "op2"):
                    val = e.get(key, "")
                    if val and len(val) >= 2:
                        try:
                            tokens.append(bytes.fromhex(val))
                        except (ValueError, TypeError):
                            pass
            return tokens
        except Exception:
            return []

    def get_cmp_pairs(self) -> list:
        """Return CmpLog pairs for I2S (input-to-state) mutations."""
        if not self._frida_available or not self._frida_api:
            return []
        try:
            entries = self._frida_api.get_cmp_log()
            pairs = []
            for e in entries:
                op1 = e.get("op1", "")
                op2 = e.get("op2", "")
                if op1 and op2:
                    try:
                        pairs.append((bytes.fromhex(op1), bytes.fromhex(op2)))
                    except (ValueError, TypeError):
                        pass
            return pairs
        except Exception:
            return []

    # ─── XPC Connection ──────────────────────────────────────

    def _connect_xpc(self):
        """Establish XPC connection to sharingd.

        We use subprocess with /usr/bin/python3 (system Python with PyObjC).
        Direct PyObjC/ctypes from a venv Python tends to hang because
        NSXPCConnection requires a functioning run loop.
        """
        # Use subprocess strategy exclusively — most reliable from venv
        self._use_raw_mach = True
        return ("subprocess", None)

    def _send_xpc(self, xpc_data: bytes, method: str, service: str) -> Tuple[Optional[bytes], str]:
        """Send XPC message and get reply. Returns (reply_data, outcome)."""
        if self._xpc_conn is None:
            try:
                self._xpc_conn = self._connect_xpc()
            except Exception:
                return None, "no_connection"

        conn_type = self._xpc_conn[0] if self._xpc_conn else "none"

        if conn_type == "pyobjc":
            return self._send_via_pyobjc(xpc_data, method)
        elif conn_type == "ctypes":
            return self._send_via_ctypes(xpc_data, method, service)
        else:
            return self._send_via_subprocess(xpc_data, method, service)

    def _send_via_subprocess(self, xpc_data: bytes, method: str,
                              service: str) -> Tuple[Optional[bytes], str]:
        """Send XPC message via subprocess using system Python with PyObjC.

        This is the most reliable approach since /usr/bin/python3 on macOS
        has access to the native Objective-C bridge.
        """
        import base64
        import json
        import tempfile

        # Encode the plist data
        data_b64 = base64.b64encode(xpc_data).decode()

        # Write a small script to send via XPC
        script = f'''
import Foundation
import objc
import base64
import sys
import json
import time

data = base64.b64decode("{data_b64}")
service_name = "{service}"
method_name = "{method}"

try:
    conn = Foundation.NSXPCConnection.alloc().initWithMachServiceName_(service_name)

    # Set up the interface - sharingd's AirDrop service accepts NSData messages
    interface = Foundation.NSXPCInterface.interfaceWithProtocol_(
        objc.protocolNamed("NSObject")
    )
    conn.setRemoteObjectInterface_(interface)
    conn.resume()

    # Create NSData from our fuzz payload
    ns_data = Foundation.NSData.dataWithBytes_length_(data, len(data))

    # Try sending via proxy - this triggers the XPC handler in sharingd
    proxy = conn.remoteObjectProxyWithErrorHandler_(
        lambda err: None
    )

    # Attempt to invoke the method dynamically
    try:
        result = proxy.performSelector_withObject_("handleData:", ns_data)
        print(json.dumps({{"status": "ok", "result": str(result)}}))
    except Exception as e1:
        # If handleData: doesn't work, try sending raw plist
        try:
            result = proxy.performSelector_withObject_("processRequest:", ns_data)
            print(json.dumps({{"status": "ok", "result": str(result)}}))
        except Exception as e2:
            print(json.dumps({{"status": "error", "error": str(e2)}}))

    conn.invalidate()
except Exception as e:
    print(json.dumps({{"status": "exception", "error": str(e)}}))
'''
        try:
            result = subprocess.run(
                ["/usr/bin/python3", "-c", script],
                capture_output=True, text=True,
                timeout=self.timeout + 1,
            )

            if result.returncode != 0:
                stderr = result.stderr.strip()[:200]
                return None, f"subprocess_error:{stderr}"

            stdout = result.stdout.strip()
            if stdout:
                try:
                    reply = __import__("json").loads(stdout)
                    if reply.get("status") == "ok":
                        return stdout.encode(), "success"
                    return stdout.encode(), "xpc_error"
                except Exception:
                    return stdout.encode(), "success"

            return None, "empty_reply"

        except subprocess.TimeoutExpired:
            return None, "timeout"
        except Exception as e:
            return None, f"error:{str(e)[:100]}"

    def _send_via_pyobjc(self, xpc_data: bytes, method: str) -> Tuple[Optional[bytes], str]:
        """Send via direct PyObjC NSXPCConnection."""
        try:
            import Foundation

            conn = self._xpc_conn[1]
            ns_data = Foundation.NSData.dataWithBytes_length_(xpc_data, len(xpc_data))

            proxy = conn.remoteObjectProxyWithErrorHandler_(
                lambda err: None
            )

            try:
                result = proxy.performSelector_withObject_("handleData:", ns_data)
                return str(result).encode() if result else b"", "success"
            except Exception as e:
                return str(e).encode(), "xpc_error"

        except Exception as e:
            self._xpc_conn = None
            return None, f"connection_lost:{str(e)[:100]}"

    def _send_via_ctypes(self, xpc_data: bytes, method: str,
                          service: str) -> Tuple[Optional[bytes], str]:
        """Send via ctypes xpc C API."""
        try:
            import ctypes

            _, conn, libxpc = self._xpc_conn

            # Create XPC dictionary with "data" key containing our payload
            libxpc.xpc_dictionary_create.restype = ctypes.c_void_p
            libxpc.xpc_dictionary_create.argtypes = [
                ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t
            ]
            msg = libxpc.xpc_dictionary_create(None, None, 0)

            # Set "data" key to our bytes
            libxpc.xpc_data_create.restype = ctypes.c_void_p
            libxpc.xpc_data_create.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
            xpc_payload = libxpc.xpc_data_create(xpc_data, len(xpc_data))

            libxpc.xpc_dictionary_set_value.argtypes = [
                ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p
            ]
            libxpc.xpc_dictionary_set_value(msg, b"data", xpc_payload)

            # Set method name
            libxpc.xpc_string_create.restype = ctypes.c_void_p
            libxpc.xpc_string_create.argtypes = [ctypes.c_char_p]
            xpc_method = libxpc.xpc_string_create(method.encode())
            libxpc.xpc_dictionary_set_value(msg, b"method", xpc_method)

            # Send synchronously
            libxpc.xpc_connection_send_message_with_reply_sync.restype = ctypes.c_void_p
            libxpc.xpc_connection_send_message_with_reply_sync.argtypes = [
                ctypes.c_void_p, ctypes.c_void_p
            ]
            reply = libxpc.xpc_connection_send_message_with_reply_sync(conn, msg)

            if reply:
                # Extract reply type
                libxpc.xpc_get_type.restype = ctypes.c_void_p
                libxpc.xpc_get_type.argtypes = [ctypes.c_void_p]
                reply_type = libxpc.xpc_get_type(reply)

                # Get description for debugging
                libxpc.xpc_copy_description.restype = ctypes.c_char_p
                libxpc.xpc_copy_description.argtypes = [ctypes.c_void_p]
                desc = libxpc.xpc_copy_description(reply)
                return desc if desc else b"", "success"

            return None, "no_reply"

        except Exception as e:
            return None, f"ctypes_error:{str(e)[:100]}"

    # ─── Message Building ────────────────────────────────────

    def _build_xpc_message(self, inp: AirDropInput) -> Tuple[bytes, str, str]:
        """Build XPC message bytes from AirDropInput.

        V15: Delegates to the XPC encoder, which handles:
          - XPC mutator field overrides (xpc_raw, xpc_method, xpc_service)
          - Multiple encoding formats (bplist, NSKeyedArchiver, wire format)
          - raw_bytes passthrough

        Returns (encoded_bytes, method_name, service_name).
        """
        from ..protocol.xpc_encoder import encode_xpc_input

        # If we have raw_bytes, use that directly (legacy compat)
        if inp.raw_bytes and not (hasattr(inp, 'xpc_raw') and inp.xpc_raw):
            method = self.XPC_METHODS.get(inp.endpoint,
                                           "handleDiscoverRequestWithData:completion:")
            return inp.raw_bytes, method, "com.apple.sharing.airdrop.service"

        return encode_xpc_input(inp)

    def _extract_xpc_status(self, reply_data) -> int:
        """Extract a status code from XPC reply data."""
        if reply_data is None:
            return 0
        if isinstance(reply_data, bytes):
            text = reply_data.decode("utf-8", errors="replace")
        else:
            text = str(reply_data)

        # Look for common status patterns
        if "error" in text.lower() or "fault" in text.lower():
            return 500
        if "denied" in text.lower() or "not allowed" in text.lower():
            return 403
        if "not found" in text.lower():
            return 404
        if "ok" in text.lower() or "success" in text.lower():
            return 200
        return 200  # Default: assume success if no error indicators

    # ─── Virtual Coverage ────────────────────────────────────

    # Stable method/service categories — only server-side behavior matters.
    _KNOWN_METHODS = frozenset({
        "handleDiscoverRequestWithData:completion:",
        "handleAskRequestWithData:completion:",
        "handleUploadRequestWithData:completion:",
    })
    _KNOWN_SERVICES = frozenset({
        "com.apple.sharing.airdrop.service",
        "com.apple.sharingd.xpc",
    })

    def _virtual_coverage(self, xpc_outcome, reply_data, elapsed_ms, endpoint,
                          method_name="", service_name="",
                          mutations=None) -> Bitmap:
        """Generate virtual coverage bitmap from XPC response characteristics.

        Only uses stable, coarse-grained server-behaviour signals — NOT input
        characteristics.  Each "edge" represents a discrete behavioural bucket
        so that the fuzzer explores genuinely different server code paths
        rather than treating every unique input as interesting.

        Region map (non-overlapping 65536-byte bitmap):
          0-63     outcome × endpoint
          64-67    method category × outcome
          128-131  service category × outcome
          256-261  reply length bucket × endpoint
          320-324  timing bucket × endpoint
          384-390  extracted status × endpoint
          448-1471 error keyword combos (10-bit bitmask)
          1536-1791 plist field-count bucket × endpoint
          1792-1795 plist-vs-non-plist × endpoint
          2048-2051 reply-absent × endpoint (no-response branch)
        """
        bitmap = Bitmap()
        bm = bitmap.map

        # ── Parse outcome / endpoint into small integers ──
        outcomes = {
            "success": 0, "timeout": 1, "no_reply": 2,
            "xpc_error": 3, "interrupted": 4, "no_connection": 5,
            "empty_reply": 6, "error": 7,
        }
        endpoints = {"Discover": 0, "Ask": 1, "Upload": 2, "Unknown": 3}
        oc = outcomes.get(xpc_outcome.split(":")[0], 7)
        ep = endpoints.get(endpoint, 3)

        # Edge 1: outcome × endpoint  (8 outcomes × 4 endpoints = 32 combos)
        bm[oc * 4 + ep] = 1

        # Edge 2: method category × outcome  (3 categories × 8 outcomes = 24)
        #   0 = known valid method, 1 = empty, 2 = unknown
        if method_name in self._KNOWN_METHODS:
            mcat = 0
        elif not method_name:
            mcat = 1
        else:
            mcat = 2
        bm[64 + mcat * 8 + oc] = 1  # no more than idx 87

        # Edge 3: service category × outcome  (3 × 8 = 24)
        if service_name in self._KNOWN_SERVICES:
            scat = 0
        elif not service_name:
            scat = 1
        else:
            scat = 2
        bm[128 + scat * 8 + oc] = 1  # up to 151

        # ── No-reply branch ──
        if reply_data is None:
            bm[2048 + ep] = 1  # "no reply at all" × endpoint
            return bitmap

        # ── Reply-present branch ──
        rlen = len(reply_data) if reply_data else 0

        # Edge 4: reply length bucket × endpoint  (6 × 4 = 24)
        if rlen == 0:
            lbucket = 0
        elif rlen < 64:
            lbucket = 1
        elif rlen < 256:
            lbucket = 2
        elif rlen < 1024:
            lbucket = 3
        elif rlen < 8192:
            lbucket = 4
        else:
            lbucket = 5
        bm[256 + lbucket * 4 + ep] = 1

        # Edge 5: timing bucket × endpoint  (4 × 4 = 16)
        if elapsed_ms < 50:
            tbucket = 0
        elif elapsed_ms < 500:
            tbucket = 1
        elif elapsed_ms < 2000:
            tbucket = 2
        else:
            tbucket = 3
        bm[320 + tbucket * 4 + ep] = 1

        # Edge 6: extracted status class × endpoint (7 × 4 = 28)
        status = self._extract_xpc_status(reply_data)
        status_class = {200: 0, 403: 1, 404: 2, 500: 3}.get(status, 4)
        bm[384 + status_class * 4 + ep] = 1

        # Edge 7: error keyword bitmask  (up to 1024 combos)
        text = (reply_data.decode("utf-8", errors="replace")
                if isinstance(reply_data, bytes) else str(reply_data))
        text_lower = text.lower()
        error_keywords = ["assertion", "nil", "null", "overflow", "bounds",
                          "invalid", "corrupt", "malloc", "abort", "trap"]
        kw_bits = 0
        for i, kw in enumerate(error_keywords):
            if kw in text_lower:
                kw_bits |= (1 << i)
        if kw_bits:
            bm[448 + kw_bits] = 1  # up to 448+1023 = 1471

        # Edge 8: plist structure (field-count bucket, or non-plist)
        try:
            parsed = plistlib.loads(
                reply_data if isinstance(reply_data, bytes)
                else reply_data.encode()
            )
            if isinstance(parsed, dict):
                fc = len(parsed)
                if fc == 0:
                    fc_bucket = 0
                elif fc <= 3:
                    fc_bucket = 1
                elif fc <= 10:
                    fc_bucket = 2
                elif fc <= 30:
                    fc_bucket = 3
                else:
                    fc_bucket = 4
                bm[1536 + fc_bucket * 4 + ep] = 1

                # Track *which* well-known keys appear (stable set)
                known_keys = {"Status", "Error", "ErrorCode", "SenderRecordData",
                              "ReceiverComputerName", "Flags", "Files",
                              "TransferVersion", "MediaCapabilities"}
                key_bits = 0
                for i, k in enumerate(sorted(known_keys)):
                    if k in parsed:
                        key_bits |= (1 << i)
                if key_bits:
                    bm[1792 + (key_bits % 256)] = 1  # up to 2047
            else:
                # Plist but not a dict
                bm[1792 + ep] = 1
        except Exception:
            # Not parseable as plist — that's a distinct response class
            bm[1794 + ep] = 1  # non-plist indicator

        return bitmap

    # ─── Process Management ──────────────────────────────────

    def _find_sharingd(self) -> Optional[int]:
        try:
            out = subprocess.check_output(["pgrep", "-x", "sharingd"], text=True)
            return int(out.strip().split("\n")[0])
        except Exception:
            return None

    def _check_sharingd_alive(self):
        if self._sharingd_pid is not None:
            try:
                os.kill(self._sharingd_pid, 0)
            except ProcessLookupError:
                self._sharingd_pid = None
            except PermissionError:
                pass

    def _kickstart_sharingd(self):
        uid = os.getuid()
        for _ in range(3):
            try:
                subprocess.run(
                    ["launchctl", "kickstart", "-kp",
                     f"gui/{uid}/com.apple.sharingd"],
                    capture_output=True, timeout=10,
                )
                time.sleep(3)
                self._sharingd_pid = self._find_sharingd()
                if self._sharingd_pid is not None:
                    return
            except Exception:
                pass
            time.sleep(2)
