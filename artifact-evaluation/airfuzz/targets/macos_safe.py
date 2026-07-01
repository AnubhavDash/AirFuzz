# ============================================================================
# Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
#          AirDrop and Android Quick Share Proximity Transfer Protocols
# Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
# Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
# ============================================================================
"""
macOS safe target executor — NO Frida injection.

Fuzzes AirDrop's sharingd over AWDL without any code injection.
Detects crashes by monitoring sharingd's PID and uses response-based
"virtual coverage" to guide mutation selection.

Why no Frida?
  On ARM64e (Apple Silicon), Frida's Interceptor trampolines corrupt
  PAC-signed pointers when concurrent GCD dispatch queues
  (com.apple.network.connections, com.apple.sharing.airdrop.service.receive)
  hit hooks simultaneously. This causes SIGSEGV crash loops that are
  indistinguishable from real vulnerabilities, making Frida-based
  coverage unusable for this target.

Virtual coverage:
  Instead of real code coverage, we derive coverage signal from the
  target's observable behavior:
    - HTTP status code (200, 400, 404, 500, etc.)
    - Response body hash (different plist responses = different code paths)
    - Response timing bucket (fast/medium/slow/timeout)
    - Connection outcome (connected, refused, reset, timeout)
    - Response Content-Length bucket

  This produces ~50-200 "virtual edges" that guide the fuzzer toward
  inputs that trigger different server behaviors, without any injection.

Crash detection:
  Monitors sharingd PID via os.kill(pid, 0). If PID disappears after
  sending a payload, that's a real crash (launchd will restart it).
  Uses launchctl kickstart to bypass launchd throttling.
"""

from __future__ import annotations

import hashlib
import math
import os
import select
import socket
import ssl
import struct
import subprocess
import time
from typing import Optional, Tuple

import numpy as np

from ..core.corpus import AirDropInput
from ..core.coverage import Bitmap
from ..protocol.encoder import encode_input
from ..protocol.decoder import FuzzResponse, Outcome


class MacOSSafeExecutor:
    """
    Fuzzes AirDrop over AWDL with NO Frida injection.

    Uses response-based virtual coverage + PID crash detection.
    Maximally stable on ARM64e — zero code injection.
    """

    def __init__(self, target: str = None, port: int = 8770,
                 interface: str = "awdl0", timeout: float = 2.5):
        self.target = target
        self.port = port
        self.interface = interface
        self.timeout = timeout
        self._recv_timeout = 0.15  # V15: 0.15s recv (was 0.5s — AirDrop responds in <50ms)
        self._sharingd_pid: Optional[int] = None
        self._scope_id: Optional[int] = None
        self._consecutive_failures = 0
        self._crash_count = 0
        self._total_execs = 0

        # Cached SSL context
        self._ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self._ssl_ctx.check_hostname = False
        self._ssl_ctx.verify_mode = ssl.CERT_NONE

        # V12: TLS connection reuse — avoid 100ms+ handshake overhead per exec
        self._tls_conn: Optional[ssl.SSLSocket] = None
        self._raw_conn: Optional[socket.socket] = None
        self._conn_execs = 0        # execs on current connection
        self._max_conn_execs = 200  # V15: reconnect every 200 execs (was 50 — keep-alive is stable)

        # V13: Track consecutive refused connections for stall detection
        self._refused_count = 0
        self._REFUSED_STALL_THRESHOLD = 20  # V20: trigger recovery after 20 CONN_REFUSED (was 200)
        self._last_activation_time = 0.0     # cooldown between activations

        # V20: Keepalive — track last successful connection time to detect dormant listener
        self._last_success_time = time.monotonic()
        self._KEEPALIVE_INTERVAL = 30.0  # if no success for 30s, proactively reactivate

        # V20: Resolve real user UID (os.getuid() returns 0 under sudo)
        self._user_uid = int(os.environ.get("SUDO_UID", os.getuid()))

    def setup(self) -> dict:
        """Initialize: find target, verify connectivity."""
        awdl_ip = self._get_awdl_ip()
        if awdl_ip is None:
            raise RuntimeError(
                "AWDL interface not active. Enable AirDrop in System Settings "
                "or run: sudo ifconfig awdl0 up"
            )

        if self.target is None:
            self.target = awdl_ip

        self._scope_id = socket.if_nametoindex(self.interface)
        self._sharingd_pid = self._find_sharingd()

        if self._sharingd_pid is None:
            # Try kickstart
            self._kickstart_sharingd()
            if self._sharingd_pid is None:
                raise RuntimeError("sharingd is not running")

        # Verify we can connect — if not, do full reactivation
        if not self._can_connect():
            print("  [*] Port 8770 not responding. Running full AirDrop reactivation...")
            self._reactivate_full()
            if not self._can_connect():
                raise RuntimeError(
                    f"Cannot connect to [{self.target}]:{self.port} after full reactivation. "
                    "Is AirDrop set to 'Everyone'? Keep the AirDrop Finder window open."
                )

        return {
            "pid": self._sharingd_pid,
            "hooks": 0,
            "threads": 0,
            "stalker": False,
            "target": self.target,
            "port": self.port,
            "mode": "safe (no injection)",
            "module": {"main": {"name": "sharingd", "base": "N/A", "size": 0}},
        }

    def execute(self, inp: AirDropInput) -> Tuple[FuzzResponse, Bitmap]:
        """Execute one fuzz input. Returns (response, virtual_bitmap)."""
        # V14: If input has sequence steps, use sequence executor
        if inp.sequence_steps:
            return self._execute_sequence(inp)

        wire_bytes = encode_input(inp)
        self._total_execs += 1

        # Record PID before sending
        pid_before = self._sharingd_pid

        # Send and receive (V21: pass conn_mode for connection-level attacks)
        resp_bytes, elapsed_ms, conn_outcome = self._send_recv(
            wire_bytes, conn_mode=getattr(inp, 'conn_mode', 'normal')
        )

        # Check for crash: did sharingd die?
        crashed = False
        if pid_before is not None:
            try:
                os.kill(pid_before, 0)
            except ProcessLookupError:
                crashed = True
            except PermissionError:
                pass  # Process exists but we can't signal it

        # Build virtual coverage bitmap from response characteristics
        # V13: Pass inp for input fingerprint edges on no-response cases
        # V21: Pass conn_mode for connection-level attack coverage edges
        bitmap = self._virtual_coverage(
            conn_outcome, resp_bytes, elapsed_ms, inp.endpoint,
            wire_bytes=wire_bytes, mutations=getattr(inp, 'mutation_log', None),
            conn_mode=getattr(inp, 'conn_mode', 'normal'),
        )

        # Classify response
        if crashed:
            self._crash_count += 1
            self._sharingd_pid = None
            response = FuzzResponse(
                outcome=Outcome.CRASH,
                elapsed_ms=elapsed_ms,
                error_msg=f"sharingd PID {pid_before} died (crash #{self._crash_count})",
            )
        elif resp_bytes is None:
            self._consecutive_failures += 1
            if elapsed_ms > self.timeout * 900:
                response = FuzzResponse(
                    outcome=Outcome.HANG,
                    elapsed_ms=elapsed_ms,
                    error_msg="timeout",
                )
            elif conn_outcome == "refused":
                self._refused_count += 1
                # V20: Detect and recover from listener stall (reduced to 20 from 200)
                now = time.monotonic()
                if (self._refused_count >= self._REFUSED_STALL_THRESHOLD and
                        now - self._last_activation_time > 15):
                    print(f"\n  [!] {self._refused_count} consecutive CONN_REFUSED — full reactivation...")
                    self._reactivate_full()
                    self._last_activation_time = time.monotonic()
                    self._refused_count = 0
                response = FuzzResponse(
                    outcome=Outcome.CONN_REFUSED,
                    elapsed_ms=elapsed_ms,
                    error_msg="connection refused",
                )
            elif self._consecutive_failures >= 5:
                # Many failures in a row → likely crashed
                self._check_sharingd_alive()
                if self._sharingd_pid is None:
                    crashed = True
                    response = FuzzResponse(
                        outcome=Outcome.CRASH,
                        elapsed_ms=elapsed_ms,
                        error_msg=f"sharingd disappeared after {self._consecutive_failures} failures",
                    )
                else:
                    response = FuzzResponse(
                        outcome=Outcome.CONN_RESET,
                        elapsed_ms=elapsed_ms,
                        error_msg="no response",
                    )
            else:
                response = FuzzResponse(
                    outcome=Outcome.CONN_RESET,
                    elapsed_ms=elapsed_ms,
                    error_msg="no response",
                )
        else:
            self._consecutive_failures = 0
            self._refused_count = 0  # reset refused counter on success
            self._last_success_time = time.monotonic()  # V20: keepalive tracking
            response = self._classify(resp_bytes, elapsed_ms)

        # V20: Proactive keepalive — if no successful connection for 30s,
        # reactivate before the listener goes fully dormant.
        if (time.monotonic() - self._last_success_time > self._KEEPALIVE_INTERVAL and
                time.monotonic() - self._last_activation_time > 15 and
                not crashed):
            print(f"\n  [*] No successful connection for {time.monotonic() - self._last_success_time:.0f}s — proactive reactivation...")
            self._reactivate_full()
            self._last_activation_time = time.monotonic()

        return response, bitmap

    def _execute_sequence(self, inp: AirDropInput) -> Tuple[FuzzResponse, Bitmap]:
        """Execute a multi-step protocol sequence on one TLS connection.

        V14: Sends Discover→Ask→Upload chains to reach Upload processing.
        The AirDrop protocol is stateful — Upload processing requires a
        prior Ask with matching TransferID. By chaining requests on the
        same connection, we reach code paths that single requests cannot.

        Coverage is accumulated across all steps, with additional edges
        for step transitions (step_i outcome → step_i+1 outcome).
        """
        steps = [inp] + inp.sequence_steps
        self._total_execs += 1

        pid_before = self._sharingd_pid
        combined_bitmap = Bitmap()
        last_response = None
        prev_outcome = None
        step_outcomes = []

        # Force a fresh connection for the sequence
        self._close_conn()

        raw = None
        tls = None
        try:
            raw = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            raw.settimeout(self.timeout)
            raw.setsockopt(socket.SOL_SOCKET, 0x1104, 1)
            raw.connect((self.target, self.port, 0, self._scope_id))
            tls = self._ssl_ctx.wrap_socket(raw, server_hostname=None)
        except ConnectionRefusedError:
            return FuzzResponse(outcome=Outcome.CONN_REFUSED, error_msg="sequence conn refused"), combined_bitmap
        except (ConnectionResetError, socket.timeout, Exception):
            return FuzzResponse(outcome=Outcome.CONN_RESET, error_msg="sequence conn failed"), combined_bitmap

        crashed = False
        for step_idx, step in enumerate(steps):
            wire_bytes = encode_input(step)

            try:
                t0 = time.monotonic()
                tls.settimeout(self.timeout)  # V20: restore timeout before each step
                tls.send(wire_bytes)
                resp_bytes = self._recv_response(tls)
                elapsed_ms = (time.monotonic() - t0) * 1000
                conn_outcome = "connected"
            except Exception:
                resp_bytes = None
                elapsed_ms = 0
                conn_outcome = "reset"

            # Check for crash after each step
            if pid_before is not None:
                try:
                    os.kill(pid_before, 0)
                except ProcessLookupError:
                    crashed = True
                except PermissionError:
                    pass

            # Build per-step virtual coverage
            step_bitmap = self._virtual_coverage(
                conn_outcome, resp_bytes, elapsed_ms, step.endpoint,
                wire_bytes=wire_bytes,
                mutations=getattr(step, 'mutation_log', None)
            )

            # Merge step coverage into combined bitmap
            combined_bitmap.map = np.maximum(combined_bitmap.map, step_bitmap.map)

            # V14: Sequence transition edges — encode step_i→step_i+1 transitions
            step_status = self._extract_status(resp_bytes) if resp_bytes else 0
            step_status = step_status or 0  # Guard against None from _extract_status
            step_outcomes.append((conn_outcome, step_status, step.endpoint))

            if prev_outcome is not None:
                prev_oc, prev_st, prev_ep = prev_outcome
                # Hash: prev_endpoint:prev_status → cur_endpoint:cur_status
                trans_key = f"{prev_ep}:{prev_st}→{step.endpoint}:{step_status}"
                trans_h = int(hashlib.md5(trans_key.encode()).hexdigest()[:4], 16)
                combined_bitmap.map[(50000 + trans_h) % 65536] = 1

                # Step depth edge (how far in the sequence we got)
                combined_bitmap.map[(54000 + step_idx * 16) % 65536] = 1

                # Did the previous step "accept"? (200 vs 4xx vs 5xx)
                acceptance = 0 if prev_st == 200 else (1 if prev_st < 400 else 2)
                combined_bitmap.map[(55000 + acceptance * 64 + step_idx * 4) % 65536] = 1

            prev_outcome = (conn_outcome, step_status, step.endpoint)

            # Build response for this step
            if resp_bytes:
                last_response = self._classify(resp_bytes, elapsed_ms)
            elif crashed:
                break
            else:
                # Connection died mid-sequence
                last_response = FuzzResponse(
                    outcome=Outcome.CONN_RESET,
                    elapsed_ms=elapsed_ms,
                    error_msg=f"sequence step {step_idx} failed",
                )
                break

            # V14: Parse Discover response to enrich subsequent Ask steps
            # Extract receiver info from Discover response plist
            if (step.endpoint == "Discover" and resp_bytes and
                    step_idx + 1 < len(steps)):
                body = self._extract_body(resp_bytes)
                if body:
                    try:
                        import plistlib
                        resp_plist = plistlib.loads(body)
                        if isinstance(resp_plist, dict):
                            # Edge for receiver capabilities discovered
                            caps = resp_plist.get("ReceiverComputerName", "")
                            caps_h = int(hashlib.md5(str(caps).encode()).hexdigest()[:3], 16)
                            combined_bitmap.map[(56000 + caps_h) % 65536] = 1
                    except Exception:
                        pass

        # Close sequence connection
        try:
            tls.close()
        except Exception:
            pass

        # V14: Sequence completion edge — how many steps completed
        combined_bitmap.map[(58000 + len(step_outcomes) * 8) % 65536] = 1

        # Handle crash detected during sequence
        if crashed:
            self._crash_count += 1
            self._sharingd_pid = None
            crash_step = len(step_outcomes)
            return FuzzResponse(
                outcome=Outcome.CRASH,
                elapsed_ms=0,
                error_msg=f"sharingd died during sequence step {crash_step}/{len(steps)}",
            ), combined_bitmap

        if last_response is None:
            last_response = FuzzResponse(outcome=Outcome.CONN_RESET, error_msg="no response")

        return last_response, combined_bitmap

    def check_alive(self) -> bool:
        """Check if sharingd is running and accepting connections.

        V20: Complete rewrite — uses _reactivate_full() which does the
        full kickstart + AirDrop window + connectivity verification loop.
        Previous versions opened AirDrop.app then immediately closed it,
        which killed the BLE advertisement and left the listener dormant.
        """
        # Always close stale pooled connection after a crash
        self._close_conn()

        # Quick check: maybe launchd already restarted and listener is up
        self._check_sharingd_alive()
        if self._sharingd_pid is not None:
            new_ip = self._get_awdl_ip()
            if new_ip:
                self.target = new_ip
                self._scope_id = socket.if_nametoindex(self.interface)
            if self._can_connect():
                print("  [*] Target alive (instant)")
                self._last_success_time = time.monotonic()
                return True

        # Full reactivation
        print("  [*] Running full AirDrop reactivation...")
        self._reactivate_full()

        # Final check
        if self._can_connect():
            print("  [*] Target recovered via full reactivation")
            self._last_success_time = time.monotonic()
            return True

        print("  [!] AirDrop listener not available after full reactivation")
        return False

    def _ensure_sharingd_running(self) -> bool:
        """Ensure sharingd process is alive. Try multiple recovery strategies."""
        self._check_sharingd_alive()
        if self._sharingd_pid is not None:
            return True

        print(f"  [*] sharingd not running. Attempting recovery...")

        # Strategy 1: launchd may have already restarted it
        time.sleep(2)
        self._sharingd_pid = self._find_sharingd()
        if self._sharingd_pid is not None:
            print(f"  [*] sharingd auto-recovered (PID {self._sharingd_pid})")
            return True

        # V18d: Re-enable DiscoverableMode before kickstart
        try:
            subprocess.run(
                ["defaults", "write", "com.apple.sharingd",
                 "DiscoverableMode", "Everyone"],
                capture_output=True, timeout=5,
            )
        except Exception:
            pass

        # Strategy 2: kickstart -kp (bypasses throttle)
        print("  [*] Trying launchctl kickstart -kp...")
        self._kickstart_sharingd()
        if self._sharingd_pid is not None:
            print(f"  [*] sharingd kickstarted (PID {self._sharingd_pid})")
            return True

        # Strategy 3: Wait for launchd throttle (10s), bootout + bootstrap
        print("  [*] Trying bootout + bootstrap...")
        uid = self._user_uid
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
        if self._sharingd_pid is not None:
            print(f"  [*] sharingd bootstrapped (PID {self._sharingd_pid})")
            return True

        # Strategy 4: Extended wait with periodic kickstart (up to 30s more)
        print("  [*] Waiting for launchd throttle recovery...")
        for i in range(6):
            time.sleep(5)
            self._sharingd_pid = self._find_sharingd()
            if self._sharingd_pid is not None:
                print(f"  [*] sharingd recovered after {(i + 1) * 5}s wait (PID {self._sharingd_pid})")
                return True
            if i % 2 == 1:
                self._kickstart_sharingd()

        print("  [!] Cannot recover sharingd process after 50s")
        return False

    def teardown(self):
        """Clean up connection pool."""
        self._close_conn()

    def _close_conn(self):
        """Close pooled connection."""
        if self._tls_conn is not None:
            try:
                self._tls_conn.close()
            except Exception:
                pass
            self._tls_conn = None
        if self._raw_conn is not None:
            try:
                self._raw_conn.close()
            except Exception:
                pass
            self._raw_conn = None
        self._conn_execs = 0

    def get_coverage_stats(self) -> dict:
        return {"mode": "virtual", "crash_count": self._crash_count}

    def _activate_airdrop_listener(self):
        """Re-activate sharingd's AirDrop listener by opening AirDrop.app.

        After a crash, sharingd loses its AirDrop listener state. Simply
        restarting the process via launchctl is not enough — we need to
        trigger the AirDrop subsystem to re-initialize. Opening AirDrop.app
        in Finder does this reliably.

        V20: DO NOT close the AirDrop window — closing it kills the BLE
        advertisement and the port 8770 listener goes dormant immediately.
        The window must stay open for the listener to remain active.
        """
        try:
            subprocess.run(
                ["defaults", "write", "com.apple.sharingd",
                 "DiscoverableMode", "Everyone"],
                capture_output=True, timeout=5,
            )
        except Exception:
            pass
        try:
            subprocess.run(
                ["open", "/System/Library/CoreServices/Finder.app"
                 "/Contents/Applications/AirDrop.app"],
                capture_output=True, timeout=5,
            )
            # V20: Do NOT close the window. Keep it open to maintain BLE advertising.
            time.sleep(3)
        except Exception:
            pass

    def _reactivate_full(self):
        """V20: Full AirDrop reactivation with connectivity verification.

        Performs the complete recovery sequence:
        1. Set DiscoverableMode=Everyone
        2. Kickstart sharingd (kills + restarts)
        3. Wait for sharingd to initialize
        4. Open AirDrop.app (triggers BLE advertising + port 8770 listener)
        5. Verify connectivity with retry loop
        6. Refresh AWDL IP (it can change after restart)

        This is the nuclear option — called on CONN_REFUSED stall and
        proactive keepalive timeout. Blocks until connectivity is restored
        or gives up after 60s.
        """
        # Step 1: Ensure DiscoverableMode=Everyone
        try:
            subprocess.run(
                ["defaults", "write", "com.apple.sharingd",
                 "DiscoverableMode", "Everyone"],
                capture_output=True, timeout=5,
            )
        except Exception:
            pass

        # Step 2: Kickstart sharingd
        self._close_conn()  # close stale pooled connections
        self._kickstart_sharingd()
        if self._sharingd_pid is None:
            # Wait and retry
            time.sleep(5)
            self._sharingd_pid = self._find_sharingd()
        if self._sharingd_pid is not None:
            print(f"  [*] sharingd restarted (PID {self._sharingd_pid})")

        # Step 3: Refresh AWDL IP
        new_ip = self._get_awdl_ip()
        if new_ip:
            self.target = new_ip
            self._scope_id = socket.if_nametoindex(self.interface)

        # Step 4: Open AirDrop.app to trigger BLE + listener
        time.sleep(3)  # let sharingd finish init
        self._activate_airdrop_listener()

        # Step 5: Verify connectivity with retry loop (up to 45s)
        for attempt in range(15):
            time.sleep(3)
            if self._can_connect():
                print(f"  [*] Listener active after {(attempt + 1) * 3}s")
                self._last_success_time = time.monotonic()
                return
            # Every 5 attempts, re-open AirDrop window
            if attempt % 5 == 4:
                self._activate_airdrop_listener()

        print("  [!] Listener not responding after 45s — will retry on next exec")

    # ─── Virtual Coverage ────────────────────────────────────

    def _virtual_coverage(self, conn_outcome: str, resp_bytes: Optional[bytes],
                          elapsed_ms: float, endpoint: str,
                          wire_bytes: bytes = b"",
                          mutations: list = None,
                          **kwargs) -> Bitmap:
        """
        Generate virtual coverage bitmap from observable response behavior.

        V17: Major overhaul for memory corruption discovery.
        
        Previous versions produced max ~4 edges — essentially random fuzzing.
        Now generates ~20-80 edges per execution by deeply fingerprinting
        both the response AND the input structure. This guides the fuzzer
        toward genuinely different code paths:
        
        Response-based edges (what the server did):
          - HTTP status code × endpoint
          - Response body hash, size bucket, content type
          - Response plist key set, value types, error messages
          - Timing bucket, header set, header count
          - Connection outcome (connected/refused/reset/timeout)
        
        Input-structure edges (what parser path we're hitting):
          - Input body format detection (bplist/XML/JSON/raw)
          - bplist trailer fingerprint (offset_size, obj_count bucket)
          - HTTP framing type (chunked/CL/raw)
          - Content-Length vs actual body size relationship
          - Wire size bucket × endpoint
          - Mutation strategy category
          - Input body entropy bucket (random vs structured)
        
        The input-structure edges are critical: two inputs that produce
        the same "HTTP 200" response but have different internal structure
        (e.g., one is a valid bplist, the other is corrupted bplist) are
        exercising DIFFERENT parser code paths.
        """
        bitmap = Bitmap()
        bm = bitmap.map  # Direct numpy array access for speed

        # ── Response-based edges ──────────────────────────────

        # Edge 1: Connection outcome × endpoint (256 combinations)
        outcomes = {"connected": 0, "refused": 1, "reset": 2, "timeout": 3, "error": 4}
        endpoints = {"Discover": 0, "Ask": 16, "Upload": 32, "Unknown": 48}
        oc = outcomes.get(conn_outcome, 4)
        ep = endpoints.get(endpoint, 48)
        bm[(oc + ep) % 65536] = 1

        # ── Input-structure edges (always set, regardless of response) ──

        if wire_bytes:
            # Edge I1: Wire size bucket × endpoint (16 buckets × 4 endpoints = 64)
            sz = len(wire_bytes)
            sz_bucket = min(int(math.log2(max(sz, 1))), 15)
            bm[(60000 + sz_bucket * 4 + ep // 16) % 65536] = 1

            # Edge I2: Input body format detection
            # Find the HTTP body start
            body_start = wire_bytes.find(b"\r\n\r\n")
            body = wire_bytes[body_start + 4:] if body_start >= 0 else wire_bytes

            if len(body) >= 6:
                fmt_code = 0  # unknown
                if body[:6] == b"bplist":
                    fmt_code = 1  # binary plist
                elif body[:5] == b"<?xml" or body[:15] == b"<!DOCTYPE plist":
                    fmt_code = 2  # XML plist
                elif body[:1] in (b"{", b"["):
                    fmt_code = 3  # JSON
                elif body[:6] == b"070707" or body[:6] == b"070701":
                    fmt_code = 4  # CPIO archive
                elif body[:2] == b"\x1f\x8b":
                    fmt_code = 5  # gzip
                elif body[:1] == b"\x30":
                    fmt_code = 6  # DER/ASN.1
                elif body[:4] == b"\x89PNG":
                    fmt_code = 7  # PNG image
                elif body[:2] == b"\xff\xd8":
                    fmt_code = 8  # JPEG
                else:
                    fmt_code = 9  # raw/other
                bm[(60100 + fmt_code * 4 + ep // 16) % 65536] = 1

            # Edge I3: bplist trailer fingerprint (if body is bplist)
            if len(body) >= 34 and body[:6] == b"bplist":
                trailer_start = len(body) - 32
                try:
                    offset_size = body[trailer_start + 6]
                    obj_ref_size = body[trailer_start + 7]
                    num_objects = struct.unpack_from(">Q", body, trailer_start + 8)[0]
                    ot_offset = struct.unpack_from(">Q", body, trailer_start + 24)[0]
                    # Bucket num_objects: 0, 1-5, 6-20, 21-100, 100+
                    obj_bucket = 0 if num_objects == 0 else (1 if num_objects <= 5 else (2 if num_objects <= 20 else (3 if num_objects <= 100 else 4)))
                    # Is offset table valid? (points within buffer)
                    ot_valid = 1 if 8 <= ot_offset < trailer_start else 0
                    bm[(60200 + offset_size * 10 + obj_bucket * 2 + ot_valid) % 65536] = 1
                    # Does num_objects match actual buffer capacity?
                    expected_table_end = ot_offset + num_objects * offset_size
                    overflow = 1 if expected_table_end > trailer_start else 0
                    bm[(60300 + overflow * 8 + obj_bucket) % 65536] = 1
                except (struct.error, IndexError):
                    bm[60399] = 1  # trailer parse error edge

            # Edge I4: HTTP framing type
            if body_start >= 0:
                header_section = wire_bytes[:body_start]
                has_cl = b"Content-Length" in header_section or b"content-length" in header_section
                has_te = b"Transfer-Encoding" in header_section or b"transfer-encoding" in header_section
                has_chunked = b"chunked" in header_section
                framing = 0
                if has_cl and has_te:
                    framing = 4  # CL+TE conflict (smuggling)
                elif has_chunked:
                    framing = 3  # chunked
                elif has_cl:
                    framing = 2  # Content-Length
                elif has_te:
                    framing = 1  # TE without chunked
                bm[(60400 + framing * 4 + ep // 16) % 65536] = 1

                # Edge I5: Content-Length vs actual body size relationship
                if has_cl:
                    cl_match = header_section.find(b"Content-Length: ")
                    if cl_match < 0:
                        cl_match = header_section.find(b"content-length: ")
                    if cl_match >= 0:
                        cl_end = header_section.find(b"\r\n", cl_match)
                        try:
                            cl_val = int(header_section[cl_match + 16:cl_end])
                            body_len = len(body)
                            if cl_val == body_len:
                                cl_rel = 0  # exact match
                            elif cl_val < body_len:
                                cl_rel = 1  # CL < body (body larger)
                            elif cl_val <= body_len * 2:
                                cl_rel = 2  # CL slightly > body
                            elif cl_val <= body_len * 100:
                                cl_rel = 3  # CL much > body
                            else:
                                cl_rel = 4  # CL vastly > body (OOB target)
                            bm[(60500 + cl_rel * 4 + ep // 16) % 65536] = 1
                        except (ValueError, OverflowError):
                            bm[(60500 + 5 * 4 + ep // 16) % 65536] = 1  # non-numeric CL

            # Edge I6: Body entropy bucket (random vs structured data)
            if len(body) >= 16:
                # Quick entropy estimate: count unique bytes in first 256 bytes
                sample = body[:256]
                unique_bytes = len(set(sample))
                if unique_bytes < 10:
                    entropy_bucket = 0  # very low (null-heavy)
                elif unique_bytes < 40:
                    entropy_bucket = 1  # low (structured)
                elif unique_bytes < 100:
                    entropy_bucket = 2  # medium
                elif unique_bytes < 200:
                    entropy_bucket = 3  # high (random-looking)
                else:
                    entropy_bucket = 4  # very high (all bytes used)
                bm[(60600 + entropy_bucket * 4 + ep // 16) % 65536] = 1

        # Edge I7: Mutation strategy category
        if mutations:
            layers = set()
            strategies = set()
            for m in mutations:
                s = str(m)
                if ":" in s:
                    parts = s.split(":", 1)
                    layers.add(parts[0])
                    strategies.add(s)
            # Layer bitmask
            layer_map = {"http": 1, "plist": 2, "bplist": 4, "cpio": 8,
                         "dvzip": 16, "havoc": 32, "der": 64, "memcorrupt": 128}
            layer_bits = 0
            for l in layers:
                layer_bits |= layer_map.get(l, 0)
            bm[(60700 + (layer_bits & 0xFF)) % 65536] = 1
            # Strategy count bucket
            strat_bucket = min(len(strategies), 7)
            bm[(60900 + strat_bucket * 4 + ep // 16) % 65536] = 1

        # V21 Edge I8: Connection attack mode × endpoint
        # Different conn modes exercise different HTTP parser state machine
        # transitions in Network.framework's nw_protocol_http1
        conn_mode_map = {"normal": 0, "split": 1, "slow": 2, "pipeline": 3,
                         "halfclose": 4, "doublesend": 5, "reset": 6}
        conn_mode_val = conn_mode_map.get(
            kwargs.get('conn_mode', 'normal'), 0)
        if conn_mode_val > 0:  # Only set edge for non-normal modes
            bm[(61000 + conn_mode_val * 4 + ep // 16) % 65536] = 1
            # Also cross with connection outcome for finer signal
            bm[(61100 + conn_mode_val * 8 + oc) % 65536] = 1

        # ── No-response differentiation ───────────────────────

        if resp_bytes is None:
            if wire_bytes:
                sz = len(wire_bytes)
                sz_bucket = min(int(math.log2(max(sz, 1))), 15)
                bm[(44000 + sz_bucket * 4 + ep // 16) % 65536] = 1
            if conn_outcome == "connected":
                bm[(48000 + ep // 16) % 65536] = 1  # silent_drop × endpoint
            return bitmap

        # ── Response-based edges (only when we got a response) ──
        status = self._extract_status(resp_bytes)
        if status:
            bm[(1000 + status) % 65536] = 1
            # Status × endpoint
            bm[(2000 + status * 4 + ep // 16) % 65536] = 1

        # Edge 3: Response body hash (different response content = different path)
        body = self._extract_body(resp_bytes)
        if body:
            h = int(hashlib.md5(body).hexdigest()[:4], 16)
            bm[(4000 + h) % 65536] = 1

            # Body length bucket
            bl = len(body)
            if bl < 50:
                bucket = 0
            elif bl < 200:
                bucket = 1
            elif bl < 500:
                bucket = 2
            elif bl < 2000:
                bucket = 3
            else:
                bucket = 4
            bm[(8000 + bucket * 4 + ep // 16) % 65536] = 1

            # Try to parse as plist — different keys = different code paths
            try:
                import plistlib
                plist = plistlib.loads(body)
                if isinstance(plist, dict):
                    for key in sorted(plist.keys()):
                        kh = int(hashlib.md5(key.encode()).hexdigest()[:4], 16)
                        bm[(12000 + kh) % 65536] = 1
            except Exception:
                # Not a plist — that itself is coverage signal
                bm[11999] = 1

        # Edge 4: Timing bucket
        if elapsed_ms < 50:
            tbucket = 0
        elif elapsed_ms < 200:
            tbucket = 1
        elif elapsed_ms < 500:
            tbucket = 2
        elif elapsed_ms < 2000:
            tbucket = 3
        else:
            tbucket = 4
        bm[(16000 + tbucket * 4 + ep // 16) % 65536] = 1

        # Edge 5: Content-Type of response
        ct = self._extract_header(resp_bytes, b"content-type")
        if ct:
            cth = int(hashlib.md5(ct).hexdigest()[:4], 16)
            bm[(20000 + cth) % 65536] = 1

        # V12: Edge 6: Number of response headers (different field counts = different handlers)
        hdr_count = resp_bytes.count(b"\r\n") - 1 if resp_bytes else 0
        hdr_bucket = min(hdr_count, 15)
        bm[(24000 + hdr_bucket * 4 + ep // 16) % 65536] = 1

        # V12: Edge 7: Response body size in power-of-2 buckets (finer than 5 buckets)
        if body:
            size_bucket = min(int(math.log2(max(len(body), 1))), 20)
            bm[(28000 + size_bucket * 4 + ep // 16) % 65536] = 1

        # V12: Edge 8: Structural plist key set hash (different response fields)
        if body:
            try:
                import plistlib as _pl
                resp_plist = _pl.loads(body)
                if isinstance(resp_plist, dict):
                    # Hash the sorted key set — different key combos = different paths
                    keyset_h = int(hashlib.md5(
                        ",".join(sorted(resp_plist.keys())).encode()
                    ).hexdigest()[:4], 16)
                    bm[(32000 + keyset_h) % 65536] = 1
                    # Value type signature (str/int/bytes/list/dict/bool per key)
                    type_sig = "".join(
                        type(v).__name__[0] for v in resp_plist.values()
                    )
                    type_h = int(hashlib.md5(type_sig.encode()).hexdigest()[:4], 16)
                    bm[(36000 + type_h) % 65536] = 1

                    # V14: Edge 9: Error message hash (different error strings)
                    for err_key in ("StatusMessage", "ErrorCode", "Error",
                                    "CFStreamError", "StatusCode"):
                        if err_key in resp_plist:
                            err_val = str(resp_plist[err_key])
                            err_h = int(hashlib.md5(err_val.encode()).hexdigest()[:3], 16)
                            bm[(38000 + err_h) % 65536] = 1

                    # V14: Edge 10: Numeric field magnitude buckets
                    for k, v in resp_plist.items():
                        if isinstance(v, (int, float)) and v != 0:
                            mag = min(int(math.log2(abs(v) + 1)), 15)
                            k_h = int(hashlib.md5(k.encode()).hexdigest()[:2], 16)
                            bm[(39000 + k_h * 16 + mag) % 65536] = 1

                    # V14: Edge 11: Nested depth indicator
                    def _max_depth(obj, d=0):
                        if d > 8:
                            return d
                        if isinstance(obj, dict):
                            return max((_max_depth(v, d+1) for v in obj.values()), default=d)
                        if isinstance(obj, list):
                            return max((_max_depth(v, d+1) for v in obj), default=d)
                        return d
                    depth = _max_depth(resp_plist)
                    bm[(39500 + depth * 4 + ep // 16) % 65536] = 1

            except Exception:
                pass

        # V14: Edge 12: Response header name set (which headers are present)
        if resp_bytes:
            hdr_end_idx = resp_bytes.find(b"\r\n\r\n")
            if hdr_end_idx > 0:
                hdr_section = resp_bytes[:hdr_end_idx]
                hdr_names = set()
                for line in hdr_section.split(b"\r\n")[1:]:  # skip status line
                    if b":" in line:
                        hdr_names.add(line.split(b":")[0].strip().lower())
                if hdr_names:
                    hdr_set_h = int(hashlib.md5(
                        b",".join(sorted(hdr_names))
                    ).hexdigest()[:4], 16)
                    bm[(40500 + hdr_set_h) % 65536] = 1

        # ── V21 Enhanced Coverage Edges ─────────────────────────

        # V21 Edge 13: Response anomaly detection
        # Detect unusual response patterns that may indicate parser confusion
        if resp_bytes:
            # 13a: Response with no status line or malformed status
            first_line = resp_bytes.split(b"\r\n")[0] if b"\r\n" in resp_bytes else resp_bytes[:80]
            if not first_line.startswith(b"HTTP/"):
                bm[(61200 + ep // 16) % 65536] = 1  # non-HTTP response
            elif b" " not in first_line:
                bm[(61210 + ep // 16) % 65536] = 1  # malformed status line

            # 13b: Response body / Content-Length disagreement
            if status and body is not None:
                cl_header = self._extract_header(resp_bytes, b"content-length")
                if cl_header:
                    try:
                        claimed_cl = int(cl_header)
                        actual_bl = len(body)
                        if claimed_cl != actual_bl:
                            diff_bucket = min(abs(claimed_cl - actual_bl) // 100, 7)
                            bm[(61220 + diff_bucket * 4 + ep // 16) % 65536] = 1
                    except ValueError:
                        bm[(61260 + ep // 16) % 65536] = 1  # non-numeric CL in resp

            # 13c: HTTP version in response (1.0 vs 1.1 vs other)
            if first_line.startswith(b"HTTP/1.0"):
                bm[(61270 + ep // 16) % 65536] = 1
            elif first_line.startswith(b"HTTP/1.1"):
                bm[(61274 + ep // 16) % 65536] = 1
            elif first_line.startswith(b"HTTP/"):
                bm[(61278 + ep // 16) % 65536] = 1  # unusual HTTP version

            # 13d: Connection header in response (close vs keep-alive)
            conn_hdr = self._extract_header(resp_bytes, b"connection")
            if conn_hdr:
                if b"close" in conn_hdr.lower():
                    bm[(61280 + ep // 16) % 65536] = 1
                elif b"keep-alive" in conn_hdr.lower():
                    bm[(61284 + ep // 16) % 65536] = 1
                else:
                    bm[(61288 + ep // 16) % 65536] = 1  # unusual Connection value

        # V21 Edge 14: HTTP method in wire × response status
        # Different methods exercise different server dispatch paths
        if wire_bytes and status:
            method_end = wire_bytes.find(b" ")
            if 0 < method_end < 10:
                method = wire_bytes[:method_end]
                method_map = {b"POST": 0, b"GET": 1, b"PUT": 2, b"DELETE": 3,
                              b"PATCH": 4, b"OPTIONS": 5, b"HEAD": 6}
                method_code = method_map.get(method, 7)
                status_bucket = status // 100  # 1xx=1, 2xx=2, 3xx=3, 4xx=4, 5xx=5
                bm[(61300 + method_code * 8 + min(status_bucket, 7)) % 65536] = 1

        # V21 Edge 15: Timing anomaly detection
        # Significantly slower responses may indicate deep parsing paths
        # or resource-intensive operations (zip bombs, large allocs, etc.)
        if elapsed_ms > 0:
            # Normal AirDrop responses are <50ms. Anything > 200ms is interesting.
            if elapsed_ms > 500:
                anomaly_bucket = min(int(math.log2(elapsed_ms / 500)), 4)
                bm[(61400 + anomaly_bucket * 4 + ep // 16) % 65536] = 1

        # V21 Edge 16: Response body contains error indicators
        # Error strings suggest we hit validation/error paths
        if body:
            error_markers = [
                (b"error", 0), (b"Error", 0), (b"fault", 1), (b"invalid", 2),
                (b"unexpected", 3), (b"overflow", 4), (b"denied", 5),
                (b"forbidden", 5), (b"exception", 6), (b"abort", 7),
            ]
            for marker, marker_id in error_markers:
                if marker in body:
                    bm[(61500 + marker_id * 4 + ep // 16) % 65536] = 1
                    break  # One marker per response is enough

        return bitmap

    # ─── Network I/O ─────────────────────────────────────────

    # V21: Connection attack modes for conn_mode field
    _CONN_MODES = ("normal", "split", "slow", "pipeline", "halfclose",
                   "doublesend", "reset")

    def _send_recv(self, wire_bytes: bytes, conn_mode: str = "normal"
                   ) -> Tuple[Optional[bytes], float, str]:
        """Send fuzz payload, read response. Returns (data, elapsed_ms, outcome).

        V12: Reuses TLS connections with keep-alive to avoid ~100ms handshake
        per execution. Falls back to new connection on any error.

        V21: Supports connection-level attack modes via conn_mode parameter.
        Attack modes exercise the HTTP parser's incremental/state-machine code
        paths in Network.framework's nw_protocol_http1.
        """
        # V21: Connection attack modes that need fresh connections
        # (split, slow, halfclose, reset modify the connection lifecycle)
        needs_fresh = conn_mode in ("split", "slow", "halfclose", "reset")

        # Try reusing existing connection first (only for normal/pipeline/doublesend)
        if (not needs_fresh and
                self._tls_conn is not None and
                self._conn_execs < self._max_conn_execs):
            try:
                # V20: Ensure timeout is set before reuse (recv_response clears it)
                self._tls_conn.settimeout(self.timeout)
                t0 = time.monotonic()
                self._conn_attack_send(self._tls_conn, wire_bytes, conn_mode)
                buf = self._recv_response(self._tls_conn)
                elapsed = (time.monotonic() - t0) * 1000
                self._conn_execs += 1
                return (buf if buf else None), elapsed, "connected"
            except Exception:
                # Connection died — close and fall through to new connection
                self._close_conn()

        # Create new connection
        raw = None
        tls = None
        try:
            raw = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            raw.settimeout(self.timeout)
            raw.setsockopt(socket.SOL_SOCKET, 0x1104, 1)
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)  # V15: reduce Nagle latency
            raw.connect((self.target, self.port, 0, self._scope_id))
            tls = self._ssl_ctx.wrap_socket(raw, server_hostname=None)

            t0 = time.monotonic()
            self._conn_attack_send(tls, wire_bytes, conn_mode)

            # V21: halfclose — shutdown write side after partial send
            if conn_mode == "halfclose":
                try:
                    tls.shutdown(socket.SHUT_WR)
                except Exception:
                    pass

            buf = self._recv_response(tls)
            elapsed = (time.monotonic() - t0) * 1000

            # V21: reset — force RST instead of clean close
            if conn_mode == "reset":
                try:
                    # Set SO_LINGER to 0 to force RST on close
                    import struct as _st
                    raw.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                                   _st.pack("ii", 1, 0))
                    tls.close()
                except Exception:
                    pass
                tls = None  # Don't pool
                return (buf if buf else None), elapsed, "connected"

            # Pool the connection for reuse (except halfclose which is dead)
            if conn_mode != "halfclose":
                self._tls_conn = tls
                self._raw_conn = raw
                self._conn_execs = 1
            return (buf if buf else None), elapsed, "connected"

        except ConnectionRefusedError:
            return None, 0, "refused"
        except ConnectionResetError:
            return None, 0, "reset"
        except socket.timeout:
            return None, self.timeout * 1000, "timeout"
        except Exception:
            return None, 0, "error"
        finally:
            # Only close if we didn't pool it
            if self._tls_conn is not tls:
                if tls is not None:
                    try:
                        tls.close()
                    except Exception:
                        pass
                elif raw is not None:
                    try:
                        raw.close()
                    except Exception:
                        pass

    def _conn_attack_send(self, tls: ssl.SSLSocket, wire_bytes: bytes,
                          conn_mode: str):
        """Send wire_bytes using the specified connection attack mode.

        V21: Connection-level attacks exercise Network.framework's HTTP
        parser incrementally, targeting state machine bugs in
        nw_protocol_http1_connect and llhttp.

        Modes:
          normal:     Single tls.send(wire_bytes) — baseline
          split:      Break into 2-8 random chunks with 1-10ms delays
          slow:       Send 1 byte at a time with 1ms delays (max 200 bytes)
          pipeline:   Send wire_bytes + a second malformed request immediately
          halfclose:  Send only headers (up to \\r\\n\\r\\n), caller does shutdown
          doublesend: Send wire_bytes twice back-to-back
          reset:      Normal send, caller forces RST on close
        """
        if conn_mode == "normal" or conn_mode == "reset":
            tls.send(wire_bytes)

        elif conn_mode == "split":
            # Split into 2-8 chunks at random positions
            import random as _rnd
            n_chunks = _rnd.randint(2, min(8, max(2, len(wire_bytes) // 10)))
            positions = sorted(_rnd.sample(range(1, max(2, len(wire_bytes))),
                                           min(n_chunks - 1, max(1, len(wire_bytes) - 1))))
            positions = [0] + positions + [len(wire_bytes)]
            for i in range(len(positions) - 1):
                chunk = wire_bytes[positions[i]:positions[i+1]]
                if chunk:
                    tls.send(chunk)
                    time.sleep(_rnd.uniform(0.001, 0.01))  # 1-10ms between chunks

        elif conn_mode == "slow":
            # Send 1 byte at a time (cap at 200 bytes to avoid timeout)
            send_bytes = wire_bytes[:200]
            for b in send_bytes:
                tls.send(bytes([b]))
                time.sleep(0.001)  # 1ms per byte
            # Send remainder in one shot if any
            if len(wire_bytes) > 200:
                tls.send(wire_bytes[200:])

        elif conn_mode == "pipeline":
            # Send the request + a second malformed request back-to-back
            # This exercises HTTP pipelining/keep-alive parsing
            second_req = (
                b"GET /Discover HTTP/1.1\r\n"
                b"Host: localhost\r\n"
                b"Content-Length: 0\r\n"
                b"Connection: keep-alive\r\n"
                b"\r\n"
            )
            tls.send(wire_bytes + second_req)

        elif conn_mode == "halfclose":
            # Send only the headers portion (up to \r\n\r\n)
            hdr_end = wire_bytes.find(b"\r\n\r\n")
            if hdr_end >= 0:
                # Send headers + maybe first few body bytes
                send_up_to = hdr_end + 4 + min(10, len(wire_bytes) - hdr_end - 4)
                tls.send(wire_bytes[:send_up_to])
            else:
                # No header boundary found — send half the data
                tls.send(wire_bytes[:len(wire_bytes) // 2])

        elif conn_mode == "doublesend":
            # Send the same request twice immediately (re-entrancy test)
            tls.send(wire_bytes)
            tls.send(wire_bytes)

        else:
            # Unknown mode — fall back to normal
            tls.send(wire_bytes)

    def _recv_response(self, tls: ssl.SSLSocket) -> bytes:
        """Read HTTP response from TLS socket. Returns raw bytes.

        V15: select()-based non-blocking recv — respond instantly when data
        arrives instead of waiting for a fixed timeout. Uses 100ms hard
        deadline (AirDrop responds in <50ms over AWDL). This eliminates
        the 150ms+ dead time per exec from the old blocking recv.
        """
        buf = b""
        tls.setblocking(False)
        t0 = time.monotonic()
        deadline = t0 + self._recv_timeout
        while time.monotonic() < deadline:
            ready = select.select([tls], [], [], 0.005)  # 5ms poll
            if not ready[0]:
                # If we already have a complete response, stop waiting
                if buf and b"\r\n\r\n" in buf:
                    break
                continue
            try:
                c = tls.recv(65536)
                if not c:
                    break
                buf += c
                if b"\r\n\r\n" in buf:
                    hdr_end = buf.index(b"\r\n\r\n") + 4
                    hdr = buf[:hdr_end].decode("utf-8", errors="replace").lower()
                    cl_remaining = 0
                    for line in hdr.split("\r\n"):
                        if line.startswith("content-length:"):
                            try:
                                cl = int(line.split(":", 1)[1].strip())
                                cl_remaining = cl - (len(buf) - hdr_end)
                            except ValueError:
                                pass
                            break
                    if cl_remaining <= 0:
                        break
                    # Tighten deadline for remaining body
                    deadline = min(deadline, time.monotonic() + 0.05)
            except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                continue
            except (socket.error, ssl.SSLError):
                break
        # V20: Restore timeout for subsequent calls on this socket.
        # CRITICAL: setblocking(True) is equivalent to settimeout(None),
        # which removes the timeout entirely and makes send/recv block forever.
        # We must restore self.timeout so pooled/sequence connections don't hang.
        try:
            tls.settimeout(self.timeout)
        except Exception:
            pass
        return buf

    # ─── Response Parsing ────────────────────────────────────

    def _extract_status(self, resp: bytes) -> Optional[int]:
        try:
            first_line = resp.split(b"\r\n")[0]
            return int(first_line.split(b" ")[1])
        except Exception:
            return None

    def _extract_body(self, resp: bytes) -> Optional[bytes]:
        if b"\r\n\r\n" in resp:
            return resp[resp.index(b"\r\n\r\n") + 4:]
        return None

    def _extract_header(self, resp: bytes, name: bytes) -> Optional[bytes]:
        try:
            for line in resp.split(b"\r\n"):
                if line.lower().startswith(name + b":"):
                    return line.split(b":", 1)[1].strip()
        except Exception:
            pass
        return None

    def _classify(self, resp: bytes, elapsed_ms: float) -> FuzzResponse:
        try:
            from ..protocol.decoder import parse_http_response
            status, headers, body = parse_http_response(resp)
            outcome = Outcome.SERVER_ERROR if status >= 500 else Outcome.NORMAL
            return FuzzResponse(
                outcome=outcome, status=status,
                headers=headers, body=body,
                elapsed_ms=elapsed_ms,
            )
        except Exception as e:
            return FuzzResponse(
                outcome=Outcome.PARSE_ERROR,
                elapsed_ms=elapsed_ms,
                error_msg=str(e),
                body=resp,
            )

    # ─── Process Management ──────────────────────────────────

    def _find_sharingd(self) -> Optional[int]:
        try:
            out = subprocess.check_output(["pgrep", "-x", "sharingd"], text=True)
            return int(out.strip().split("\n")[0])
        except (subprocess.CalledProcessError, ValueError):
            return None

    def _check_sharingd_alive(self):
        """Update _sharingd_pid if process is gone."""
        if self._sharingd_pid is not None:
            try:
                os.kill(self._sharingd_pid, 0)
            except ProcessLookupError:
                self._sharingd_pid = None
            except PermissionError:
                pass  # exists

        if self._sharingd_pid is None:
            self._sharingd_pid = self._find_sharingd()

    def _kickstart_sharingd(self):
        """Force-restart sharingd via launchctl.

        V20: On macOS 26.x (Tahoe), `launchctl kickstart -kp` often kills
        sharingd without restarting it. We try kickstart first, and if
        sharingd doesn't come back, fall back to bootout + bootstrap which
        is more reliable.
        """
        uid = self._user_uid

        # Phase 1: Try kickstart -kp (quick, works ~60% of the time)
        for attempt in range(2):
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

        # Phase 2: Fallback — bootout + bootstrap (reliable on macOS 26.x)
        try:
            subprocess.run(
                ["launchctl", "bootout",
                 f"gui/{uid}/com.apple.sharingd"],
                capture_output=True, timeout=10,
            )
            time.sleep(2)
        except Exception:
            pass
        try:
            subprocess.run(
                ["launchctl", "bootstrap", f"gui/{uid}",
                 "/System/Library/LaunchAgents/com.apple.sharingd.plist"],
                capture_output=True, timeout=10,
            )
            time.sleep(5)
            self._sharingd_pid = self._find_sharingd()
            if self._sharingd_pid is not None:
                return
        except Exception:
            pass

        # Last resort: just wait and check
        time.sleep(5)
        self._sharingd_pid = self._find_sharingd()

    def _can_connect(self) -> bool:
        try:
            raw = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            raw.settimeout(3)
            raw.setsockopt(socket.SOL_SOCKET, 0x1104, 1)
            raw.connect((self.target, self.port, 0, self._scope_id))
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            tls = ctx.wrap_socket(raw, server_hostname=None)
            tls.close()
            return True
        except Exception:
            return False

    def _get_awdl_ip(self) -> Optional[str]:
        try:
            out = subprocess.check_output(["ifconfig", "awdl0"], text=True)
            for line in out.split("\n"):
                if "inet6 fe80" in line:
                    return line.strip().split()[1].split("%")[0]
        except Exception:
            return None
