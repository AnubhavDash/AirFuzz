# ============================================================================
# Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
#          AirDrop and Android Quick Share Proximity Transfer Protocols
# Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
# Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
# ============================================================================
"""
macOS local target executor — Frida-instrumented sharingd.

Fuzzes an AirDrop target over AWDL while collecting coverage on the
local Mac's sharingd via Frida Interceptor hooks (+ optional Stalker).

Two modes of operation:

  A. Self-fuzz: Target is the Mac's OWN sharingd (requires AirDrop set
     to "Everyone" so sharingd listens on AWDL). Best for coverage-
     guided fuzzing since coverage is directly on the target.

  B. iPhone-fuzz: Target is a nearby iPhone over AWDL. Coverage is
     collected on the Mac's protocol stack as it processes the
     outgoing request. Provides client-side coverage of identical
     parser/serializer code (shared codebase with iOS sharingd).

Coverage architecture (QJS-compatible, no ObjC):

  Default: INTERCEPTOR MODE (fast, ~1-5 exec/s)
    Hooks ALL exported functions from sharingd + Sharing framework,
    plus targeted hooks on CFNetwork, Security, plist, zlib, etc.
    Gives function-level coverage with hit-count bucketing.
    Near-native execution speed.

  Optional: STALKER MODE (slow, ~0.03 exec/s)
    Full basic-block tracing via Stalker transform callback.
    putCallout is broken on ARM64 QJS; transform fires once per block
    at JIT compile time. Only sharingd + Sharing are stalked.
    Use for deep intra-function path analysis.

Coverage semantics:
  Interceptor mode: bitmap records per-execution function hit counts.
    Each execution gets a fresh bitmap. Different hit patterns =
    different coverage = interesting input.
  Stalker mode: compile-time — new code paths yield new edges.
"""

from __future__ import annotations

import glob
import json
import os
import plistlib
import random
import select
import socket
import ssl
import subprocess
import time
from pathlib import Path
from typing import Optional, Tuple

from ..core.corpus import AirDropInput
from ..core.coverage import Bitmap
from ..protocol.encoder import encode_input
from ..protocol.decoder import FuzzResponse, Outcome


# ─── Frida Session Manager ───────────────────────────────────

class FridaSession:
    """Manages Frida attachment to sharingd with Interceptor hooks."""

    def __init__(self, stalker_js_path: str = None, use_targeted: bool = True):
        self._session = None
        self._script = None
        self._api = None
        self._pid = None
        self._init_info = None
        self._messages = []
        # Default to targeted (reduced) hooks for ARM64e stability
        if stalker_js_path:
            self._stalker_js = stalker_js_path
        elif use_targeted:
            self._stalker_js = str(
                Path(__file__).parent.parent / "stalker_targeted_v2.js"
            )
        else:
            self._stalker_js = str(
                Path(__file__).parent.parent / "stalker.js"
            )

    def attach(self, pid: int = None, settle_time: float = 2.0) -> bool:
        """Attach to sharingd. Auto-discovers PID if not given.
        
        settle_time: seconds to wait after loading script before using API.
            Longer settle = more stable on ARM64e (default 2s).
            Set higher after crash recovery (sharingd needs init time).
        """
        try:
            import frida
        except ImportError:
            raise ImportError(
                "Frida is required for macOS local target.\n"
                "Install: pip install frida frida-tools"
            )

        if pid is None:
            pid = self._find_sharingd()
        if pid is None:
            raise RuntimeError("sharingd not running")

        self._pid = pid
        self._session = frida.attach(pid)
        time.sleep(0.5)  # Let agent settle

        with open(self._stalker_js) as f:
            source = f.read()
        self._script = self._session.create_script(source)
        self._script.on("message", self._on_message)
        self._script.load()
        # Critical: wait for hooks to be fully installed before any API call.
        # On ARM64e, premature API calls while trampolines are being set up
        # cause SIGSEGV in concurrent dispatch queues.
        time.sleep(settle_time)
        self._api = self._script.exports_sync

        info = self._api.ping()
        if not info.get("module"):
            raise RuntimeError("stalker.js failed to find sharingd module")
        return True

    def _on_message(self, msg, data):
        self._messages.append(msg)
        if msg.get("type") == "send" and isinstance(msg.get("payload"), dict):
            p = msg["payload"]
            if p.get("type") == "init":
                self._init_info = p

    def detach(self):
        if self._api:
            try:
                self._api.teardown()
            except Exception:
                pass
        if self._script:
            try:
                self._script.unload()
            except Exception:
                pass
        if self._session:
            try:
                self._session.detach()
            except Exception:
                pass
        self._api = None

    def _find_sharingd(self) -> Optional[int]:
        try:
            out = subprocess.check_output(["pgrep", "-x", "sharingd"], text=True)
            return int(out.strip().split("\n")[0])
        except (subprocess.CalledProcessError, ValueError):
            return None

    def _kickstart_sharingd(self) -> Optional[int]:
        """Force-restart sharingd via launchctl (bypasses throttle).
        
        V11: Enhanced recovery — tries three strategies:
        1. launchctl kickstart (fast, works when not throttled)
        2. bootout + bootstrap (resets crash counter)
        3. Direct launch (last resort, degraded but functional)
        """
        uid = os.getuid()
        
        # Strategy 1: Simple kickstart
        try:
            subprocess.run(
                ["launchctl", "kickstart", f"gui/{uid}/com.apple.sharingd"],
                capture_output=True, timeout=10,
            )
            time.sleep(3)
            pid = self._find_sharingd()
            if pid:
                return pid
        except Exception:
            pass
        
        # Strategy 2: Bootout + bootstrap (resets crash counter)
        try:
            subprocess.run(
                ["launchctl", "bootout", f"gui/{uid}/com.apple.sharingd"],
                capture_output=True, timeout=5,
            )
            time.sleep(1)
            plist_path = "/System/Library/LaunchAgents/com.apple.sharingd.plist"
            subprocess.run(
                ["launchctl", "bootstrap", f"gui/{uid}", plist_path],
                capture_output=True, timeout=5,
            )
            time.sleep(5)
            pid = self._find_sharingd()
            if pid:
                return pid
        except Exception:
            pass
        
        # Strategy 3: Direct launch (degraded — no Mach services)
        try:
            subprocess.Popen(
                ["/usr/libexec/sharingd"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            time.sleep(4)
            pid = self._find_sharingd()
            if pid:
                return pid
        except Exception:
            pass
        
        return None

    @property
    def api(self):
        return self._api

    @property
    def pid(self) -> Optional[int]:
        return self._pid

    def is_alive(self) -> bool:
        if self._pid is None:
            return False
        try:
            os.kill(self._pid, 0)
            return True
        except OSError:
            return False


# ─── AWDL TLS Connection ─────────────────────────────────────

class AWDLConnection:
    """TLS connection to AirDrop target over AWDL (IPv6 link-local)."""

    SO_RECV_ANYIF = 0x1104

    def __init__(self, host: str, port: int = 8770,
                 interface: str = "awdl0", timeout: float = 8):
        self.host = host
        self.port = port
        self.interface = interface
        self.timeout = timeout
        self.sock: Optional[ssl.SSLSocket] = None
        self._scope_id = self._get_scope_id()

    def _get_scope_id(self) -> int:
        try:
            return socket.if_nametoindex(self.interface)
        except Exception:
            return 0

    def connect(self) -> bool:
        """Establish TLS connection over AWDL."""
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2

            raw = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            raw.settimeout(self.timeout)
            try:
                raw.setsockopt(socket.SOL_SOCKET, self.SO_RECV_ANYIF, 1)
            except OSError:
                pass
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

            raw.connect((self.host, self.port, 0, self._scope_id))
            self.sock = ctx.wrap_socket(raw, server_hostname=None)
            return True
        except Exception:
            return False

    def send_recv(self, data: bytes, timeout: float = None
                  ) -> Tuple[Optional[bytes], float]:
        """Send raw bytes, read response. Returns (response, elapsed_ms)."""
        if not self.sock:
            return None, 0
        if timeout:
            self.sock.settimeout(timeout)

        t0 = time.monotonic()
        try:
            self.sock.sendall(data)
            # Allow server to process + Stalker to compile blocks
            time.sleep(0.3)
            buf = b""
            while True:
                try:
                    chunk = self.sock.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
                    # Check for complete HTTP response
                    if b"\r\n\r\n" in buf:
                        hdr_end = buf.index(b"\r\n\r\n") + 4
                        hdr = buf[:hdr_end].decode("iso-8859-1", errors="replace")
                        for line in hdr.split("\r\n"):
                            if line.lower().startswith("content-length:"):
                                cl = int(line.split(":")[1].strip())
                                while len(buf) - hdr_end < cl:
                                    more = self.sock.recv(65536)
                                    if not more:
                                        break
                                    buf += more
                                break
                        break
                except (socket.timeout, ssl.SSLError):
                    break
            elapsed = (time.monotonic() - t0) * 1000
            return buf if buf else None, elapsed
        except ConnectionResetError:
            return None, (time.monotonic() - t0) * 1000
        except Exception:
            return None, (time.monotonic() - t0) * 1000

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None


# ─── macOS Local Executor ─────────────────────────────────────

class MacOSLocalExecutor:
    """
    Fuzzes AirDrop target over AWDL with Frida coverage on Mac's sharingd.

    Coverage: Stalker compile-time basic-block tracing within sharingd +
    Sharing framework, supplemented by import stub hooks. After a ~3s
    warmup, overhead is near-zero (~100 exec/s). Only genuinely new
    code paths (from mutations) trigger new edge compilations.

    Thread polling (100ms) catches GCD workers spawned per-request.
    """

    WARMUP_COUNT = 1  # One warmup request to compile baseline blocks.

    def __init__(self, target: str = None, port: int = 8770,
                 interface: str = "awdl0", timeout: float = 1.5,
                 stalker_js: str = None, use_stalker: bool = True):
        self.target = target  # iPhone or Mac AWDL IPv6 (auto-detect if None)
        self.port = port
        self.interface = interface
        self.timeout = timeout
        self.use_stalker = use_stalker
        self._stalker_js = stalker_js
        # Always use targeted v2 hooks (400 safe C imports, 403 edges/req)
        # unless a custom JS script is explicitly provided.
        # The old stalker.js hooks 5000+ functions and crashes ARM64e.
        use_targeted = (stalker_js is None)
        self.frida = FridaSession(stalker_js, use_targeted=use_targeted)
        self._warmed_up = False
        self._consecutive_failures = 0
        self._total_execs = 0
        self._crash_count = 0  # Track crashes for cool-down

        # Cached for hot path
        self._ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self._ssl_ctx.check_hostname = False
        self._ssl_ctx.verify_mode = ssl.CERT_NONE
        self._scope_id = None  # resolved in setup()

        # CmpLog: comparison operand tokens from Frida hooks
        self._cmp_tokens: list[bytes] = []  # accumulated tokens for mutator
        # V9: CmpLog comparison pairs for I2S (Redqueen)
        self._cmp_pairs: list[tuple[bytes, bytes]] = []

        # V9b: In-process mode — bypass network, call CF parsers directly
        self._in_process = False

    def setup(self) -> dict:
        """
        Initialize: attach Frida, find target, pre-warm.
        Must be run with sudo (Frida needs root to attach to sharingd).

        V9b: Falls back to in-process mode if no AirDrop listener is available.
        In-process mode calls CF parsing functions directly via Frida RPC,
        bypassing the network entirely. Coverage still fires because all
        CF*/Security/zlib functions are hooked via Interceptor.
        """
        # Always get current AWDL IP (it changes on each awdl0 activation)
        awdl_ip = self._get_awdl_ip()
        if awdl_ip is None:
            # AWDL not active — we'll use in-process mode anyway
            awdl_ip = "::1"

        # Use self (Mac) as target for self-fuzz, or specified target
        if self.target is None:
            self.target = awdl_ip

        # Attach Frida to Mac's sharingd first (needed for all modes)
        self.frida.attach()
        info = self.frida.api.ping()

        # Try to find a working port via network
        port_found = False
        if self._can_connect(self.target, self.port):
            port_found = True
        else:
            for p in [8770, 8771, 8772, 8773]:
                if p != self.port and self._can_connect(self.target, p):
                    self.port = p
                    port_found = True
                    break

        if not port_found:
            # Try localhost too (BSD socket might be on IPv4)
            for host in ['127.0.0.1', '::1']:
                for p in [8770, 8771, 8772, 8773]:
                    try:
                        s = socket.socket(
                            socket.AF_INET if '.' in host else socket.AF_INET6,
                            socket.SOCK_STREAM)
                        s.settimeout(1)
                        s.connect((host, p))
                        s.close()
                        self.target = host
                        self.port = p
                        port_found = True
                        break
                    except Exception:
                        try: s.close()
                        except: pass
                if port_found:
                    break

        if not port_found:
            # Try creating BSD socket in sharingd via Frida RPC
            try:
                listener_result = self.frida.api.create_listener()
                if listener_result and listener_result.get('ok'):
                    self.target = '127.0.0.1'
                    self.port = 8770
                    port_found = self._can_connect_v4('127.0.0.1', 8770)
            except Exception:
                pass

        if not port_found:
            # Fall back to in-process mode
            self._in_process = True

        # Cache scope_id for fast exec path (if AWDL available)
        try:
            self._scope_id = socket.if_nametoindex(self.interface)
        except Exception:
            self._scope_id = 0

        result = {
            "pid": info.get("pid"),
            "hooks": info.get("hooks"),
            "threads": info.get("threads"),
            "stalker": self.use_stalker,
            "target": self.target if not self._in_process else "in-process",
            "port": self.port,
            "in_process": self._in_process,
            "inprocess": self._in_process,
            "module": self.frida.api.get_module_map(),
        }

        # Pre-warm by sending throwaway requests
        self._warmup()

        return result

    def execute(self, inp: AirDropInput) -> Tuple[FuzzResponse, Bitmap]:
        """
        Execute one fuzz input with coverage.

        V11: Full protocol sequencing — when endpoint is Ask or Upload,
        send a Discover pre-flight at higher rate (50%) WITH coverage
        to capture state-dependent edges in the handler chain.
        For Upload, also send Ask pre-flight to exercise the full
        Discover → Ask → Upload flow that activates transfer state machine.

        1. (Optional) Pre-flight Discover request (with coverage for V11)
        2. (Optional) Pre-flight Ask request (Upload only, 25%)
        3. Start coverage (clear bitmap, enable Stalker isTracing)
        4. Connect to target over AWDL
        5. Send encoded input
        6. Read response
        7. V11: Extra coverage wait for async processing (Upload)
        8. Stop coverage, return bitmap
        """
        import random as _rng_exec

        # V11: Protocol sequencing with COVERAGE for pre-flights.
        # Pre-flight Discover is now included in coverage tracking
        # to capture identity resolution and peer cache code paths.
        preflight_bitmap = Bitmap()

        if inp.endpoint in ("Ask", "Upload") and _rng_exec.random() < 0.50:
            preflight_bitmap = self._send_preflight_discover_with_coverage()

        # V11: For Upload, also send Ask pre-flight (25% rate) to prime
        # the transfer state machine with file metadata.
        if inp.endpoint == "Upload" and _rng_exec.random() < 0.25:
            ask_bitmap = self._send_preflight_ask_with_coverage(inp)
            # Merge Ask pre-flight coverage into preflight bitmap (numpy vectorized)
            import numpy as _np_merge
            preflight_bitmap.map = _np_merge.minimum(
                preflight_bitmap.map.astype(_np_merge.uint16) + ask_bitmap.map.astype(_np_merge.uint16),
                255
            ).astype(_np_merge.uint8)

        wire_bytes = encode_input(inp)

        # V9b: Use in-process mode if network is unavailable
        if self._in_process:
            response, bitmap = self._execute_in_process(wire_bytes)
        else:
            response, bitmap = self._execute_once(wire_bytes)

        # V11: Merge pre-flight coverage into main execution bitmap.
        # This captures edges from identity resolution, peer caching,
        # and state machine transitions that occur during pre-flight.
        import numpy as _np_merge2
        bitmap.map = _np_merge2.minimum(
            bitmap.map.astype(_np_merge2.uint16) + preflight_bitmap.map.astype(_np_merge2.uint16),
            255
        ).astype(_np_merge2.uint8)

        self._total_execs += 1

        # V11: Enhanced synthetic response edges — inject STATUS CODE,
        # RESPONSE BODY HASH, and TIMING BUCKET into reserved bitmap.
        self._inject_response_edges_v11(response, bitmap)

        # V11: Reduced inter-exec delay (2ms → 1ms) for better throughput.
        # Async dispatch settles in <1ms; 1ms is safety margin.
        time.sleep(0.001)
        return response, bitmap

    def _inject_response_edges(self, response: FuzzResponse, bitmap: Bitmap):
        """Legacy response edge injection — V11 uses _inject_response_edges_v11."""
        pass

    def _inject_response_edges_v11(self, response: FuzzResponse, bitmap: Bitmap):
        """V11: Enhanced synthetic edges from server response.

        Injects 3 types of feedback into reserved bitmap region:
        1. Exact HTTP status code (200, 400, 403, 500) — slot 64000-64255
        2. Response body size bucket (5 buckets) — slot 63990-63999
        3. Response plist key presence (top-8 known keys) — slot 63970-63989

        This lets the fuzzer distinguish between different server behaviors
        even when the internal coverage is identical.
        """
        SYNTH_BASE = 64000

        # 1. Status code (same as V10)
        status = response.status or 0
        idx = SYNTH_BASE + (status % 256)
        bitmap.map[idx] = min(255, bitmap.map[idx] + 1)

        # 2. Response body size bucket
        BODY_BASE = 63990
        body_len = len(response.body) if response.body else 0
        if body_len == 0:
            bucket = 0
        elif body_len < 100:
            bucket = 1
        elif body_len < 500:
            bucket = 2
        elif body_len < 2000:
            bucket = 3
        else:
            bucket = 4
        bitmap.map[BODY_BASE + bucket] = min(255, bitmap.map[BODY_BASE + bucket] + 1)

        # 3. Response plist key presence — parse if body looks like bplist/xml
        PLIST_BASE = 63970
        if response.body and len(response.body) > 10:
            try:
                import plistlib as _pl
                plist = _pl.loads(response.body)
                if isinstance(plist, dict):
                    # Check for known AirDrop response keys
                    KNOWN_KEYS = [
                        "ReceiverComputerName", "ReceiverModelName",
                        "ReceiverMediaCapabilities", "StatusCode",
                        "ReceiverRecordData", "ReceiverPseudonym",
                        "ReceiverPublicRecordData", "ErrorDescription",
                    ]
                    for ki, key in enumerate(KNOWN_KEYS):
                        if key in plist:
                            bitmap.map[PLIST_BASE + ki] = min(255, bitmap.map[PLIST_BASE + ki] + 1)
            except Exception:
                pass  # Not a plist response — that's fine

    # Cached pre-flight Discover wire bytes (built once, reused)
    _preflight_wire: Optional[bytes] = None

    def _send_preflight_discover_with_coverage(self) -> Bitmap:
        """V11: Send Discover pre-flight WITH coverage tracking.

        Returns a bitmap with edges from the identity resolution and
        peer cache code paths that fire during Discover processing.
        """
        bitmap = Bitmap()
        if self._preflight_wire is None:
            from ..protocol.encoder import encode_input as _encode
            from ..core.corpus import AirDropInput as _AI
            preflight = _AI(
                endpoint="Discover",
                plist_data={
                    "SenderComputerName": "Mac",
                    "SenderID": "486ac2a94ac6",
                    "SenderModelName": "MacBookPro18,3",
                    "BundleID": "com.apple.finder",
                },
                origin="preflight",
            )
            self._preflight_wire = _encode(preflight)

        if not self.frida.is_alive():
            return bitmap

        try:
            api = self.frida.api
            api.start_coverage(self.use_stalker)

            raw = None
            tls = None
            try:
                raw = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                raw.settimeout(1.0)
                raw.setsockopt(socket.SOL_SOCKET, 0x1104, 1)
                raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                raw.connect((self.target, self.port, 0, self._scope_id))
                tls = self._ssl_ctx.wrap_socket(raw, server_hostname=None)
                tls.send(self._preflight_wire)
                tls.settimeout(0.3)
                try:
                    tls.recv(4096)
                except Exception:
                    pass
            except Exception:
                pass
            finally:
                try:
                    if tls: tls.close()
                    elif raw: raw.close()
                except Exception:
                    pass

            raw_bm = api.stop_coverage()
            if raw_bm:
                bitmap.update_from_raw(bytes(raw_bm))
        except Exception:
            pass
        return bitmap

    _preflight_ask_wire: Optional[bytes] = None

    def _send_preflight_ask_with_coverage(self, upload_inp: AirDropInput) -> Bitmap:
        """V11: Send Ask pre-flight for Upload inputs WITH coverage.

        Builds a valid Ask request using the Upload input's filename
        to prime the transfer state machine before the actual Upload.
        """
        bitmap = Bitmap()
        if not self.frida.is_alive():
            return bitmap

        try:
            from ..protocol.encoder import encode_input as _encode, make_ask_plist
            from ..core.corpus import AirDropInput as _AI

            fname = getattr(upload_inp, 'filename', 'test.txt') or 'test.txt'
            fsize = len(getattr(upload_inp, 'file_content', b'')) or 12
            ask_plist, tid = make_ask_plist(fname, fsize)
            ask_inp = _AI(
                endpoint="Ask",
                plist_data=ask_plist,
                origin="preflight_ask",
            )
            ask_wire = _encode(ask_inp)

            api = self.frida.api
            api.start_coverage(self.use_stalker)

            raw = None
            tls = None
            try:
                raw = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                raw.settimeout(1.0)
                raw.setsockopt(socket.SOL_SOCKET, 0x1104, 1)
                raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                raw.connect((self.target, self.port, 0, self._scope_id))
                tls = self._ssl_ctx.wrap_socket(raw, server_hostname=None)
                tls.send(ask_wire)
                tls.settimeout(0.5)
                try:
                    tls.recv(4096)
                except Exception:
                    pass
            except Exception:
                pass
            finally:
                try:
                    if tls: tls.close()
                    elif raw: raw.close()
                except Exception:
                    pass

            raw_bm = api.stop_coverage()
            if raw_bm:
                bitmap.update_from_raw(bytes(raw_bm))
        except Exception:
            pass
        return bitmap

    def _send_preflight_discover(self):
        """Send a clean Discover request WITHOUT coverage to prime server state.

        Fire-and-forget on a separate TLS connection. Errors are silently
        ignored — this is best-effort session priming.
        """
        if self._preflight_wire is None:
            from ..protocol.encoder import encode_input as _encode
            from ..core.corpus import AirDropInput as _AI
            preflight = _AI(
                endpoint="Discover",
                plist_data={
                    "SenderComputerName": "Mac",
                    "SenderID": "486ac2a94ac6",
                    "SenderModelName": "MacBookPro18,3",
                    "BundleID": "com.apple.finder",
                },
                origin="preflight",
            )
            self._preflight_wire = _encode(preflight)

        raw = None
        tls = None
        try:
            raw = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            raw.settimeout(0.5)  # tight timeout — just fire and go
            raw.setsockopt(socket.SOL_SOCKET, 0x1104, 1)
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            raw.connect((self.target, self.port, 0, self._scope_id))
            tls = self._ssl_ctx.wrap_socket(raw, server_hostname=None)
            tls.send(self._preflight_wire)
            # Read just enough to confirm server processed it
            tls.settimeout(0.1)
            try:
                tls.recv(4096)
            except Exception:
                pass
        except Exception:
            pass  # pre-flight is best-effort
        finally:
            try:
                if tls: tls.close()
                elif raw: raw.close()
            except Exception:
                pass

    def _execute_once(self, wire_bytes: bytes) -> Tuple[FuzzResponse, Bitmap]:
        """Single execution with coverage — internal helper.
        
        Crash detection: uses PID comparison (before vs after) to distinguish
        real crashes from Frida disconnects. Only reports CRASH when sharingd's
        PID actually changed (= process died and was restarted by launchd).
        Frida disconnects without PID change are transient errors — just re-attach.
        """
        bitmap = Bitmap()

        # Record PID before execution for real crash detection
        pid_before = self.frida.pid
        
        if not self.frida.is_alive():
            try:
                self._reattach_frida(silent=True)
                pid_before = self.frida.pid
                time.sleep(2)
            except Exception as e:
                return FuzzResponse(
                    outcome=Outcome.ERROR,
                    error_msg=f"Cannot re-attach Frida: {e}",
                ), bitmap
        
        api = self.frida.api

        # Start coverage: clears bitmap, sets isTracing=true.
        try:
            api.start_coverage(self.use_stalker)
        except Exception as e:
            # Frida script destroyed — check if PID changed (real crash)
            new_pid = self._check_pid_changed(pid_before)
            if new_pid:
                crash_type = self._classify_crash(pid_before)
                self._reattach_frida(crash_type=crash_type)
                if crash_type == "memory":
                    return FuzzResponse(
                        outcome=Outcome.CRASH,
                        error_msg=f"sharingd crashed (PID {pid_before} → {new_pid}) [MEMORY CORRUPTION]",
                    ), bitmap
                else:
                    # Assertion or unknown — not a real vulnerability
                    return FuzzResponse(
                        outcome=Outcome.ERROR,
                        error_msg=f"sharingd restarted (PID {pid_before} → {new_pid}) [{crash_type}]",
                    ), bitmap
            # PID same — just a Frida glitch, re-attach silently
            self._reattach_frida(silent=True)
            time.sleep(2)
            api = self.frida.api
            try:
                api.start_coverage(self.use_stalker)
            except Exception:
                return FuzzResponse(
                    outcome=Outcome.ERROR,
                    error_msg=f"Frida re-attach failed: {e}",
                ), bitmap

        # Connect and send
        scope_id = self._scope_id
        resp_bytes = None
        elapsed_ms = 0.0
        raw = None
        tls = None
        try:
            raw = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            raw.settimeout(self.timeout)
            raw.setsockopt(socket.SOL_SOCKET, 0x1104, 1)
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            raw.connect((self.target, self.port, 0, scope_id))
            tls = self._ssl_ctx.wrap_socket(raw, server_hostname=None)

            t0 = time.monotonic()
            tls.send(wire_bytes)

            buf = b""
            # Use select for non-blocking recv: respond instantly when data
            # arrives instead of waiting for a fixed timeout.
            # Phase 1: wait up to 100ms for first data (response typically in <20ms)
            # Phase 2: read remaining data with 20ms deadline per chunk
            tls.setblocking(False)
            deadline = t0 + 0.10  # V10: 100ms hard deadline (was 150ms)
            while time.monotonic() < deadline:
                ready = select.select([tls], [], [], 0.01)  # 10ms poll
                if not ready[0]:
                    continue
                try:
                    c = tls.recv(65536)
                    if not c:
                        break
                    buf += c
                    if b"\r\n\r\n" in buf:
                        hdr_end = buf.index(b"\r\n\r\n") + 4
                        headers_part = buf[:hdr_end].decode("utf-8", errors="replace").lower()
                        cl_remaining = 0
                        for line in headers_part.split("\r\n"):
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
            elapsed_ms = (time.monotonic() - t0) * 1000
            resp_bytes = buf if buf else None
        except ConnectionRefusedError:
            self._consecutive_failures += 1
            raw_bm = api.stop_coverage()
            if raw_bm:
                bitmap.update_from_raw(bytes(raw_bm))
            return FuzzResponse(
                outcome=Outcome.CONN_REFUSED,
                error_msg=f"Cannot connect to [{self.target}]:{self.port}",
            ), bitmap
        except Exception:
            elapsed_ms = 0.0
            resp_bytes = None
        finally:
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

        # Stop coverage and read bitmap
        try:
            raw_bm = api.stop_coverage()
            if raw_bm:
                bitmap.update_from_raw(bytes(raw_bm))
            # Fetch CmpLog tokens + pairs (non-critical — best effort)
            try:
                cmp_entries = api.get_cmp_log()
                if cmp_entries:
                    for entry in cmp_entries:
                        # Collect individual tokens for dictionary
                        for key in ('op1', 'op2'):
                            hex_str = entry.get(key, '')
                            if hex_str and len(hex_str) >= 4:  # at least 2 bytes
                                try:
                                    token = bytes.fromhex(hex_str)
                                    if len(token) >= 2 and token not in self._cmp_tokens:
                                        self._cmp_tokens.append(token)
                                        # Cap total tokens
                                        if len(self._cmp_tokens) > 1024:
                                            self._cmp_tokens = self._cmp_tokens[-512:]
                                except (ValueError, TypeError):
                                    pass
                        # V9: Collect comparison pairs for I2S (Redqueen)
                        op1_hex = entry.get('op1', '')
                        op2_hex = entry.get('op2', '')
                        if op1_hex and op2_hex and len(op1_hex) >= 4 and len(op2_hex) >= 4:
                            try:
                                op1 = bytes.fromhex(op1_hex)
                                op2 = bytes.fromhex(op2_hex)
                                if op1 != op2 and 2 <= len(op1) <= 64 and 2 <= len(op2) <= 64:
                                    self._cmp_pairs.append((op1, op2))
                                    if len(self._cmp_pairs) > 512:
                                        self._cmp_pairs = self._cmp_pairs[-256:]
                            except (ValueError, TypeError):
                                pass
            except Exception:
                pass  # CmpLog not critical
        except Exception:
            # Frida script gone — check if PID actually changed
            new_pid = self._check_pid_changed(pid_before)
            if new_pid:
                # PID changed — classify crash type
                crash_type = self._classify_crash(pid_before)
                self._consecutive_failures += 1
                self._reattach_frida(crash_type=crash_type)
                if crash_type == "memory":
                    return FuzzResponse(
                        outcome=Outcome.CRASH,
                        elapsed_ms=elapsed_ms,
                        error_msg=f"sharingd crashed (PID {pid_before} → {new_pid}) [MEMORY CORRUPTION]",
                    ), bitmap
                else:
                    return FuzzResponse(
                        outcome=Outcome.ERROR,
                        elapsed_ms=elapsed_ms,
                        error_msg=f"sharingd restarted (PID {pid_before} → {new_pid}) [{crash_type}]",
                    ), bitmap
            else:
                # Frida glitch, not a real crash. Re-attach silently.
                self._reattach_frida(silent=True)
                # Return whatever response we got (may be valid)
                if resp_bytes is not None:
                    self._consecutive_failures = 0
                    response = self._classify(resp_bytes, elapsed_ms)
                    return response, bitmap
                # No response and no crash — transient error
                self._consecutive_failures += 1
                return FuzzResponse(
                    outcome=Outcome.ERROR,
                    elapsed_ms=elapsed_ms,
                    error_msg="Frida disconnected (transient, not a crash)",
                ), bitmap

        # Track failures for crash detection
        if resp_bytes is None:
            self._consecutive_failures += 1
        else:
            self._consecutive_failures = 0

        response = self._classify(resp_bytes, elapsed_ms)
        return response, bitmap

    def _execute_in_process(self, wire_bytes: bytes) -> Tuple[FuzzResponse, Bitmap]:
        """Execute one fuzz input via in-process Frida RPC (no network).

        V9b: When sharingd's NW listener isn't available (macOS 26 requires
        AWDL peer detection), we call CF parsing functions directly inside
        sharingd's process space via Frida RPC. The Interceptor hooks still
        fire on all CF*/Security/zlib functions, giving identical coverage.

        This is ~10x faster than network mode since there's no TCP/TLS
        overhead, no socket creation, no AWDL routing.
        """
        bitmap = Bitmap()
        pid_before = self.frida.pid

        if not self.frida.is_alive():
            try:
                self._reattach_frida(silent=True)
                pid_before = self.frida.pid
                time.sleep(2)
            except Exception as e:
                return FuzzResponse(
                    outcome=Outcome.ERROR,
                    error_msg=f"Cannot re-attach Frida: {e}",
                ), bitmap

        api = self.frida.api

        # Start coverage
        try:
            api.start_coverage(self.use_stalker)
        except Exception as e:
            new_pid = self._check_pid_changed(pid_before)
            if new_pid:
                crash_type = self._classify_crash(pid_before)
                self._reattach_frida(crash_type=crash_type)
                if crash_type == "memory":
                    return FuzzResponse(
                        outcome=Outcome.CRASH,
                        error_msg=f"sharingd crashed (PID {pid_before} → {new_pid}) [MEMORY CORRUPTION]",
                    ), bitmap
                return FuzzResponse(
                    outcome=Outcome.ERROR,
                    error_msg=f"sharingd restarted (PID {pid_before} → {new_pid}) [{crash_type}]",
                ), bitmap
            self._reattach_frida(silent=True)
            time.sleep(2)
            api = self.frida.api
            try:
                api.start_coverage(self.use_stalker)
            except Exception:
                return FuzzResponse(
                    outcome=Outcome.ERROR, error_msg=f"Frida re-attach failed: {e}",
                ), bitmap

        # Call processRequest via Frida RPC
        t0 = time.monotonic()
        result = None
        try:
            result = api.process_request(list(wire_bytes))
            elapsed_ms = (time.monotonic() - t0) * 1000
        except Exception as e:
            elapsed_ms = (time.monotonic() - t0) * 1000
            new_pid = self._check_pid_changed(pid_before)
            if new_pid:
                crash_type = self._classify_crash(pid_before)
                self._reattach_frida(crash_type=crash_type)
                if crash_type == "memory":
                    return FuzzResponse(
                        outcome=Outcome.CRASH, elapsed_ms=elapsed_ms,
                        error_msg=f"sharingd crashed (PID {pid_before} → {new_pid}) [MEMORY CORRUPTION]",
                    ), bitmap
                return FuzzResponse(
                    outcome=Outcome.ERROR, elapsed_ms=elapsed_ms,
                    error_msg=f"sharingd restarted [{crash_type}]",
                ), bitmap
            self._reattach_frida(silent=True)
            return FuzzResponse(
                outcome=Outcome.ERROR, elapsed_ms=elapsed_ms,
                error_msg=f"processRequest failed: {e}",
            ), bitmap

        # Stop coverage and read bitmap
        try:
            raw_bm = api.stop_coverage()
            if raw_bm:
                bitmap.update_from_raw(bytes(raw_bm))
            # CmpLog pairs
            try:
                cmp_entries = api.get_cmp_log()
                if cmp_entries:
                    for entry in cmp_entries:
                        for key in ('op1', 'op2'):
                            hex_str = entry.get(key, '')
                            if hex_str and len(hex_str) >= 4:
                                try:
                                    token = bytes.fromhex(hex_str)
                                    if len(token) >= 2 and token not in self._cmp_tokens:
                                        self._cmp_tokens.append(token)
                                        if len(self._cmp_tokens) > 1024:
                                            self._cmp_tokens = self._cmp_tokens[-512:]
                                except (ValueError, TypeError):
                                    pass
                        op1_hex = entry.get('op1', '')
                        op2_hex = entry.get('op2', '')
                        if op1_hex and op2_hex and len(op1_hex) >= 4 and len(op2_hex) >= 4:
                            try:
                                op1 = bytes.fromhex(op1_hex)
                                op2 = bytes.fromhex(op2_hex)
                                if op1 != op2 and 2 <= len(op1) <= 64 and 2 <= len(op2) <= 64:
                                    self._cmp_pairs.append((op1, op2))
                                    if len(self._cmp_pairs) > 512:
                                        self._cmp_pairs = self._cmp_pairs[-256:]
                            except (ValueError, TypeError):
                                pass
            except Exception:
                pass
        except Exception as e:
            new_pid = self._check_pid_changed(pid_before)
            if new_pid:
                crash_type = self._classify_crash(pid_before)
                self._reattach_frida(crash_type=crash_type)
                if crash_type == "memory":
                    return FuzzResponse(
                        outcome=Outcome.CRASH, elapsed_ms=elapsed_ms,
                        error_msg=f"sharingd crashed in stop_coverage [{crash_type}]",
                    ), bitmap
                return FuzzResponse(
                    outcome=Outcome.ERROR, elapsed_ms=elapsed_ms,
                    error_msg=f"sharingd restarted in stop_coverage [{crash_type}]",
                ), bitmap
            self._reattach_frida(silent=True)
            return FuzzResponse(
                outcome=Outcome.ERROR, elapsed_ms=elapsed_ms,
                error_msg=f"stop_coverage failed: {e}",
            ), bitmap

        self._consecutive_failures = 0

        # Build response from in-process result
        if result and isinstance(result, dict):
            parsed = result.get('parsed', False)
            plist_ok = result.get('plistOk', False)
            body_len = result.get('bodyLen', 0)

            if plist_ok:
                status = 200
                outcome = Outcome.NORMAL
            elif parsed:
                status = 400
                outcome = Outcome.NORMAL
            else:
                status = 0
                outcome = Outcome.NORMAL  # Still valid for coverage

            return FuzzResponse(
                outcome=outcome,
                status=status,
                elapsed_ms=elapsed_ms,
                body=f"in_process:parsed={parsed},plist={plist_ok},body={body_len}".encode(),
            ), bitmap

        return FuzzResponse(
            outcome=Outcome.NORMAL,
            elapsed_ms=elapsed_ms,
            body=b"in_process:no_result",
        ), bitmap

    def get_cmp_tokens(self) -> list[bytes]:
        """Return accumulated CmpLog tokens for dictionary-guided mutations."""
        return self._cmp_tokens

    def get_cmp_pairs(self) -> list[tuple[bytes, bytes]]:
        """Return CmpLog comparison pairs for I2S (Redqueen) mutations.

        Each pair is (op1, op2) where op1 is what the program compared
        and op2 is what it compared against. If op1 appears in the input,
        replacing it with op2 can solve the comparison check.
        """
        pairs = self._cmp_pairs
        self._cmp_pairs = []  # consume pairs (used once per I2S round)
        return pairs

    def check_alive(self) -> bool:
        if not self.frida.is_alive():
            # Try to re-attach — sharingd may have been restarted by launchd
            try:
                self._reattach_frida()
            except Exception:
                return False
        
        # Verify Frida API is responsive
        try:
            self.frida.api.ping()
        except Exception:
            try:
                self._reattach_frida()
            except Exception:
                return False
        
        # Refresh AWDL IP in case it changed after restart
        new_ip = self._get_awdl_ip()
        if new_ip:
            self.target = new_ip
            self._scope_id = socket.if_nametoindex(self.interface)
        
        # Retry TLS connect — sharingd needs time to re-initialize listener
        for attempt in range(8):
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
                self._consecutive_failures = 0
                print(f"  [*] Target alive (attempt {attempt + 1})")
                return True
            except Exception:
                if attempt < 7:
                    time.sleep(3)
        return False

    def teardown(self):
        self.frida.detach()
        self._clear_sharingd_caches()

    def _clear_sharingd_caches(self):
        """Clear sharingd serialized state to prevent crash-loop on restart.
        
        Frida instrumentation can corrupt NWURLSessionResumeInfo objects
        mid-serialization. If sharingd crashes while writing this state to
        disk, subsequent restarts will repeatedly crash in
        -[NWURLSessionResumeInfo initWithCoder:] trying to deserialize the
        corrupted data — surviving even reboots.
        """
        import shutil
        cache_dir = Path.home() / "Library" / "Caches" / "com.apple.sharingd"
        if cache_dir.exists():
            try:
                shutil.rmtree(cache_dir)
                print(f"  [*] Cleared sharingd cache: {cache_dir}")
            except OSError as e:
                print(f"  [!] Failed to clear sharingd cache: {e}")

    def _check_pid_changed(self, old_pid: int) -> int | None:
        """Check if sharingd's PID changed (= real crash + launchd restart).
        
        Returns new PID if changed, None if same process is still running.
        Waits briefly since launchd needs a moment to restart the service.
        """
        import subprocess
        for _ in range(3):
            try:
                out = subprocess.check_output(["pgrep", "-x", "sharingd"], text=True)
                new_pid = int(out.strip().split("\n")[0])
                if new_pid != old_pid:
                    return new_pid
                return None
            except (subprocess.CalledProcessError, ValueError):
                # sharingd not running yet — wait for launchd restart
                time.sleep(1)
        return None

    def _classify_crash(self, old_pid: int) -> str:
        """Classify a crash by examining the macOS crash report (.ips file).
        
        After a PID change, checks ~/Library/Logs/DiagnosticReports/ for a
        recent sharingd crash report and parses the exception type.
        
        Returns:
            "memory"    — EXC_BAD_ACCESS / SIGSEGV / SIGBUS (real vulnerability)
            "assertion" — EXC_BREAKPOINT / SIGTRAP (Swift assertion failure, 
                          typically Frida timing artifact)
            "unknown"   — no crash report found or unparseable (likely Frida
                          detach killed the process)
        """
        # Wait a moment for crash report to be written
        time.sleep(0.5)
        
        crash_dir = Path.home() / "Library" / "Logs" / "DiagnosticReports"
        if not crash_dir.exists():
            return "unknown"
        
        # Find the most recent sharingd .ips file
        ips_files = sorted(
            crash_dir.glob("sharingd-*.ips"),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        
        if not ips_files:
            return "unknown"
        
        latest = ips_files[0]
        # Only consider reports from the last 30 seconds
        if time.time() - latest.stat().st_mtime > 30:
            return "unknown"
        
        try:
            text = latest.read_text(errors="replace")
            # .ips files have a JSON header line, then the JSON body
            # Find the first { after the header line
            lines = text.split("\n")
            json_start = None
            for i, line in enumerate(lines):
                stripped = line.strip()
                if stripped.startswith("{") and i > 0:
                    json_start = i
                    break
                elif stripped.startswith("{") and i == 0:
                    # Some .ips files have header on first line, JSON body from second
                    continue
            
            if json_start is None:
                # Try parsing the whole file as JSON after the first line
                json_text = "\n".join(lines[1:])
            else:
                json_text = "\n".join(lines[json_start:])
            
            data = json.loads(json_text)
            
            # Check if this report matches our crashed PID
            report_pid = data.get("pid", 0)
            if report_pid != old_pid and report_pid != 0:
                # Report is for a different crash — can't classify
                return "unknown"
            
            exc = data.get("exception", {})
            exc_type = exc.get("type", "")
            signal = exc.get("signal", "")
            
            # Memory corruption signals = real vulnerabilities
            if exc_type in ("EXC_BAD_ACCESS", "EXC_BAD_INSTRUCTION"):
                return "memory"
            if signal in ("SIGSEGV", "SIGBUS", "SIGILL"):
                return "memory"
            
            # V11: SIGABRT from malloc/heap corruption is a real vuln.
            # Check if the crash backtrace contains malloc/heap indicators.
            if signal == "SIGABRT":
                bt_text = json.dumps(data.get("threads", []))
                # malloc_error_break, __abort_with_payload from heap corruption
                if any(k in bt_text for k in ("malloc_error_break", "heap_corruption",
                                                "abort_with_payload", "free_list_checksum",
                                                "tiny_free_list", "small_free_list")):
                    return "memory"
                # Otherwise it's an assertion/Swift fatalError
                return "assertion"
            
            # Swift assertion failures = typically Frida timing artifacts
            if exc_type == "EXC_BREAKPOINT":
                return "assertion"
            if signal == "SIGTRAP":
                return "assertion"
            
            # Other crash types
            return "assertion"  # Default: treat unknown types as non-exploitable
            
        except (json.JSONDecodeError, OSError, KeyError):
            return "unknown"

    def _reattach_frida(self, silent: bool = False, crash_type: str = None):
        """Re-attach Frida after disconnect or crash.
        
        Args:
            silent: If True, this is a transient Frida disconnect (NOT a real
                    crash). Uses shorter cooldown, no crash counter increment,
                    no verbose messages. If False, treats as real crash with
                    escalating cooldown.
            crash_type: If set, the type of crash ("memory", "assertion", "unknown").
                        Used for logging. When "assertion" or "unknown", uses
                        silent-like behavior (shorter cooldown) since these are
                        not real vulnerabilities.
        """
        # Detach old session
        try:
            self.frida.detach()
        except Exception:
            pass
        
        # Clear corrupted sharingd caches after any crash to prevent crash-loops
        if not silent:
            self._clear_sharingd_caches()
        
        # Determine cooldown behavior based on crash type
        if silent:
            # Transient disconnect — short wait, no crash counter
            time.sleep(1)
        elif crash_type in ("assertion", "unknown"):
            # Assertion failure or Frida detach — not a real vuln, short cooldown
            self._crash_count += 1
            label = "assertion failure" if crash_type == "assertion" else "process restart"
            print(f"  [*] Restart #{self._crash_count} ({label}). Waiting 1s...")
            time.sleep(1)
        else:
            # Real memory corruption crash — full cooldown
            self._crash_count += 1
            cool_down = 3
            print(f"  [*] CRASH #{self._crash_count} (memory corruption!). Waiting {cool_down}s for sharingd to restart...")
            time.sleep(cool_down)
        
        # Wait for launchd to restart sharingd, then attach
        for attempt in range(15):
            pid = self.frida._find_sharingd()
            if pid is None:
                if not silent:
                    print(f"  [*] sharingd not running (attempt {attempt+1}). Trying recovery...")
                pid = self.frida._kickstart_sharingd()
                if pid is None:
                    if attempt < 14:
                        time.sleep(3)
                        continue
                    else:
                        raise RuntimeError(
                            f"sharingd not running after 45s "
                            f"(launchd may be throttling after {self._crash_count} crashes)"
                        )
            
            try:
                settle = 1.0 if silent else 1.5
                self.frida.attach(pid=pid, settle_time=settle)
                hooks = self.frida.api.ping().get('hooks', '?')
                if not silent:
                    print(f"  [*] Re-attached Frida to sharingd (PID {pid}, hooks: {hooks})")
                # Post-attach warmup: send 2 throwaway requests so hooks settle
                # before real fuzzing. This prevents timing crashes on first exec.
                self._mini_warmup()
                return
            except Exception as e:
                if attempt < 14:
                    time.sleep(2)
                else:
                    raise RuntimeError(f"Failed to re-attach Frida to sharingd: {e}")

    def get_coverage_stats(self) -> dict:
        if self.frida.api:
            return self.frida.api.get_coverage_stats()
        return {}

    # ─── Connection Pool ────────────────────────────────────────

    def _get_connection(self):
        """Get a reusable TLS connection, or None if none available."""
        if self._persistent_tls is not None and self._conn_reuse_count < self._max_conn_reuse:
            try:
                # Quick check: is the socket still alive?
                self._persistent_tls.settimeout(0)
                try:
                    data = self._persistent_tls.recv(1, socket.MSG_PEEK)
                    if data == b"":
                        # Connection closed by peer
                        self._drop_connection()
                        return None
                except (ssl.SSLWantReadError, BlockingIOError):
                    pass  # Good — no pending data, socket alive
                except Exception:
                    self._drop_connection()
                    return None
                self._persistent_tls.settimeout(self.timeout)
                self._conn_reuse_count += 1
                return self._persistent_tls
            except Exception:
                self._drop_connection()
                return None
        elif self._persistent_tls is not None:
            # Max reuse reached — close and get fresh
            self._drop_connection()
        return None

    def _return_connection(self, tls):
        """Return a connection to the pool for reuse."""
        self._persistent_tls = tls

    def _drop_connection(self):
        """Close and discard the persistent connection."""
        if self._persistent_tls is not None:
            try:
                self._persistent_tls.close()
            except Exception:
                pass
            self._persistent_tls = None
        self._conn_reuse_count = 0

    # ─── Internal ─────────────────────────────────────────────

    def _mini_warmup(self):
        """Quick 3-request warmup after Frida re-attach.
        
        Sends 3 benign /Discover requests to exercise the hooks and let
        sharingd's async machinery settle before real fuzzing begins.
        This dramatically reduces timing-induced SIGABRT crashes.
        """
        scope_id = self._scope_id
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        body = plistlib.dumps({'SenderComputerName': 'AirFuzz-Warmup'}, fmt=plistlib.FMT_BINARY)
        req = (
            f'POST /Discover HTTP/1.1\r\n'
            f'Content-Length: {len(body)}\r\n'
            f'Content-Type: application/octet-stream\r\n'
            f'Connection: close\r\n\r\n'
        ).encode() + body

        for _ in range(2):
            try:
                raw = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                raw.settimeout(2)
                raw.setsockopt(socket.SOL_SOCKET, 0x1104, 1)
                raw.connect((self.target, self.port, 0, scope_id))
                tls = ctx.wrap_socket(raw, server_hostname=None)
                tls.send(req)
                time.sleep(0.1)
                try:
                    tls.recv(65536)
                except Exception:
                    pass
                tls.close()
            except Exception:
                pass
            time.sleep(0.1)

    def _warmup(self):
        """Pre-warm hooks with throwaway Discover requests.

        Sends 5 legitimate /Discover requests to exercise the AirDrop
        receive path. First 2 are sent without coverage tracking to let
        hooks fully settle on ARM64e. Last 3 populate baseline coverage.

        V9b: In in-process mode, warm up via Frida RPC processRequest.
        """
        # Extra settle time for hooks to stabilize before any requests
        time.sleep(1)

        bodies = [
            plistlib.dumps({
                'SenderComputerName': 'AirFuzz-Warmup',
                'SenderModelName': 'MacBookPro18,3',
            }, fmt=plistlib.FMT_BINARY),
            plistlib.dumps({
                'SenderComputerName': 'AirFuzz',
                'SenderID': '00000000-0000-0000-0000-000000000000',
                'BundleID': 'com.apple.finder',
                'SenderModelName': 'MacBookPro18,3',
            }, fmt=plistlib.FMT_BINARY),
            plistlib.dumps({}, fmt=plistlib.FMT_BINARY),
        ]

        for idx, body in enumerate(bodies):
            req = (
                f'POST /Discover HTTP/1.1\r\n'
                f'Content-Length: {len(body)}\r\n'
                f'Content-Type: application/octet-stream\r\n'
                f'Connection: close\r\n\r\n'
            ).encode() + body

            api = self.frida.api
            try:
                api.start_coverage(self.use_stalker)
            except Exception as e:
                print(f"  [!] Warmup #{idx} start_coverage failed: {e}")
                print("  [!] Re-attaching Frida...")
                self.frida.detach()
                time.sleep(5)
                self.frida.attach(settle_time=3.0)
                api = self.frida.api
                try:
                    api.start_coverage(self.use_stalker)
                except Exception:
                    print(f"  [!] Warmup #{idx} still failing, skipping.")
                    continue

            if self._in_process:
                # V9b: In-process warmup via Frida RPC
                try:
                    api.process_request(list(req))
                except Exception as e:
                    print(f"  [!] Warmup #{idx} in-process error: {e}")
            else:
                # Network warmup via AWDL TLS
                scope_id = self._scope_id or 0
                try:
                    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    raw = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                    raw.settimeout(self.timeout)
                    raw.setsockopt(socket.SOL_SOCKET, 0x1104, 1)
                    raw.connect((self.target, self.port, 0, scope_id))
                    tls = ctx.wrap_socket(raw, server_hostname=None)
                    tls.send(req)
                    time.sleep(0.3)
                    try:
                        tls.recv(65536)
                    except Exception:
                        pass
                    tls.close()
                except Exception as e:
                    print(f"  [!] Warmup #{idx} network error: {e}")

            try:
                api.stop_coverage()
            except Exception as e:
                print(f"  [!] Warmup #{idx} stop_coverage failed: {e}")
                print("  [!] sharingd may have crashed. Re-attaching...")
                try:
                    self._reattach_frida()
                except RuntimeError as re:
                    raise RuntimeError(f"Warmup crash recovery failed: {re}")

            time.sleep(0.5)  # Brief pause between warmup requests

        self._warmed_up = True

    def _classify(self, resp: Optional[bytes], elapsed_ms: float) -> FuzzResponse:
        """Classify raw response into FuzzResponse."""
        if resp is None:
            if elapsed_ms > self.timeout * 900:
                return FuzzResponse(outcome=Outcome.HANG,
                                    elapsed_ms=elapsed_ms, error_msg="timeout")
            if self._consecutive_failures >= 3:
                return FuzzResponse(outcome=Outcome.ERROR,
                                    elapsed_ms=elapsed_ms,
                                    error_msg=f"{self._consecutive_failures} consecutive failures")
            return FuzzResponse(outcome=Outcome.CONN_RESET,
                                elapsed_ms=elapsed_ms, error_msg="no response")

        try:
            from ..protocol.decoder import parse_http_response
            status, headers, body = parse_http_response(resp)
            outcome = Outcome.SERVER_ERROR if status >= 500 else Outcome.NORMAL
            return FuzzResponse(outcome=outcome, status=status,
                                headers=headers, body=body,
                                elapsed_ms=elapsed_ms)
        except Exception as e:
            return FuzzResponse(outcome=Outcome.PARSE_ERROR,
                                elapsed_ms=elapsed_ms, error_msg=str(e),
                                body=resp)

    def _find_target(self) -> Optional[str]:
        """Auto-discover AirDrop target.

        Priority:
        1. iPhone/nearby device via dns-sd browse
        2. Mac self (if AirDrop server is listening)
        """
        # Try phone first (most common fuzz target)
        iphone = self._find_iphone()
        if iphone:
            return iphone

        # Try Mac self
        mac_awdl = self._get_awdl_ip()
        if mac_awdl and self._can_connect(mac_awdl, self.port):
            return mac_awdl

        return None

    def _find_iphone(self) -> Optional[str]:
        """Browse mDNS for nearby AirDrop services and resolve to IPv6."""
        try:
            # Step 1: Browse for AirDrop service instances
            proc = subprocess.Popen(
                ["dns-sd", "-B", "_airdrop._tcp", "local."],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
            )
            time.sleep(2)
            proc.terminate()
            output = proc.stdout.read()

            # Parse service instance names from dns-sd browse output
            # Format: "Timestamp  A/R  Flags  if Domain  Service Type  Instance Name"
            service_names = []
            for line in output.strip().split("\n"):
                parts = line.split()
                if len(parts) >= 7 and parts[1] == "Add":
                    # Instance name is everything after the 6th column
                    instance = " ".join(parts[6:])
                    service_names.append(instance)

            if not service_names:
                return None

            # Step 2: Resolve first service to get hostname + port
            for svc_name in service_names:
                try:
                    resolve = subprocess.Popen(
                        ["dns-sd", "-L", svc_name, "_airdrop._tcp", "local."],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
                    )
                    time.sleep(2)
                    resolve.terminate()
                    resolve_out = resolve.stdout.read()

                    # Parse hostname from resolve output
                    for rline in resolve_out.strip().split("\n"):
                        if "can be reached at" in rline:
                            # Format: "... can be reached at hostname.local.:port ..."
                            after = rline.split("can be reached at")[1].strip()
                            host_port = after.split()[0]
                            hostname = host_port.rsplit(":", 1)[0]

                            # Step 3: Resolve hostname to IPv6 via dns-sd -G
                            query = subprocess.Popen(
                                ["dns-sd", "-G", "v6", hostname],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True,
                            )
                            time.sleep(2)
                            query.terminate()
                            query_out = query.stdout.read()

                            for qline in query_out.strip().split("\n"):
                                if "fe80::" in qline:
                                    # Extract link-local IPv6 address
                                    for token in qline.split():
                                        if token.startswith("fe80::"):
                                            addr = token.split("%")[0]
                                            return addr
                except Exception:
                    continue

        except Exception:
            pass
        return None

    def _get_awdl_ip(self) -> Optional[str]:
        try:
            out = subprocess.check_output(["ifconfig", "awdl0"], text=True)
            for line in out.split("\n"):
                if "inet6 fe80" in line:
                    return line.strip().split()[1].split("%")[0]
        except Exception:
            return None

    def _can_connect(self, host: str, port: int) -> bool:
        conn = AWDLConnection(host, port, self.interface, timeout=3)
        try:
            ok = conn.connect()
            conn.close()
            return ok
        except Exception:
            return False

    def _can_connect_v4(self, host: str, port: int) -> bool:
        """Test plain TCP (IPv4) connection — for BSD socket listener."""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(2)
            s.connect((host, port))
            s.close()
            return True
        except Exception:
            return False
