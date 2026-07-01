# ============================================================================
# Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
#          AirDrop and Android Quick Share Proximity Transfer Protocols
# Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
# Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
# ============================================================================
"""
In-process executor — calls sharingd handlers directly via Frida ObjC.

This is the fastest execution mode for AirFuzz. Instead of:
  Python → TLS handshake → HTTP send → sharingd recv → parse → handle → respond → TLS read

We do:
  Python → Frida RPC → ObjC method call → handler executes → return

This bypasses:
  - TLS handshake (~50ms per connection)
  - TCP socket setup
  - HTTP request/response framing
  - recv timeout waiting (~100-500ms)
  - AWDL network latency

Coverage is still collected via C-only Interceptor hooks (same as local mode).

Hybrid approach: Use in-process for Discover/Ask (fast path), fall back to
network for Upload (which requires streaming CFReadStream).

Expected speedup: 3-5/s → 30-100/s for Discover/Ask inputs.
"""

from __future__ import annotations

import base64
import os
import plistlib
import socket
import ssl
import subprocess
import time
from pathlib import Path
from typing import Optional, Tuple

from ..core.corpus import AirDropInput
from ..core.coverage import Bitmap
from ..protocol.encoder import encode_input, encode_plist, build_cpio, dvzip_compress
from ..protocol.decoder import FuzzResponse, Outcome


class InProcessExecutor:
    """
    Hybrid executor: in-process injection for Discover/Ask,
    network fallback for Upload.

    Uses inprocess_injector.js which provides both coverage hooks
    AND ObjC-based handler injection.
    """

    def __init__(self, target: str = None, port: int = 8770,
                 interface: str = "awdl0", timeout: float = 3,
                 use_stalker: bool = True):
        self.target = target
        self.port = port
        self.interface = interface
        self.timeout = timeout
        self.use_stalker = use_stalker

        # Frida session (uses inprocess_injector.js)
        self._session = None
        self._script = None
        self._api = None
        self._pid = None
        self._messages = []

        # Stats
        self._total_execs = 0
        self._inprocess_execs = 0
        self._network_execs = 0
        self._crash_count = 0
        self._consecutive_failures = 0
        self._inprocess_available = False

        # Cached for network fallback
        self._ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self._ssl_ctx.check_hostname = False
        self._ssl_ctx.verify_mode = ssl.CERT_NONE
        self._scope_id = None

        # Path to injector script
        self._js_path = str(Path(__file__).parent.parent / "inprocess_injector.js")

    def setup(self) -> dict:
        """Initialize: attach Frida, find target, bootstrap connection."""
        import frida

        # Get AWDL IP
        awdl_ip = self._get_awdl_ip()
        if awdl_ip is None:
            raise RuntimeError(
                "AWDL interface not active. Enable AirDrop in System Settings."
            )

        if self.target is None:
            self.target = awdl_ip

        self._scope_id = socket.if_nametoindex(self.interface)

        # Attach Frida with inprocess_injector.js
        pid = self._find_sharingd()
        if pid is None:
            raise RuntimeError("sharingd not running")

        self._pid = pid
        self._session = frida.attach(pid)
        time.sleep(0.5)

        with open(self._js_path) as f:
            source = f.read()

        self._script = self._session.create_script(source)
        self._script.on("message", self._on_message)
        self._script.load()
        time.sleep(2.0)  # Let hooks settle on ARM64e
        self._api = self._script.exports_sync

        info = self._api.ping()
        if not info.get("module"):
            raise RuntimeError("Failed to find sharingd module")

        self._inprocess_available = info.get("inprocessAvailable", False)

        result = {
            "pid": info.get("pid"),
            "hooks": info.get("hooks"),
            "threads": info.get("threads"),
            "stalker": False,
            "target": self.target,
            "port": self.port,
            "module": self._api.get_module_map(),
            "inprocess": self._inprocess_available,
        }

        # Warmup: send network requests to create SDAirDropConnection instances
        self._warmup()

        # Bootstrap: ensure we have a connection object for in-process calls
        if self._inprocess_available:
            status = self._api.ensure_connection()
            if status.get("hasConnection"):
                print("  [*] In-process injection ready (ObjC connection found)")
            else:
                print("  [*] In-process needs bootstrapping...")
                self._bootstrap_connection()
                status = self._api.ensure_connection()
                if status.get("hasConnection"):
                    print("  [*] In-process injection bootstrapped successfully")
                else:
                    print("  [!] In-process unavailable — falling back to network only")
                    self._inprocess_available = False
        else:
            print("  [!] ObjC bridge not available — using network mode")

        return result

    def execute(self, inp: AirDropInput) -> Tuple[FuzzResponse, Bitmap]:
        """Execute one fuzz input. Routes to in-process or network path."""
        self._total_execs += 1
        bitmap = Bitmap()

        # Route based on endpoint and availability
        if (self._inprocess_available and
                inp.endpoint in ("Discover", "Ask") and
                inp.raw_bytes is None):
            # Fast path: in-process injection
            response, bitmap = self._execute_inprocess(inp)
            self._inprocess_execs += 1
        else:
            # Network path: Upload, raw bytes, or fallback
            response, bitmap = self._execute_network(inp)
            self._network_execs += 1

        time.sleep(0.005)  # 5ms minimal settle
        return response, bitmap

    def _execute_inprocess(self, inp: AirDropInput) -> Tuple[FuzzResponse, Bitmap]:
        """Execute via in-process handler injection (Discover/Ask only)."""
        bitmap = Bitmap()
        pid_before = self._pid

        if not self._is_alive():
            try:
                self._reattach()
                pid_before = self._pid
                time.sleep(1)
            except Exception as e:
                return FuzzResponse(
                    outcome=Outcome.ERROR,
                    error_msg=f"Cannot re-attach: {e}",
                ), bitmap

        api = self._api

        # Start coverage
        try:
            api.start_coverage(False)
        except Exception as e:
            new_pid = self._check_pid_changed(pid_before)
            if new_pid:
                self._reattach()
                return FuzzResponse(
                    outcome=Outcome.ERROR,
                    error_msg=f"sharingd restarted (PID {pid_before} → {new_pid})",
                ), bitmap
            self._reattach(silent=True)
            api = self._api
            try:
                api.start_coverage(False)
            except Exception:
                return FuzzResponse(
                    outcome=Outcome.ERROR,
                    error_msg=f"Frida re-attach failed",
                ), bitmap

        # Encode body as list of byte values for Frida RPC transport
        t0 = time.monotonic()
        try:
            if inp.endpoint == "Discover":
                body = encode_plist(inp.plist_data)
                body_arr = list(body)
                result = api.inject_discover(body_arr)
            elif inp.endpoint == "Ask":
                body = encode_plist(inp.plist_data)
                body_arr = list(body)
                result = api.inject_ask(body_arr)
            else:
                # Shouldn't reach here, but handle gracefully
                result = {"ok": False, "error": "unsupported_endpoint"}

            elapsed_ms = (time.monotonic() - t0) * 1000
        except Exception as e:
            elapsed_ms = (time.monotonic() - t0) * 1000
            # Check for crash
            new_pid = self._check_pid_changed(pid_before)
            if new_pid:
                crash_type = self._classify_crash(pid_before)
                self._reattach()
                if crash_type == "memory":
                    return FuzzResponse(
                        outcome=Outcome.CRASH,
                        elapsed_ms=elapsed_ms,
                        error_msg=f"CRASH in {inp.endpoint} handler (PID {pid_before} → {new_pid}) [MEMORY]",
                    ), bitmap
                return FuzzResponse(
                    outcome=Outcome.ERROR,
                    elapsed_ms=elapsed_ms,
                    error_msg=f"sharingd restarted during {inp.endpoint} [{crash_type}]",
                ), bitmap
            self._reattach(silent=True)
            return FuzzResponse(
                outcome=Outcome.ERROR,
                elapsed_ms=elapsed_ms,
                error_msg=f"Injection failed: {e}",
            ), bitmap

        # Stop coverage
        try:
            raw_bm = api.stop_coverage()
            if raw_bm:
                bitmap.update_from_raw(bytes(raw_bm))
        except Exception:
            new_pid = self._check_pid_changed(pid_before)
            if new_pid:
                crash_type = self._classify_crash(pid_before)
                self._reattach()
                if crash_type == "memory":
                    return FuzzResponse(
                        outcome=Outcome.CRASH,
                        elapsed_ms=elapsed_ms,
                        error_msg=f"CRASH after {inp.endpoint} (PID {pid_before} → {new_pid}) [MEMORY]",
                    ), bitmap
                return FuzzResponse(
                    outcome=Outcome.ERROR,
                    elapsed_ms=elapsed_ms,
                    error_msg=f"sharingd restarted after {inp.endpoint} [{crash_type}]",
                ), bitmap
            self._reattach(silent=True)

        # Classify result
        if result.get("ok"):
            self._consecutive_failures = 0
            return FuzzResponse(
                outcome=Outcome.NORMAL,
                elapsed_ms=elapsed_ms,
                status=200,
            ), bitmap
        else:
            error = result.get("error", "unknown")
            if error == "no_connection":
                # Connection object lost — try to re-bootstrap
                self._bootstrap_connection()
                status = self._api.ensure_connection()
                if not status.get("hasConnection"):
                    self._inprocess_available = False
                    print("\n  [!] In-process connection lost — switching to network mode")
            self._consecutive_failures += 1
            return FuzzResponse(
                outcome=Outcome.ERROR,
                elapsed_ms=elapsed_ms,
                error_msg=f"inject_{inp.endpoint}: {error}",
            ), bitmap

    def _execute_network(self, inp: AirDropInput) -> Tuple[FuzzResponse, Bitmap]:
        """Execute via TLS network (Upload or fallback)."""
        bitmap = Bitmap()
        pid_before = self._pid
        wire_bytes = encode_input(inp)

        if not self._is_alive():
            try:
                self._reattach(silent=True)
                pid_before = self._pid
                time.sleep(1)
            except Exception as e:
                return FuzzResponse(
                    outcome=Outcome.ERROR,
                    error_msg=f"Cannot re-attach: {e}",
                ), bitmap

        api = self._api

        # Start coverage
        try:
            api.start_coverage(False)
        except Exception:
            self._reattach(silent=True)
            api = self._api
            try:
                api.start_coverage(False)
            except Exception:
                return FuzzResponse(
                    outcome=Outcome.ERROR,
                    error_msg="Frida re-attach failed",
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
            raw.connect((self.target, self.port, 0, scope_id))
            tls = self._ssl_ctx.wrap_socket(raw, server_hostname=None)

            t0 = time.monotonic()
            tls.send(wire_bytes)

            buf = b""
            tls.settimeout(0.1)  # 100ms recv timeout
            while True:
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
                except (socket.timeout, ssl.SSLError):
                    break
            elapsed_ms = (time.monotonic() - t0) * 1000
            resp_bytes = buf if buf else None
        except ConnectionRefusedError:
            self._consecutive_failures += 1
            try:
                raw_bm = api.stop_coverage()
                if raw_bm:
                    bitmap.update_from_raw(bytes(raw_bm))
            except Exception:
                pass
            return FuzzResponse(
                outcome=Outcome.CONN_REFUSED,
                error_msg=f"Connection refused [{self.target}]:{self.port}",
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

        # Stop coverage
        try:
            raw_bm = api.stop_coverage()
            if raw_bm:
                bitmap.update_from_raw(bytes(raw_bm))
        except Exception:
            new_pid = self._check_pid_changed(pid_before)
            if new_pid:
                crash_type = self._classify_crash(pid_before)
                self._reattach()
                if crash_type == "memory":
                    return FuzzResponse(
                        outcome=Outcome.CRASH,
                        elapsed_ms=elapsed_ms,
                        error_msg=f"CRASH (PID {pid_before} → {new_pid}) [MEMORY]",
                    ), bitmap
                return FuzzResponse(
                    outcome=Outcome.ERROR,
                    elapsed_ms=elapsed_ms,
                    error_msg=f"sharingd restarted [{crash_type}]",
                ), bitmap
            self._reattach(silent=True)

        # Classify response
        if resp_bytes is None:
            self._consecutive_failures += 1
            return FuzzResponse(
                outcome=Outcome.CONN_RESET,
                elapsed_ms=elapsed_ms,
                error_msg="no response",
            ), bitmap

        self._consecutive_failures = 0
        try:
            from ..protocol.decoder import parse_http_response
            status, headers, body = parse_http_response(resp_bytes)
            outcome = Outcome.SERVER_ERROR if status >= 500 else Outcome.NORMAL
            return FuzzResponse(
                outcome=outcome, status=status,
                headers=headers, body=body, elapsed_ms=elapsed_ms,
            ), bitmap
        except Exception as e:
            return FuzzResponse(
                outcome=Outcome.PARSE_ERROR,
                elapsed_ms=elapsed_ms, error_msg=str(e),
                body=resp_bytes,
            ), bitmap

    # ─── Bootstrap & Warmup ──────────────────────────────────────

    def _bootstrap_connection(self):
        """Send a network Discover request to create an SDAirDropConnection."""
        body = plistlib.dumps(
            {"SenderComputerName": "AirFuzz-Bootstrap"},
            fmt=plistlib.FMT_BINARY,
        )
        req = (
            f'POST /Discover HTTP/1.1\r\n'
            f'Content-Length: {len(body)}\r\n'
            f'Content-Type: application/octet-stream\r\n'
            f'Connection: close\r\n\r\n'
        ).encode() + body

        for _ in range(3):
            try:
                raw = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                raw.settimeout(3)
                raw.setsockopt(socket.SOL_SOCKET, 0x1104, 1)
                raw.connect((self.target, self.port, 0, self._scope_id))
                tls = self._ssl_ctx.wrap_socket(raw, server_hostname=None)
                tls.send(req)
                time.sleep(0.2)
                try:
                    tls.recv(65536)
                except Exception:
                    pass
                tls.close()
                time.sleep(0.3)
            except Exception:
                time.sleep(0.5)

    def _warmup(self):
        """Pre-warm hooks with throwaway requests."""
        time.sleep(1)
        body = plistlib.dumps(
            {"SenderComputerName": "AirFuzz-Warmup"},
            fmt=plistlib.FMT_BINARY,
        )
        req = (
            f'POST /Discover HTTP/1.1\r\n'
            f'Content-Length: {len(body)}\r\n'
            f'Content-Type: application/octet-stream\r\n'
            f'Connection: close\r\n\r\n'
        ).encode() + body

        api = self._api
        for idx in range(3):
            try:
                api.start_coverage(False)
            except Exception:
                continue

            try:
                raw = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                raw.settimeout(3)
                raw.setsockopt(socket.SOL_SOCKET, 0x1104, 1)
                raw.connect((self.target, self.port, 0, self._scope_id))
                tls = self._ssl_ctx.wrap_socket(raw, server_hostname=None)
                tls.send(req)
                time.sleep(0.2)
                try:
                    tls.recv(65536)
                except Exception:
                    pass
                tls.close()
            except Exception:
                pass

            try:
                api.stop_coverage()
            except Exception:
                pass
            time.sleep(0.3)

    # ─── Frida Management ────────────────────────────────────────

    def _on_message(self, msg, data):
        self._messages.append(msg)

    def _find_sharingd(self) -> Optional[int]:
        try:
            out = subprocess.check_output(["pgrep", "-x", "sharingd"], text=True)
            return int(out.strip().split("\n")[0])
        except (subprocess.CalledProcessError, ValueError):
            return None

    def _kickstart_sharingd(self) -> Optional[int]:
        try:
            uid = os.getuid()
            subprocess.run(
                ["launchctl", "kickstart", f"gui/{uid}/com.apple.sharingd"],
                capture_output=True, timeout=10,
            )
            time.sleep(3)
            return self._find_sharingd()
        except Exception:
            return None

    def _is_alive(self) -> bool:
        if self._pid is None:
            return False
        try:
            os.kill(self._pid, 0)
            return True
        except OSError:
            return False

    def _check_pid_changed(self, old_pid: int) -> Optional[int]:
        for _ in range(3):
            try:
                out = subprocess.check_output(["pgrep", "-x", "sharingd"], text=True)
                new_pid = int(out.strip().split("\n")[0])
                if new_pid != old_pid:
                    return new_pid
                return None
            except (subprocess.CalledProcessError, ValueError):
                time.sleep(1)
        return None

    def _classify_crash(self, old_pid: int) -> str:
        """Classify crash via .ips crash report. Same as MacOSLocalExecutor."""
        import json
        time.sleep(0.5)
        crash_dir = Path.home() / "Library" / "Logs" / "DiagnosticReports"
        if not crash_dir.exists():
            return "unknown"

        ips_files = sorted(
            crash_dir.glob("sharingd-*.ips"),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        if not ips_files:
            return "unknown"

        latest = ips_files[0]
        if time.time() - latest.stat().st_mtime > 30:
            return "unknown"

        try:
            text = latest.read_text(errors="replace")
            lines = text.split("\n")
            json_start = None
            for i, line in enumerate(lines):
                stripped = line.strip()
                if stripped.startswith("{") and i > 0:
                    json_start = i
                    break
            if json_start is None:
                json_text = "\n".join(lines[1:])
            else:
                json_text = "\n".join(lines[json_start:])

            data = json.loads(json_text)
            exc = data.get("exception", {})
            exc_type = exc.get("type", "")
            signal = exc.get("signal", "")

            if exc_type in ("EXC_BAD_ACCESS", "EXC_BAD_INSTRUCTION"):
                return "memory"
            if signal in ("SIGSEGV", "SIGBUS", "SIGILL"):
                return "memory"
            if exc_type == "EXC_BREAKPOINT":
                return "assertion"
            if signal in ("SIGTRAP", "SIGABRT"):
                return "assertion"
            return "assertion"
        except (json.JSONDecodeError, OSError, KeyError):
            return "unknown"

    def _reattach(self, silent: bool = False):
        """Re-attach Frida after disconnect or crash."""
        import frida

        # Detach old session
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

        if silent:
            time.sleep(1)
        else:
            self._crash_count += 1
            time.sleep(2)

        for attempt in range(10):
            pid = self._find_sharingd()
            if pid is None:
                pid = self._kickstart_sharingd()
                if pid is None:
                    if attempt < 9:
                        time.sleep(3)
                        continue
                    raise RuntimeError("sharingd not running after 30s")

            try:
                self._pid = pid
                self._session = frida.attach(pid)
                time.sleep(0.5)

                with open(self._js_path) as f:
                    source = f.read()
                self._script = self._session.create_script(source)
                self._script.on("message", self._on_message)
                self._script.load()
                settle = 1.5 if silent else 2.5
                time.sleep(settle)
                self._api = self._script.exports_sync

                info = self._api.ping()
                if not info.get("module"):
                    raise RuntimeError("Module not found")

                self._inprocess_available = info.get("inprocessAvailable", False)

                if not silent:
                    print(f"  [*] Re-attached to sharingd (PID {pid}, "
                          f"hooks: {info.get('hooks')}, "
                          f"inprocess: {self._inprocess_available})")

                # Re-bootstrap connection for in-process mode
                if self._inprocess_available:
                    self._bootstrap_connection()
                    status = self._api.ensure_connection()
                    if not status.get("hasConnection"):
                        self._inprocess_available = False

                # Quick warmup
                self._mini_warmup()
                return

            except Exception as e:
                if attempt < 9:
                    time.sleep(2)
                else:
                    raise RuntimeError(f"Failed to re-attach: {e}")

    def _mini_warmup(self):
        """Quick warmup after re-attach."""
        body = plistlib.dumps(
            {"SenderComputerName": "AirFuzz-Warmup"},
            fmt=plistlib.FMT_BINARY,
        )
        req = (
            f'POST /Discover HTTP/1.1\r\n'
            f'Content-Length: {len(body)}\r\n'
            f'Content-Type: application/octet-stream\r\n'
            f'Connection: close\r\n\r\n'
        ).encode() + body

        for _ in range(2):
            try:
                raw = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                raw.settimeout(3)
                raw.setsockopt(socket.SOL_SOCKET, 0x1104, 1)
                raw.connect((self.target, self.port, 0, self._scope_id))
                tls = self._ssl_ctx.wrap_socket(raw, server_hostname=None)
                tls.send(req)
                time.sleep(0.1)
                try:
                    tls.recv(65536)
                except Exception:
                    pass
                tls.close()
            except Exception:
                pass
            time.sleep(0.2)

    def check_alive(self) -> bool:
        """Check target + Frida health."""
        if not self._is_alive():
            try:
                self._reattach()
            except Exception:
                return False

        try:
            self._api.ping()
        except Exception:
            try:
                self._reattach()
            except Exception:
                return False

        # Verify network (needed for Upload fallback + bootstrapping)
        new_ip = self._get_awdl_ip()
        if new_ip:
            self.target = new_ip
            self._scope_id = socket.if_nametoindex(self.interface)

        for attempt in range(5):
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
                return True
            except Exception:
                if attempt < 4:
                    time.sleep(3)
        return False

    def teardown(self):
        """Clean up Frida session."""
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

    def get_coverage_stats(self) -> dict:
        """Get coverage stats with in-process metrics."""
        if self._api:
            stats = self._api.get_coverage_stats()
            stats["inprocess_execs"] = self._inprocess_execs
            stats["network_execs"] = self._network_execs
            stats["inprocess_available"] = self._inprocess_available
            return stats
        return {}

    def _get_awdl_ip(self) -> Optional[str]:
        try:
            out = subprocess.check_output(["ifconfig", "awdl0"], text=True)
            for line in out.split("\n"):
                if "inet6 fe80" in line:
                    return line.strip().split()[1].split("%")[0]
        except Exception:
            return None
