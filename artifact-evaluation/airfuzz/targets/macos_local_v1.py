# ============================================================================
# Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
#          AirDrop and Android Quick Share Proximity Transfer Protocols
# Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
# Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
# ============================================================================
"""
macOS local target executor — Frida-instrumented sharingd.

Executes fuzz inputs against the LOCAL macOS sharingd process with
hybrid coverage collection (Interceptor + optional Stalker).

Architecture:
  Layer 1 (Interceptor): Hooks ObjC methods + C functions for
    method-level edge coverage. Thread-safe, works with GCD.
  Layer 2 (Stalker): Optional deep basic-block tracing, auto-stalks
    new threads when AirDrop handler methods fire.

Two delivery modes:
  A. Network (AWDL): Send over real TLS/HTTPS to local sharingd's
     AirDrop server. Requires AirDrop to be set to "Everyone" or
     the server to be started via Frida RPC.
  B. In-process: Use Frida to discover the local AirDrop service port
     dynamically by reading sharingd's internal state.

Throughput target: 10-50 inputs/sec (network I/O bound)
"""

from __future__ import annotations

import os
import socket
import ssl
import struct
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
    """Manages Frida attachment to sharingd with hybrid coverage."""

    def __init__(self, stalker_js_path: str = None):
        self._session = None
        self._script = None
        self._api = None
        self._pid = None
        self._init_info = None  # hooks loaded on init
        self._messages = []
        self._stalker_js = stalker_js_path or str(
            Path(__file__).parent.parent / "stalker.js"
        )

    def attach(self, pid: int = None) -> bool:
        """Attach to sharingd. Auto-discovers PID if not given."""
        try:
            import frida
        except ImportError:
            raise ImportError(
                "Frida is required for macOS local target.\n"
                "Install with: pip install frida frida-tools"
            )

        if pid is None:
            pid = self._find_sharingd()
        if pid is None:
            raise RuntimeError("sharingd not running")

        self._pid = pid
        self._session = frida.attach(pid)

        # Load stalker script
        with open(self._stalker_js) as f:
            source = f.read()
        self._script = self._session.create_script(source)
        self._script.on("message", self._on_message)
        self._script.load()
        self._api = self._script.exports_sync

        # Verify connection
        info = self._api.ping()
        if not info.get("module"):
            raise RuntimeError("stalker.js failed to find sharingd module")

        return True

    def _on_message(self, msg, data):
        """Handle messages from the Frida script (init, errors)."""
        self._messages.append(msg)
        if msg.get("type") == "send" and isinstance(msg.get("payload"), dict):
            if msg["payload"].get("type") == "init":
                self._init_info = msg["payload"]

    def detach(self):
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
        """Find sharingd PID."""
        try:
            out = subprocess.check_output(["pgrep", "-x", "sharingd"], text=True)
            return int(out.strip().split("\n")[0])
        except (subprocess.CalledProcessError, ValueError):
            return None

    @property
    def api(self):
        return self._api

    @property
    def pid(self) -> Optional[int]:
        return self._pid

    def is_alive(self) -> bool:
        """Check if sharingd is still running."""
        if self._pid is None:
            return False
        try:
            os.kill(self._pid, 0)
            return True
        except OSError:
            return False


# ─── Network Connection ──────────────────────────────────────

class LocalConnection:
    """TLS connection to local sharingd (for sending fuzz inputs)."""

    def __init__(self, host: str = "::1", port: int = 8770,
                 interface: str = "awdl0", timeout: float = 10):
        self.host = host
        self.port = port
        self.interface = interface
        self.timeout = timeout
        self.sock: Optional[ssl.SSLSocket] = None

    def connect(self) -> bool:
        """Establish TLS connection to local sharingd."""
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2

            if self.host.startswith("fe80"):
                # Link-local: need interface
                addr = f"{self.host}%{self.interface}" if "%" not in self.host else self.host
            else:
                addr = self.host

            for res in socket.getaddrinfo(addr, self.port, socket.AF_INET6, socket.SOCK_STREAM):
                af, socktype, proto, _, sa = res
                raw = socket.socket(af, socktype, proto)
                raw.settimeout(self.timeout)
                try:
                    raw.setsockopt(socket.SOL_SOCKET, 0x1104, 1)  # SO_RECV_ANYIF
                except OSError:
                    pass
                raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                raw.connect(sa)
                self.sock = ctx.wrap_socket(raw, server_hostname=None)
                return True
            return False
        except Exception:
            return False

    def send_and_receive(self, data: bytes, timeout: float = None
                         ) -> Tuple[Optional[bytes], float]:
        """Send raw bytes and read response. Returns (response_bytes, elapsed_ms)."""
        if not self.sock:
            return None, 0

        if timeout:
            self.sock.settimeout(timeout)

        t0 = time.monotonic()
        try:
            self.sock.sendall(data)

            # Read response
            buf = b""
            while True:
                try:
                    chunk = self.sock.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
                    # Check if we have complete HTTP response
                    if b"\r\n\r\n" in buf:
                        hdr_end = buf.index(b"\r\n\r\n") + 4
                        header_section = buf[:hdr_end].decode("iso-8859-1", errors="replace")
                        # Parse content-length
                        for line in header_section.split("\r\n"):
                            if line.lower().startswith("content-length:"):
                                cl = int(line.split(":")[1].strip())
                                body = buf[hdr_end:]
                                while len(body) < cl:
                                    more = self.sock.recv(min(cl - len(body), 65536))
                                    if not more:
                                        break
                                    body += more
                                    buf = buf[:hdr_end] + body
                                break
                        break
                except socket.timeout:
                    break

            elapsed = (time.monotonic() - t0) * 1000
            return buf if buf else None, elapsed

        except ConnectionResetError:
            elapsed = (time.monotonic() - t0) * 1000
            return None, elapsed
        except Exception:
            elapsed = (time.monotonic() - t0) * 1000
            return None, elapsed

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
    Execute fuzz inputs against local macOS sharingd with Frida coverage.

    This is the primary coverage oracle for AirFuzz. Uses hybrid
    Interceptor + optional Stalker coverage.
    """

    def __init__(self, host: str = None, port: int = 8770,
                 interface: str = "awdl0", timeout: float = 10,
                 stalker_js: str = None, deep_trace: bool = False):
        self.host = host
        self.port = port
        self.interface = interface
        self.timeout = timeout
        self.deep_trace = deep_trace  # Enable Stalker basic-block tracing
        self.frida = FridaSession(stalker_js)
        self._module_info = None
        self._service_port = None  # Discovered AirDrop service port

    def setup(self) -> dict:
        """
        Initialize: attach Frida, discover sharingd info.
        Returns info dict with module details.
        """
        # Find local AWDL IP if no host specified
        if self.host is None:
            self.host = self._get_local_awdl_ip()
            if self.host is None:
                raise RuntimeError(
                    "AWDL interface not active. Enable AirDrop in System Settings "
                    "or run: sudo ifconfig awdl0 up"
                )

        # Attach Frida to sharingd
        self.frida.attach()
        info = self.frida.api.ping()
        self._module_info = self.frida.api.get_module_map()

        # Try to discover the AirDrop service port
        self._service_port = self._discover_airdrop_port()

        init_info = self.frida._init_info or {}

        return {
            "pid": info.get("pid"),
            "arch": info.get("arch"),
            "threads": info.get("threads"),
            "hooks": info.get("hooks", init_info.get("hooks", 0)),
            "module": self._module_info,
            "host": self.host,
            "port": self._service_port or self.port,
            "deep_trace": self.deep_trace,
        }

    def execute(self, inp: AirDropInput, collect_coverage: bool = True
                ) -> Tuple[FuzzResponse, Bitmap]:
        """
        Execute a single fuzz input with coverage.

        1. Reset coverage bitmap
        2. Start coverage (Interceptor + optional Stalker)
        3. Send input over TLS/HTTPS
        4. Read response
        5. Stop coverage, get bitmap
        6. Classify result
        """
        bitmap = Bitmap()
        api = self.frida.api

        # Encode input to wire bytes
        wire_bytes = encode_input(inp)

        if collect_coverage:
            api.reset_coverage()
            start_result = api.start_coverage(self.deep_trace)
            if not start_result.get("ok"):
                return FuzzResponse(
                    outcome=Outcome.UNEXPECTED,
                    error_msg=f"Coverage start failed: {start_result.get('error')}"
                ), bitmap

        # Choose port: discovered service port or default
        port = self._service_port or self.port

        # Send input and get response
        conn = LocalConnection(self.host, port, self.interface, self.timeout)
        try:
            if not conn.connect():
                if collect_coverage:
                    raw_bm = api.stop_coverage()
                    if raw_bm:
                        bitmap.update_from_raw(bytes(raw_bm))
                return FuzzResponse(
                    outcome=Outcome.CONN_REFUSED,
                    error_msg=f"Cannot connect to local sharingd at [{self.host}]:{port}"
                ), bitmap

            resp_bytes, elapsed_ms = conn.send_and_receive(wire_bytes, self.timeout)

        finally:
            conn.close()

        # Stop coverage and read bitmap
        if collect_coverage:
            raw_bm = api.stop_coverage()
            if raw_bm:
                bitmap.update_from_raw(bytes(raw_bm))

        # Classify response
        response = self._classify_response(resp_bytes, elapsed_ms)
        return response, bitmap

    def check_alive(self) -> bool:
        """Verify sharingd is still running and responsive."""
        if not self.frida.is_alive():
            return False
        try:
            info = self.frida.api.ping()
            return info.get("module") is not None
        except Exception:
            return False

    def teardown(self):
        """Detach Frida and cleanup."""
        self.frida.detach()

    def get_coverage_stats(self) -> dict:
        """Get current coverage statistics."""
        if self.frida.api:
            return self.frida.api.get_coverage_stats()
        return {}

    def _classify_response(self, resp_bytes: Optional[bytes],
                           elapsed_ms: float) -> FuzzResponse:
        """Classify raw response bytes into a FuzzResponse."""
        if resp_bytes is None:
            if elapsed_ms > self.timeout * 900:  # > 90% of timeout
                return FuzzResponse(
                    outcome=Outcome.HANG,
                    elapsed_ms=elapsed_ms,
                    error_msg="timeout"
                )
            return FuzzResponse(
                outcome=Outcome.CONN_RESET,
                elapsed_ms=elapsed_ms,
                error_msg="no response"
            )

        try:
            from ..protocol.decoder import parse_http_response
            status, headers, body = parse_http_response(resp_bytes)

            if status >= 500:
                outcome = Outcome.SERVER_ERROR
            else:
                outcome = Outcome.NORMAL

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
                body=resp_bytes,
            )

    def _get_local_awdl_ip(self) -> Optional[str]:
        """Get local AWDL IPv6 address."""
        try:
            out = subprocess.check_output(["ifconfig", "awdl0"], text=True)
            for line in out.split("\n"):
                if "inet6 fe80" in line:
                    return line.strip().split()[1].split("%")[0]
        except Exception:
            pass
        return None

    def _discover_airdrop_port(self) -> Optional[int]:
        """
        Discover the port where sharingd's AirDrop HTTPS server is listening.

        Uses dns-sd to browse for _airdrop._tcp on the local machine.
        Falls back to trying common ports.
        """
        # Method 1: Try to find via Bonjour/mDNS
        try:
            proc = subprocess.Popen(
                ["dns-sd", "-B", "_airdrop._tcp", "local."],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
            )
            time.sleep(2)
            proc.terminate()
            output = proc.stdout.read()
            # If we found a service, resolve it
            for line in output.split("\n"):
                if "airdrop" in line.lower() or "_airdrop" in line:
                    # Found service, try to resolve
                    parts = line.split()
                    if len(parts) >= 7:
                        service_name = parts[6]
                        return self._resolve_airdrop_service(service_name)
        except Exception:
            pass

        # Method 2: Try common AirDrop ports
        for port in [8770, 8771, 8772, 8773]:
            if self._try_connect(self.host, port):
                return port

        return None

    def _resolve_airdrop_service(self, service_name: str) -> Optional[int]:
        """Resolve an _airdrop._tcp service to get its port."""
        try:
            proc = subprocess.Popen(
                ["dns-sd", "-L", service_name, "_airdrop._tcp", "local."],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
            )
            time.sleep(2)
            proc.terminate()
            output = proc.stdout.read()
            for line in output.split("\n"):
                if "port" in line.lower():
                    # Extract port number from "... port:8770 ..."
                    import re
                    m = re.search(r'port[:\s]+(\d+)', line, re.IGNORECASE)
                    if m:
                        return int(m.group(1))
        except Exception:
            pass
        return None

    def _try_connect(self, host: str, port: int) -> bool:
        """Quick check if a host:port is accepting TLS connections."""
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

            if host.startswith("fe80"):
                addr = f"{host}%{self.interface}"
            else:
                addr = host

            for res in socket.getaddrinfo(addr, port, socket.AF_INET6, socket.SOCK_STREAM):
                af, socktype, proto, _, sa = res
                raw = socket.socket(af, socktype, proto)
                raw.settimeout(2)
                try:
                    raw.setsockopt(socket.SOL_SOCKET, 0x1104, 1)
                except OSError:
                    pass
                try:
                    raw.connect(sa)
                    tls = ctx.wrap_socket(raw, server_hostname=None)
                    tls.close()
                    return True
                except Exception:
                    raw.close()
                    return False
        except Exception:
            return False
