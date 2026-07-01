# ============================================================================
# Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
#          AirDrop and Android Quick Share Proximity Transfer Protocols
# Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
# Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
# ============================================================================
"""
iOS remote target executor — black-box AirDrop fuzzing over AWDL.

Sends fuzz inputs to a remote iOS device over AWDL. No coverage
instrumentation (iOS is black-box), but we collect:
  - Response status codes
  - Crash detection (connection refused after prior success)
  - Hang detection (timeouts)
  - Behavioral differential (compare with macOS response)

This executor reuses the proven AWDLConn from airdrop_ios18_sender.
"""

from __future__ import annotations

import socket
import ssl
import subprocess
import time
from typing import Optional, Tuple

from ..core.corpus import AirDropInput
from ..core.coverage import Bitmap
from ..protocol.encoder import encode_input
from ..protocol.decoder import FuzzResponse, Outcome


class AWDLConn:
    """TLS connection over AWDL with correct iOS 18 socket options."""

    def __init__(self, host: str, port: int = 8770, interface: str = "awdl0",
                 timeout: float = 15):
        self.host = host
        self.port = port
        self.interface = interface
        self.timeout = timeout
        self.sock: Optional[ssl.SSLSocket] = None
        self._connect()

    def _connect(self):
        addr = (
            f"{self.host}%{self.interface}"
            if "%" not in self.host and ":" in self.host
            else self.host
        )
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2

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
            return
        raise OSError(f"Could not connect to {self.host}:{self.port} via AWDL")

    def send_and_receive(self, data: bytes, timeout: float = None
                         ) -> Tuple[Optional[bytes], float]:
        """Send raw bytes and read response."""
        if timeout:
            self.sock.settimeout(timeout)

        t0 = time.monotonic()

        try:
            self.sock.sendall(data)

            buf = b""
            while True:
                try:
                    chunk = self.sock.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
                    if b"\r\n\r\n" in buf:
                        hdr_end = buf.index(b"\r\n\r\n") + 4
                        header_section = buf[:hdr_end].decode("iso-8859-1", errors="replace")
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

        except (ConnectionResetError, BrokenPipeError):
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


class iOSRemoteExecutor:
    """
    Execute fuzz inputs against remote iOS device over AWDL.

    Black-box: no coverage, but detects crashes/hangs/behavioral diffs.
    """

    def __init__(self, target_ip: str, port: int = 8770,
                 interface: str = "awdl0", timeout: float = 15):
        self.target_ip = target_ip
        self.port = port
        self.interface = interface
        self.timeout = timeout
        self._last_alive = time.time()
        self._consecutive_failures = 0

    def setup(self) -> dict:
        """Verify AWDL connectivity."""
        self._ensure_awdl()
        alive = self.check_alive()
        return {
            "target": self.target_ip,
            "port": self.port,
            "alive": alive,
        }

    def execute(self, inp: AirDropInput) -> Tuple[FuzzResponse, Bitmap]:
        """
        Execute input against iOS target. Returns (response, empty_bitmap).

        Bitmap is always empty (black-box), but interface matches
        MacOSLocalExecutor for uniform handling.
        """
        empty_bitmap = Bitmap()
        wire_bytes = encode_input(inp)

        try:
            conn = AWDLConn(self.target_ip, self.port, self.interface, self.timeout)
        except ConnectionRefusedError:
            self._consecutive_failures += 1
            return FuzzResponse(
                outcome=Outcome.CONN_REFUSED,
                error_msg="iOS connection refused (possible crash?)"
            ), empty_bitmap
        except socket.timeout:
            return FuzzResponse(
                outcome=Outcome.HANG,
                error_msg="iOS connect timeout"
            ), empty_bitmap
        except OSError as e:
            self._consecutive_failures += 1
            return FuzzResponse(
                outcome=Outcome.CONN_RESET,
                error_msg=str(e)
            ), empty_bitmap

        try:
            resp_bytes, elapsed_ms = conn.send_and_receive(wire_bytes, self.timeout)
            self._consecutive_failures = 0
            self._last_alive = time.time()
        finally:
            conn.close()

        response = self._classify_response(resp_bytes, elapsed_ms)

        # Crash detection: if iOS stops responding, it may have crashed
        if response.outcome in (Outcome.CONN_REFUSED, Outcome.CONN_RESET):
            self._consecutive_failures += 1
            if self._consecutive_failures >= 3:
                response = FuzzResponse(
                    outcome=Outcome.CRASH,
                    elapsed_ms=elapsed_ms,
                    error_msg=f"iOS unresponsive for {self._consecutive_failures} attempts"
                )

        return response, empty_bitmap

    def check_alive(self) -> bool:
        """Quick liveness check via /Discover."""
        try:
            conn = AWDLConn(self.target_ip, self.port, self.interface, 5)
            import plistlib
            body = plistlib.dumps({}, fmt=plistlib.FMT_BINARY)
            from ..protocol.encoder import build_http_request
            req = build_http_request("POST", "/Discover", body, chunked=False)
            resp, _ = conn.send_and_receive(req, 5)
            conn.close()
            alive = resp is not None and b"200" in resp[:20]
            if alive:
                self._consecutive_failures = 0
                self._last_alive = time.time()
            return alive
        except Exception:
            return False

    def _classify_response(self, resp_bytes: Optional[bytes],
                           elapsed_ms: float) -> FuzzResponse:
        """Classify raw response."""
        if resp_bytes is None:
            if elapsed_ms > self.timeout * 900:
                return FuzzResponse(outcome=Outcome.HANG, elapsed_ms=elapsed_ms)
            return FuzzResponse(outcome=Outcome.CONN_RESET, elapsed_ms=elapsed_ms)

        try:
            from ..protocol.decoder import parse_http_response
            status, headers, body = parse_http_response(resp_bytes)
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
                body=resp_bytes,
            )

    def _ensure_awdl(self):
        """Activate AWDL interface if needed."""
        try:
            out = subprocess.check_output(["ifconfig", "awdl0"], text=True)
            if "inet6 fe80" not in out:
                subprocess.Popen(["open", "-a", "Finder", "airdrop://"],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                time.sleep(3)
        except Exception:
            pass

    @property
    def is_likely_crashed(self) -> bool:
        return self._consecutive_failures >= 3

    def teardown(self):
        """Nothing to clean up for remote target."""
        pass
