# ============================================================================
# Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
#          AirDrop and Android Quick Share Proximity Transfer Protocols
# Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
# Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
# ============================================================================
"""
AirDrop protocol encoder — converts AirDropInput to wire bytes.

Handles all four protocol layers:
  1. HTTP (method, path, headers)
  2. Plist (binary plist body for Discover/Ask)
  3. CPIO (odc archive with file entries)
  4. DVZip (chunked zlib compression)
"""

from __future__ import annotations

import plistlib
import struct
import time
import uuid
import zlib
from typing import Optional

from ..core.corpus import AirDropInput


# ─── CPIO odc Format ─────────────────────────────────────────

def _odc_entry(name_bytes: bytes, filedata: bytes, mode: int, ino: int,
               uid: int = 501, gid: int = 20, nlink: int = 1,
               mtime: int = 0, dev: int = 0, rdev: int = 0) -> bytes:
    """Build one odc CPIO entry: 76-byte header + name + data."""
    hdr = (
        b"070707"
        + b"%06o" % dev + b"%06o" % ino + b"%06o" % mode
        + b"%06o" % uid + b"%06o" % gid + b"%06o" % nlink
        + b"%06o" % rdev + b"%011o" % mtime
        + b"%06o" % len(name_bytes) + b"%011o" % len(filedata)
    )
    return hdr + name_bytes + filedata


def build_cpio(filename: str, filedata: bytes, mtime: int = None,
               entries: list = None) -> bytes:
    """
    Build odc CPIO archive.

    If `entries` is provided, use those directly: [(name, data, mode), ...]
    Otherwise, build standard single-file archive.
    """
    now = mtime or int(time.time())
    ar = bytearray()

    if entries:
        ino = 1
        for name, data, mode in entries:
            name_b = name.encode("utf-8") + b"\x00" if isinstance(name, str) else name + b"\x00"
            ar += _odc_entry(name_b, data, mode=mode, ino=ino, mtime=now)
            ino += 1
    else:
        # Standard: root dir + file + trailer
        ar += _odc_entry(b".\x00", b"", mode=0o40755, ino=1, nlink=3, mtime=now)
        fn = f"./{filename}".encode("utf-8") + b"\x00"
        ar += _odc_entry(fn, filedata, mode=0o100644, ino=2, mtime=now)

    # Always end with TRAILER
    ar += _odc_entry(b"TRAILER!!!\x00", b"", mode=0, ino=0,
                     uid=0, gid=0, nlink=0, mtime=0)
    return bytes(ar)


def dvzip_compress(data: bytes, chunk_size: int = 0x10000) -> bytes:
    """DVZip: [4-byte BE length][zlib chunk]... for each chunk_size block."""
    out = bytearray()
    off = 0
    while off < len(data):
        c = zlib.compress(data[off:off + chunk_size], 6)
        out += struct.pack(">I", len(c)) + c
        off += chunk_size
    return bytes(out)


# ─── Plist Encoding ──────────────────────────────────────────

def encode_plist(data: dict) -> bytes:
    """Encode a dict to binary plist."""
    return plistlib.dumps(data, fmt=plistlib.FMT_BINARY)


def make_discover_plist() -> dict:
    """Standard Discover request body."""
    return {}


def make_ask_plist(filename: str = "test.txt", filesize: int = 12,
                   transfer_id: str = None) -> tuple[dict, str]:
    """Build a valid iOS 18 Ask plist. Returns (plist, transfer_id)."""
    tid = transfer_id or str(uuid.uuid4()).upper()
    plist = {
        "TransferID": {"id": tid},
        "TransferType": {"files": {}},
        "SenderComputerName": "Mac",
        "BundleID": "com.apple.finder",
        "SenderModelName": "MacBook Pro",
        "SenderID": "486ac2a94ac6",
        "ConvertMediaFormats": False,
        "Files": [{
            "FileName": filename,
            "FileType": "public.data",
            "FileSize": filesize,
            "FileBomPath": f"./{filename}",
            "FileIsDirectory": False,
            "ShouldConvertMediaFormats": False,
        }],
        "Items": [],
    }
    return plist, tid


# ─── HTTP Encoding ────────────────────────────────────────────

def build_http_request(method: str, path: str, body: bytes,
                       content_type: str = "application/octet-stream",
                       connection: str = "close",
                       chunked: bool = True,
                       extra_headers: dict = None,
                       host: str = "localhost") -> bytes:
    """Build a complete HTTP/1.1 request with optional chunked encoding."""
    req = bytearray()
    req += f"{method} {path} HTTP/1.1\r\n".encode()
    req += f"Host: {host}\r\n".encode()
    req += b"User-Agent: AirDrop/1.0\r\n"

    if extra_headers:
        for k, v in extra_headers.items():
            req += f"{k}: {v}\r\n".encode()

    if content_type:
        req += f"Content-Type: {content_type}\r\n".encode()

    req += f"Connection: {connection}\r\n".encode()

    if chunked:
        req += b"Transfer-Encoding: chunked\r\n"
    else:
        req += f"Content-Length: {len(body)}\r\n".encode()

    req += b"\r\n"

    if chunked:
        chunk_hdr = f"{len(body):x}\r\n".encode()
        req += chunk_hdr + body + b"\r\n"
        req += b"0\r\n\r\n"
    else:
        req += body

    return bytes(req)


# Maximum wire message size — inputs larger than this are truncated to
# prevent throughput stalls from very large mutations (OOM seeds, etc.).
MAX_WIRE_SIZE = 2 * 1024 * 1024  # 2MB — allow deeper decompression/nesting attacks


# ─── Full Encoder ─────────────────────────────────────────────

def encode_input(inp: AirDropInput) -> bytes:
    """
    Convert an AirDropInput into raw wire bytes.

    This is the main entry point for the encoder. It handles all
    protocol layers based on the endpoint.
    """
    # Raw override — send exactly these bytes
    if inp.raw_bytes is not None:
        raw = inp.raw_bytes
        return raw[:MAX_WIRE_SIZE] if len(raw) > MAX_WIRE_SIZE else raw

    path = f"/{inp.endpoint}"
    extra_headers = dict(inp.http_headers)

    if inp.endpoint in ("Discover",):
        # Discover: plist body, no Upload
        body = encode_plist(inp.plist_data)
        content_type = "application/octet-stream"
        result = build_http_request(
            inp.http_method, path, body,
            content_type=content_type,
            connection="keep-alive",  # V12: connection pooling support
            extra_headers=extra_headers,
            chunked=False,
        )

    elif inp.endpoint in ("Ask",):
        # Ask: plist body
        body = encode_plist(inp.plist_data)
        content_type = "application/octet-stream"
        result = build_http_request(
            inp.http_method, path, body,
            content_type=content_type,
            connection="keep-alive",  # V12: connection pooling support
            extra_headers=extra_headers,
            chunked=False,
        )

    elif inp.endpoint in ("Upload",):
        # Upload: CPIO → DVZip
        if inp.dvzip_raw is not None:
            body = inp.dvzip_raw
        elif inp.cpio_entries:
            cpio = build_cpio(inp.filename, inp.file_content,
                              entries=inp.cpio_entries)
            body = dvzip_compress(cpio, inp.dvzip_chunk_size)
        else:
            cpio = build_cpio(inp.filename, inp.file_content)
            body = dvzip_compress(cpio, inp.dvzip_chunk_size)

        content_type = "application/x-dvzip"
        result = build_http_request(
            inp.http_method, path, body,
            content_type=content_type,
            connection="keep-alive",
            extra_headers=extra_headers,
            chunked=True,
        )

    else:
        # Unknown endpoint — just send plist
        body = encode_plist(inp.plist_data) if inp.plist_data else inp.file_content
        result = build_http_request(
            inp.http_method, path, body,
            extra_headers=extra_headers,
            chunked=False,
        )

    # Apply global size cap to prevent throughput stalls
    return result[:MAX_WIRE_SIZE] if len(result) > MAX_WIRE_SIZE else result
