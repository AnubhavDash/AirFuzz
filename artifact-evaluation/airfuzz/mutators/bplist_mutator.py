# ============================================================================
# Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
#          AirDrop and Android Quick Share Proximity Transfer Protocols
# Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
# Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
# ============================================================================
"""
Raw binary plist mutator — corrupts bplist bytes AFTER encoding.

The standard PlistMutator operates on Python dicts before encoding.
This mutator encodes to binary plist first, then corrupts the raw
bytes to trigger bugs in CFPropertyListCreateWithData itself:

  - Magic byte corruption (bplist header)
  - Offset table corruption (pointing to invalid/overlapping objects)
  - Object type byte flipping (confuse object types)
  - Object size field overflow (huge allocation attempt)
  - Truncation at various boundaries
  - Circular reference injection
  - Trailer field corruption (object count, offset size, etc.)

Historical CVEs in Apple's plist parser:
  CVE-2023-32359, CVE-2022-22633, CVE-2021-30869, CVE-2020-9956
  Many were triggered by malformed binary plist objects.
"""

from __future__ import annotations

import copy
import plistlib
import random
import struct
from typing import Any

from ..core.corpus import AirDropInput


def _encode_to_bplist(data: dict) -> bytes:
    """Encode dict to binary plist bytes."""
    try:
        return plistlib.dumps(data, fmt=plistlib.FMT_BINARY)
    except Exception:
        return plistlib.dumps({}, fmt=plistlib.FMT_BINARY)


class BplistMutator:
    """Mutates raw binary plist bytes to trigger parser bugs."""

    # bplist00 trailer is last 32 bytes:
    #   [6 unused] [1 offset_size] [1 obj_ref_size]
    #   [8 num_objects] [8 top_object] [8 offset_table_offset]
    TRAILER_SIZE = 32

    def mutate(self, inp: AirDropInput, num_mutations: int = 1) -> AirDropInput:
        """Encode plist to binary, corrupt bytes, set as raw_bytes."""
        result = copy.deepcopy(inp)
        result.origin = "mutated"
        result.parent_id = inp.fingerprint()

        # Encode the plist data to raw binary plist
        pdata = result.plist_data if isinstance(result.plist_data, dict) else {}
        raw = _encode_to_bplist(pdata)

        for _ in range(num_mutations):
            strategy = random.choice([
                "magic_corrupt",
                "trailer_corrupt",
                "offset_table_corrupt",
                "object_type_flip",
                "object_size_overflow",
                "truncate",
                "extend_garbage",
                "duplicate_objects",
                "null_inject",
                "bitflip_cluster",
                "swap_blocks",
                "interleave_zeroes",
            ])
            result.mutation_log.append(f"bplist:{strategy}")
            raw = self._apply(raw, strategy)

        # Build the HTTP request around the corrupted plist
        # Use raw_bytes to bypass normal encoding
        path = f"/{result.endpoint}"
        http_req = (
            f"POST {path} HTTP/1.1\r\n"
            f"Host: localhost\r\n"
            f"Content-Type: application/octet-stream\r\n"
            f"Content-Length: {len(raw)}\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode() + raw
        result.raw_bytes = http_req
        return result

    def _apply(self, data: bytes, strategy: str) -> bytes:
        if len(data) < 8:
            return data

        buf = bytearray(data)

        if strategy == "magic_corrupt":
            # Corrupt the bplist00 magic header
            if buf[:6] == b"bplist":
                op = random.choice(["zero", "flip", "wrong_version", "partial"])
                if op == "zero":
                    buf[0:8] = b"\x00" * 8
                elif op == "flip":
                    pos = random.randint(0, 7)
                    buf[pos] ^= random.randint(1, 255)
                elif op == "wrong_version":
                    # Try bplist15, bplist16, bplist99
                    buf[6:8] = random.choice([b"15", b"16", b"99", b"ff", b"\x00\x00"])
                elif op == "partial":
                    buf[0:4] = b"\x00" * 4

        elif strategy == "trailer_corrupt":
            if len(buf) >= self.TRAILER_SIZE:
                tstart = len(buf) - self.TRAILER_SIZE
                field = random.choice([
                    "offset_size", "obj_ref_size", "num_objects",
                    "top_object", "offset_table_offset",
                ])
                if field == "offset_size":
                    buf[tstart + 6] = random.choice([0, 255, 8, 16, 32])
                elif field == "obj_ref_size":
                    buf[tstart + 7] = random.choice([0, 255, 8, 16, 32])
                elif field == "num_objects":
                    # Set huge object count
                    val = random.choice([
                        0, 1, 0xFFFF, 0xFFFFFFFF, 0x7FFFFFFFFFFFFFFF,
                    ])
                    struct.pack_into(">Q", buf, tstart + 8, val)
                elif field == "top_object":
                    val = random.choice([0xFFFFFFFF, 0x7FFFFFFFFFFFFFFF, len(buf)])
                    struct.pack_into(">Q", buf, tstart + 16, val)
                elif field == "offset_table_offset":
                    val = random.choice([
                        0, len(buf) - 1, len(buf) + 1000,
                        0xFFFFFFFFFFFFFFFF, random.randint(0, len(buf)),
                    ])
                    struct.pack_into(">Q", buf, tstart + 24, val)

        elif strategy == "offset_table_corrupt":
            if len(buf) >= self.TRAILER_SIZE + 8:
                tstart = len(buf) - self.TRAILER_SIZE
                # Read offset table start from trailer
                try:
                    ot_offset = struct.unpack_from(">Q", buf, tstart + 24)[0]
                    if 8 <= ot_offset < tstart:
                        # Corrupt a random offset in the table
                        corrupt_pos = random.randint(ot_offset, min(ot_offset + 32, tstart - 1))
                        buf[corrupt_pos] = random.randint(0, 255)
                except (struct.error, IndexError):
                    pass

        elif strategy == "object_type_flip":
            # In bplist, object type is in high nibble of the type byte
            # Types: 0=null/bool, 1=int, 2=real, 3=date, 4=data,
            #        5=string, 6=unicode, 8=uid, A=array, D=dict
            obj_end = len(buf) - self.TRAILER_SIZE - 1
            if obj_end > 8:
                pos = random.randint(8, obj_end)
                # Flip the high nibble to a different type
                low = buf[pos] & 0x0F
                new_type = random.choice([0x00, 0x10, 0x20, 0x40, 0x50, 0x60, 0x80, 0xA0, 0xD0])
                buf[pos] = new_type | low

        elif strategy == "object_size_overflow":
            # Find a type byte with size nibble and make it 0xF (extended size)
            obj_end = len(buf) - self.TRAILER_SIZE - 4
            if obj_end > 8:
                pos = random.randint(8, obj_end)
                # Set size nibble to 0xF (means next byte is size-of-size)
                type_nibble = buf[pos] & 0xF0
                buf[pos] = type_nibble | 0x0F
                # Insert a huge size value after
                if pos + 1 < len(buf) - self.TRAILER_SIZE:
                    # 0x13 = int type, 3 means 2^3=8 byte int follows
                    buf[pos + 1:pos + 1] = b"\x13" + struct.pack(">Q", 0x7FFFFFFFFFFFFFFF)

        elif strategy == "truncate":
            # Truncate at interesting boundaries
            if len(buf) > 20:
                cut = random.choice([
                    8,                          # Just after magic
                    len(buf) // 2,              # Middle
                    len(buf) - self.TRAILER_SIZE,  # Remove trailer
                    len(buf) - self.TRAILER_SIZE + 16,  # Partial trailer
                    random.randint(8, len(buf)),
                ])
                buf = buf[:cut]

        elif strategy == "extend_garbage":
            # Add garbage after valid plist (before trailer)
            garbage = bytes([random.randint(0, 255) for _ in range(random.choice([10, 100, 1000]))])
            if len(buf) >= self.TRAILER_SIZE:
                trailer = buf[-self.TRAILER_SIZE:]
                buf = buf[:-self.TRAILER_SIZE] + bytearray(garbage) + trailer
            else:
                buf += bytearray(garbage)

        elif strategy == "duplicate_objects":
            # Duplicate a chunk of the object area
            obj_end = len(buf) - self.TRAILER_SIZE
            if obj_end > 16:
                start = random.randint(8, min(len(buf) // 2, obj_end - 1))
                end_max = min(start + 200, obj_end)
                if end_max > start:
                    end = random.randint(start + 1, end_max)
                    chunk = buf[start:end]
                    insert_pos = random.randint(8, obj_end)
                    buf[insert_pos:insert_pos] = chunk

        elif strategy == "null_inject":
            # Inject null bytes at random positions
            for _ in range(random.randint(1, 10)):
                if len(buf) > 8:
                    pos = random.randint(8, len(buf) - 1)
                    buf[pos] = 0

        elif strategy == "bitflip_cluster":
            # Flip multiple bits in a small region (concentrated corruption)
            if len(buf) > 20:
                center = random.randint(8, len(buf) - 8)
                for i in range(random.randint(2, 8)):
                    pos = min(center + random.randint(-4, 4), len(buf) - 1)
                    pos = max(pos, 0)
                    buf[pos] ^= (1 << random.randint(0, 7))

        elif strategy == "swap_blocks":
            # Swap two blocks within the object area
            if len(buf) > 80:
                sz = random.randint(4, min(16, (len(buf) - self.TRAILER_SIZE - 8) // 4))
                half = len(buf) // 2
                a_max = half - sz
                b_min = half
                b_max = len(buf) - self.TRAILER_SIZE - sz
                if a_max > 8 and b_max > b_min:
                    a = random.randint(8, a_max)
                    b = random.randint(b_min, b_max)
                    chunk_a = bytes(buf[a:a + sz])
                    chunk_b = bytes(buf[b:b + sz])
                    buf[a:a + sz] = chunk_b
                    buf[b:b + sz] = chunk_a

        elif strategy == "interleave_zeroes":
            # Replace every Nth byte with zero in a region
            if len(buf) > 20:
                start = random.randint(8, len(buf) // 2)
                end = min(start + random.randint(20, 100), len(buf) - self.TRAILER_SIZE)
                step = random.randint(2, 5)
                for i in range(start, end, step):
                    buf[i] = 0

        return bytes(buf)
