# ============================================================================
# Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
#          AirDrop and Android Quick Share Proximity Transfer Protocols
# Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
# Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
# ============================================================================
"""
AFL-style havoc mutator — random byte-level mutations.

This is the "last resort" mutator that applies random, structure-unaware
mutations. AFL's havoc stage is responsible for a large portion of
crash discoveries because it can trigger unexpected parser states.

Operations:
  - Bit flips (1, 2, 4 bits)
  - Byte flips
  - Arithmetic (add/sub small values at random offsets)
  - Interesting value insertion (0, INT_MAX, etc.)
  - Block deletion / insertion / duplication
  - Block overwrite with random or pattern data
  - Splice (combine two inputs)
  - Dictionary token insertion
"""

from __future__ import annotations

import copy
import random
import struct
from typing import Optional

from ..core.corpus import AirDropInput


# ─── Interesting values for insertion ─────────────────────────

INTERESTING_8 = [0, 1, 0x7F, 0x80, 0xFF]
INTERESTING_16 = [0, 1, 0x7F, 0x80, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFF]
INTERESTING_32 = [
    0, 1, 0x7F, 0x80, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFF,
    0x10000, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF,
]

# AirDrop-specific dictionary tokens
AIRDROP_DICT = [
    # -- format markers --
    b"bplist", b"bplist00", b"070707", b"TRAILER!!!", b"\x00",
    # -- HTTP layer --
    b"/Discover", b"/Ask", b"/Upload",
    b"POST", b"HTTP/1.1", b"Transfer-Encoding", b"Content-Length", b"chunked",
    b"application/octet-stream", b"application/x-dvzip",
    # -- top-level plist keys (from sharingd binary) --
    b"TransferID", b"TransferType", b"SenderComputerName",
    b"BundleID", b"SenderModelName", b"SenderID",
    b"ConvertMediaFormats", b"ShouldConvertMediaFormats",
    b"Files", b"Items", b"ItemsDescription", b"Flags",
    b"FileName", b"FileType", b"FileSize", b"FileBomPath",
    b"FileIsDirectory", b"FileIcon", b"TotalBytes",
    # -- receiver fields --
    b"ReceiverComputerName", b"ReceiverModelName",
    b"ReceiverAppleID", b"ReceiverPushToken", b"ReceiverRecordData",
    b"ReceiverPseudonym", b"ReceiverMediaCapabilities",
    b"ReceiverCustomPayload", b"ReceiverIDSDeviceID",
    b"ReceiverEdPKData", b"ReceiverDeviceIRKData",
    # -- sender fields --
    b"SenderPseudonym", b"SenderPushToken", b"SenderRecordData",
    b"SenderIdentityAuthTag", b"SendersKnownAlias",
    # -- certificate/identity fields --
    b"Capabilities", b"Certificate", b"CertificatePEM",
    b"CertificateToken", b"CertificateSerialNumber",
    b"CertificateStatus", b"CertificateExpirationDate",
    # -- request/response types --
    b"AirDrop", b"AskRequest", b"AskResponse",
    b"DiscoverRequest", b"DiscoverResponse",
    # -- transfer states --
    b"TransferContinuation", b"TransferDone",
    b"TransferInProgress", b"TransferPending", b"TransferReady",
    # -- nearby / BLE --
    b"NearbyInfo",
    # -- bundle IDs --
    b"com.apple.finder", b"com.apple.AirDrop",
    b"com.apple.MobileSMS", b"com.apple.FaceTime",
    # -- UTIs --
    b"public.data", b"public.content", b"public.item",
    b"public.jpeg", b"public.png", b"public.heic",
    # -- compression magics --
    b"\x78\x9c",      # zlib magic
    b"\x1f\x8b",      # gzip magic
    b"\x78\x01",      # zlib low compression
    b"\x78\xda",      # zlib max compression
]


class HavocMutator:
    """AFL-style havoc mutator — random byte-level mutations."""

    def __init__(self, dictionary: list[bytes] = None):
        self.dictionary = dictionary or AIRDROP_DICT

    def mutate(self, inp: AirDropInput, num_mutations: int = None) -> AirDropInput:
        """
        Apply random havoc mutations to the raw encoded form.

        If raw_bytes is set, mutate that directly.
        For Upload endpoints, mutate file_content.
        For Discover/Ask: encode plist_data to bplist bytes, havoc those,
        then store as raw_bytes so the mutated binary reaches the parser.
        """
        result = copy.deepcopy(inp)
        result.origin = "havoc"
        result.parent_id = inp.fingerprint()

        # Determine what bytes to havoc based on input type
        _target = "raw"  # what field the mutated bytes go back to
        if result.raw_bytes is not None:
            data = bytearray(result.raw_bytes)
            _target = "raw"
        elif result.endpoint in ("Discover", "Ask") and result.plist_data:
            # V15: Havoc on Discover/Ask — encode plist to bplist bytes,
            # apply byte-level mutations, then wrap in HTTP as raw_bytes.
            # This lets havoc corrupt bplist headers, offset tables, object
            # types etc. — reaching CFPropertyList parsing code paths that
            # structured plist mutations cannot.
            import plistlib
            try:
                bplist_bytes = plistlib.dumps(result.plist_data, fmt=plistlib.FMT_BINARY)
            except Exception:
                bplist_bytes = b"bplist00\x00"
            data = bytearray(bplist_bytes)
            _target = "bplist_body"
        elif result.file_content:
            data = bytearray(result.file_content)
            _target = "file"
        else:
            # Last resort: generate minimal bplist for havoc
            data = bytearray(b"bplist00\x00")
            _target = "bplist_body"

        if not data:
            data = bytearray(b"\x00")

        # Number of mutations: random, scaled by AFL havoc
        if num_mutations is None:
            num_mutations = random.randint(1, min(16, max(1, len(data) // 100)))

        for _ in range(num_mutations):
            op = random.choice([
                "bitflip", "byteflip", "arith8", "arith16", "arith32",
                "interesting8", "interesting16", "interesting32",
                "random_byte", "delete_block", "insert_block",
                "overwrite_block", "duplicate_block", "dict_insert",
                "shuffle_block", "splice_block",
            ])
            result.mutation_log.append(f"havoc:{op}")
            data = self._apply_op(data, op)

        # Write back to appropriate field
        if _target == "raw":
            result.raw_bytes = bytes(data)
        elif _target == "bplist_body":
            # Wrap corrupted bplist in HTTP request → raw_bytes
            body = bytes(data)
            path = f"/{result.endpoint}"
            result.raw_bytes = (
                f"POST {path} HTTP/1.1\r\n"
                f"Host: localhost\r\n"
                f"Content-Type: application/octet-stream\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"Connection: keep-alive\r\n"
                f"\r\n"
            ).encode() + body
        else:
            result.file_content = bytes(data)

        return result

    def splice(self, inp1: AirDropInput, inp2: AirDropInput) -> AirDropInput:
        """Splice two inputs together (AFL-style).

        V15: For Discover/Ask, splice encoded bplist bytes. For Upload,
        splice file_content. For raw_bytes, splice those directly.
        """
        result = copy.deepcopy(inp1)
        result.origin = "splice"
        result.parent_id = inp1.fingerprint()
        result.mutation_log.append("splice")

        # Determine best byte representation to splice
        if inp1.raw_bytes and inp2.raw_bytes:
            data1 = bytearray(inp1.raw_bytes)
            data2 = bytearray(inp2.raw_bytes)
            if data1 and data2:
                split1 = random.randint(0, len(data1))
                split2 = random.randint(0, len(data2))
                result.raw_bytes = bytes(data1[:split1] + data2[split2:])
            return result

        # V15: Splice bplist-encoded plists for Discover/Ask
        if (inp1.endpoint in ("Discover", "Ask") and inp1.plist_data and
                inp2.plist_data):
            import plistlib
            try:
                b1 = bytearray(plistlib.dumps(inp1.plist_data, fmt=plistlib.FMT_BINARY))
                b2 = bytearray(plistlib.dumps(inp2.plist_data, fmt=plistlib.FMT_BINARY))
                if b1 and b2:
                    split1 = random.randint(0, len(b1))
                    split2 = random.randint(0, len(b2))
                    spliced = bytes(b1[:split1] + b2[split2:])
                    path = f"/{result.endpoint}"
                    result.raw_bytes = (
                        f"POST {path} HTTP/1.1\r\n"
                        f"Host: localhost\r\n"
                        f"Content-Type: application/octet-stream\r\n"
                        f"Content-Length: {len(spliced)}\r\n"
                        f"Connection: keep-alive\r\n"
                        f"\r\n"
                    ).encode() + spliced
                    return result
            except Exception:
                pass

        # Fallback: splice file_content
        data1 = bytearray(inp1.file_content)
        data2 = bytearray(inp2.file_content)

        if not data1 or not data2:
            return result

        # Pick a splice point in each
        split1 = random.randint(0, len(data1))
        split2 = random.randint(0, len(data2))

        spliced = data1[:split1] + data2[split2:]
        result.file_content = bytes(spliced)
        return result

    def _apply_op(self, data: bytearray, op: str) -> bytearray:
        """Apply a single havoc operation."""
        if not data:
            return data

        if op == "bitflip":
            pos = random.randint(0, len(data) - 1)
            bit = random.randint(0, 7)
            data[pos] ^= (1 << bit)

        elif op == "byteflip":
            pos = random.randint(0, len(data) - 1)
            data[pos] ^= 0xFF

        elif op == "arith8":
            pos = random.randint(0, len(data) - 1)
            val = random.randint(1, 35)
            if random.random() < 0.5:
                data[pos] = (data[pos] + val) & 0xFF
            else:
                data[pos] = (data[pos] - val) & 0xFF

        elif op == "arith16":
            if len(data) >= 2:
                pos = random.randint(0, len(data) - 2)
                val = struct.unpack(">H", data[pos:pos + 2])[0]
                delta = random.randint(1, 35)
                if random.random() < 0.5:
                    val = (val + delta) & 0xFFFF
                else:
                    val = (val - delta) & 0xFFFF
                data[pos:pos + 2] = struct.pack(">H", val)

        elif op == "arith32":
            if len(data) >= 4:
                pos = random.randint(0, len(data) - 4)
                val = struct.unpack(">I", data[pos:pos + 4])[0]
                delta = random.randint(1, 35)
                if random.random() < 0.5:
                    val = (val + delta) & 0xFFFFFFFF
                else:
                    val = (val - delta) & 0xFFFFFFFF
                data[pos:pos + 4] = struct.pack(">I", val)

        elif op == "interesting8":
            pos = random.randint(0, len(data) - 1)
            data[pos] = random.choice(INTERESTING_8)

        elif op == "interesting16":
            if len(data) >= 2:
                pos = random.randint(0, len(data) - 2)
                val = random.choice(INTERESTING_16)
                if random.random() < 0.5:
                    data[pos:pos + 2] = struct.pack(">H", val)
                else:
                    data[pos:pos + 2] = struct.pack("<H", val)

        elif op == "interesting32":
            if len(data) >= 4:
                pos = random.randint(0, len(data) - 4)
                val = random.choice(INTERESTING_32)
                if random.random() < 0.5:
                    data[pos:pos + 4] = struct.pack(">I", val)
                else:
                    data[pos:pos + 4] = struct.pack("<I", val)

        elif op == "random_byte":
            pos = random.randint(0, len(data) - 1)
            data[pos] = random.randint(0, 255)

        elif op == "delete_block":
            if len(data) > 1:
                block_len = random.randint(1, min(len(data) // 2, 1024))
                pos = random.randint(0, len(data) - block_len)
                del data[pos:pos + block_len]

        elif op == "insert_block":
            pos = random.randint(0, len(data))
            block_len = random.randint(1, 1024)
            fill = random.choice([
                bytes([random.randint(0, 255)] * block_len),
                b"\x00" * block_len,
                b"\xff" * block_len,
                bytes(random.randint(0, 255) for _ in range(block_len)),
            ])
            data[pos:pos] = fill[:block_len]

        elif op == "overwrite_block":
            block_len = random.randint(1, min(len(data), 1024))
            pos = random.randint(0, max(0, len(data) - block_len))
            fill = bytes(random.randint(0, 255) for _ in range(block_len))
            data[pos:pos + block_len] = fill

        elif op == "duplicate_block":
            if len(data) > 1:
                block_len = random.randint(1, min(len(data) // 2, 512))
                src = random.randint(0, len(data) - block_len)
                dst = random.randint(0, len(data))
                block = bytes(data[src:src + block_len])
                data[dst:dst] = block

        elif op == "dict_insert":
            token = random.choice(self.dictionary)
            pos = random.randint(0, len(data))
            if random.random() < 0.5:
                # Insert
                data[pos:pos] = token
            else:
                # Overwrite
                end = min(pos + len(token), len(data))
                data[pos:end] = token[:end - pos]

        elif op == "shuffle_block":
            if len(data) > 4:
                block_len = random.randint(2, min(len(data) // 2, 64))
                pos = random.randint(0, len(data) - block_len)
                block = list(data[pos:pos + block_len])
                random.shuffle(block)
                data[pos:pos + block_len] = bytes(block)

        elif op == "splice_block":
            # Self-splice: copy a block from one part to another
            if len(data) > 4:
                block_len = random.randint(1, min(len(data) // 4, 256))
                src = random.randint(0, len(data) - block_len)
                dst = random.randint(0, len(data) - block_len)
                data[dst:dst + block_len] = data[src:src + block_len]

        # Cap maximum size to prevent OOM
        if len(data) > 10 * 1024 * 1024:  # 10MB
            data = data[:10 * 1024 * 1024]

        return data
