# ============================================================================
# Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
#          AirDrop and Android Quick Share Proximity Transfer Protocols
# Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
# Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
# ============================================================================
"""
Plist-layer mutator for AirDrop protocol.

Understands AirDrop's binary plist structure and applies
semantically meaningful mutations:
  - Field type confusion (string→int, dict→string, etc.)
  - Value boundary testing (INT64_MAX, empty strings, long strings)
  - Key injection/removal
  - Nested structure bombing
  - Format string injection
  - Path traversal in filenames
  - TransferID manipulation
"""

from __future__ import annotations

import copy
import os
import random
import uuid
from typing import Any

from ..core.corpus import AirDropInput


# ─── Interesting values by type ───────────────────────────────

INTERESTING_STRINGS = [
    "",
    "\x00",
    "\x00" * 100,
    "A" * 256,
    "A" * 4096,
    "A" * 65536,
    "A" * 1048576,    # 1MB string
    "%n%n%n%n%n%n",
    "%s%s%s%s%s%s",
    "%x" * 100,
    "%p" * 100,
    "../../../etc/passwd",
    "..\\..\\..\\windows\\system32\\config\\sam",
    "/../../../etc/shadow",
    "./../../../../tmp/pwned",
    "/dev/null",
    "/dev/urandom",
    "file:///etc/passwd",
    "<script>alert(1)</script>",
    "{{7*7}}",
    "${7*7}",
    "$(id)",
    "`id`",
    "\r\nInjected-Header: value\r\n",
    "\r\n\r\nHTTP/1.1 200 OK\r\n",
    "\x00\x01\x02\x03\x04\x05",
    "\xff" * 100,
    "com.apple.sharingd",
    "com.apple.SpringBoard",
    "com.apple.mobilesafari",
    "NSSharingService",
    "." * 1000,
    "/" * 1000,
    "AAAA" + "\x41\x41\x41\x41" * 1000,
]

INTERESTING_INTS = [
    -1, 0, 1, 2, 127, 128, 255, 256,
    32767, 32768, 65535, 65536,
    0x7FFFFFFF, 0x80000000, 0xFFFFFFFF,
    0x7FFFFFFFFFFFFFFF,  # INT64_MAX
    -0x80000000,
    -0x7FFFFFFFFFFFFFFF, # INT64_MIN+1  
    0x100000000,  # 2^32
    0x10000000000,  # > 2^32
]

INTERESTING_BYTES = [
    b"",
    b"\x00",
    b"\x00" * 100,
    b"\xff" * 100,
    b"\xff" * 65536,
    b"\xde\xad\xbe\xef",
    b"\x00\x00\x00\x00",
    b"bplist00",  # plist magic
    bytes(range(256)),
]

# AirDrop-specific field names that matter
AIRDROP_ASK_FIELDS = [
    "TransferID", "TransferType", "SenderComputerName", "BundleID",
    "SenderModelName", "SenderID", "ConvertMediaFormats", "Files", "Items",
]

AIRDROP_FILE_FIELDS = [
    "FileName", "FileType", "FileSize", "FileBomPath",
    "FileIsDirectory", "ShouldConvertMediaFormats",
]


# ─── Value Mutators ──────────────────────────────────────────

def mutate_value(value: Any, depth: int = 0) -> Any:
    """Mutate a single plist value with type-aware strategies."""
    if depth > 6:
        return value

    if isinstance(value, str):
        return _mutate_string(value)
    elif isinstance(value, int):
        return _mutate_int(value)
    elif isinstance(value, bool):
        return _mutate_bool(value)
    elif isinstance(value, float):
        return _mutate_float(value)
    elif isinstance(value, bytes):
        return _mutate_bytes(value)
    elif isinstance(value, dict):
        return _mutate_dict(value, depth)
    elif isinstance(value, list):
        return _mutate_list(value, depth)
    else:
        return value


def _mutate_string(s: str) -> Any:
    """Mutate a string value (may return non-string for type confusion)."""
    op = random.choice([
        "interesting", "bitflip", "extend", "truncate",
        "type_confuse", "format_str", "path_traversal",
        "null_inject", "unicode", "nfc_nfd",
    ])

    if op == "interesting":
        return random.choice(INTERESTING_STRINGS)
    elif op == "bitflip":
        if not s:
            return s
        buf = bytearray(s.encode("utf-8", errors="surrogatepass"))
        pos = random.randint(0, len(buf) - 1)
        buf[pos] ^= (1 << random.randint(0, 7))
        return buf.decode("utf-8", errors="replace")
    elif op == "extend":
        return s + "A" * random.choice([100, 1000, 10000])
    elif op == "truncate":
        if len(s) > 1:
            return s[:random.randint(0, len(s) - 1)]
        return ""
    elif op == "type_confuse":
        return random.choice([0, -1, True, b"\xff", [], {}, None])
    elif op == "format_str":
        return random.choice(["%n%n%n", "%s%s%s", "%x" * 50, "%p" * 50])
    elif op == "path_traversal":
        return random.choice([
            "../" * random.randint(1, 20) + "etc/passwd",
            "./" + "../" * 10 + "tmp/pwned",
            "/dev/null",
            "/etc/shadow",
            "..%2F" * 10 + "etc/passwd",
        ])
    elif op == "null_inject":
        if s:
            pos = random.randint(0, len(s))
            return s[:pos] + "\x00" + s[pos:]
        return "\x00"
    elif op == "unicode":
        # Avoid surrogate range U+D800-U+DFFF (not valid for UTF-8 encoding)
        def _rand_unicode():
            cp = random.randint(0x80, 0xFFFF)
            while 0xD800 <= cp <= 0xDFFF:
                cp = random.randint(0x80, 0xFFFF)
            return chr(cp)
        return "".join(_rand_unicode() for _ in range(random.randint(10, 500)))
    elif op == "nfc_nfd":
        # V12: Unicode normalization confusion — NFC vs NFD filenames
        # macOS HFS+ and APFS handle normalization differently.
        # Sending NFD-decomposed filenames when receiver expects NFC can
        # cause path confusion, double-free, or sandbox escapes.
        import unicodedata
        if s:
            form = random.choice(["NFC", "NFD", "NFKC", "NFKD"])
            return unicodedata.normalize(form, s)
        return unicodedata.normalize("NFD", "t\u00e9st.txt")  # tést.txt decomposed
    return s


def _mutate_int(n: int) -> Any:
    op = random.choice(["interesting", "boundary", "type_confuse", "arithmetic"])
    if op == "interesting":
        return random.choice(INTERESTING_INTS)
    elif op == "boundary":
        return n + random.choice([-1, 0, 1, -128, 127, -32768, 32767])
    elif op == "type_confuse":
        return random.choice(["string", True, b"\x00", [], {}, 3.14])
    elif op == "arithmetic":
        return n * random.choice([0, -1, 2, 256, 65536])
    return n


def _mutate_bool(b: bool) -> Any:
    op = random.choice(["flip", "type_confuse"])
    if op == "flip":
        return not b
    return random.choice([0, 1, "true", "false", [], None])


def _mutate_float(f: float) -> Any:
    return random.choice([
        0.0, -0.0, float("inf"), float("-inf"), float("nan"),
        1e308, -1e308, 1e-308, f * -1, f + 0.001,
    ])


def _mutate_bytes(data: bytes) -> Any:
    op = random.choice(["interesting", "bitflip", "extend", "type_confuse"])
    if op == "interesting":
        return random.choice(INTERESTING_BYTES)
    elif op == "bitflip":
        if not data:
            return data
        buf = bytearray(data)
        pos = random.randint(0, len(buf) - 1)
        buf[pos] ^= (1 << random.randint(0, 7))
        return bytes(buf)
    elif op == "extend":
        return data + b"\xff" * random.choice([100, 1000, 10000])
    elif op == "type_confuse":
        return random.choice(["string", 0, True, [], {}])
    return data


def _mutate_dict(d: dict, depth: int) -> Any:
    op = random.choice([
        "mutate_value", "add_key", "remove_key",
        "type_confuse", "nested_bomb", "duplicate",
    ])

    mutated = copy.deepcopy(d)

    if op == "mutate_value" and mutated:
        key = random.choice(list(mutated.keys()))
        mutated[key] = mutate_value(mutated[key], depth + 1)
    elif op == "add_key":
        mutated["FUZZ_" + str(random.randint(0, 9999))] = random.choice([
            "A" * 1000, 0, True, b"\xff" * 100, [], {},
        ])
    elif op == "remove_key" and mutated:
        key = random.choice(list(mutated.keys()))
        del mutated[key]
    elif op == "type_confuse":
        return random.choice(["string", 42, [1, 2, 3], b"\xff", True])
    elif op == "nested_bomb":
        inner = {}
        for _ in range(random.randint(10, 40)):
            inner = {"nested": inner}
        mutated["BOMB"] = inner
    elif op == "duplicate":
        if mutated:
            key = random.choice(list(mutated.keys()))
            mutated[key + "_dup"] = mutated[key]

    return mutated


def _mutate_list(lst: list, depth: int) -> Any:
    op = random.choice([
        "add", "remove", "mutate_element", "duplicate",
        "huge", "type_confuse", "nested_bomb",
    ])

    mutated = list(lst)

    if op == "add":
        mutated.append(random.choice(["fuzz", 0, b"\xff", {}, []]))
    elif op == "remove" and mutated:
        del mutated[random.randint(0, len(mutated) - 1)]
    elif op == "mutate_element" and mutated:
        idx = random.randint(0, len(mutated) - 1)
        mutated[idx] = mutate_value(mutated[idx], depth + 1)
    elif op == "duplicate" and mutated:
        mutated.extend(mutated * random.randint(2, 50))
    elif op == "huge":
        mutated = [{"x": "y"}] * random.choice([100, 1000, 10000])
    elif op == "type_confuse":
        return random.choice(["string", 42, {}, b"\xff"])
    elif op == "nested_bomb":
        inner = []
        for _ in range(random.randint(10, 40)):
            inner = [inner]
        mutated.append(inner)

    return mutated


# ─── Top-level Plist Mutator ─────────────────────────────────

class PlistMutator:
    """Protocol-aware plist mutator for AirDrop."""

    # Dictionary tokens: known AirDrop keys and values that trigger
    # specific code paths in sharingd. Injecting these into random
    # positions exercises parser branches unreachable by random mutation.
    DICT_KEYS = [
        "SenderRecordData", "SenderModelName", "SenderComputerName",
        "SenderID", "TransferID", "BundleID", "ConvertMediaFormats",
        "Files", "Items", "FileIcon", "SenderIsMe", "ReceiverComputerName",
        "TransferVersion", "TotalBytesKey", "FileName", "FileType",
        "FileBomPath", "FileIsDirectory", "ShouldConvertMediaFormats",
        "MediaFormats", "Flags", "UTI", "Icon", "Subtitle",
        "UserActivityType", "WebURL", "AppClipURL", "SharingStyle",
    ]
    DICT_VALUES = [
        True, False, 0, -1, 0x7FFFFFFFFFFFFFFF, 0xFFFFFFFFFEC00000,
        "", "A" * 65536, b"\x00" * 100, b"\xff" * 100,
        [], {}, [{}], [{"FileName": "../../../etc/passwd"}],
        "public.data", "com.apple.package", "public.image",
        "com.apple.mobilesafari", "com.apple.sharingd",
    ]

    def mutate(self, inp: AirDropInput, num_mutations: int = 1) -> AirDropInput:
        """Apply plist-level mutations to an AirDropInput."""
        result = copy.deepcopy(inp)
        result.origin = "mutated"
        result.parent_id = inp.fingerprint()

        if not result.plist_data:
            return result

        for _ in range(num_mutations):
            # If a prior mutation replaced plist_data with a non-dict
            # (e.g., type_confuse_all), further dict mutations are invalid.
            if not isinstance(result.plist_data, dict):
                break

            strategy = random.choice([
                "field_mutate", "field_remove", "field_add",
                "type_confuse_all", "file_entry_mutate",
                "transfer_id_mutate", "bundle_id_mutate",
                "dict_inject",
                "semantic_conflict",   # V6: contradictory field combos
                "field_explosion",     # V6: unbounded field sizes
                "apple_internal",      # V12: inject Apple-internal/private keys
                "timing_race",         # V12: state machine TOCTOU patterns
            ])
            result.mutation_log.append(f"plist:{strategy}")

            if strategy == "field_mutate":
                keys = list(result.plist_data.keys())
                if keys:
                    key = random.choice(keys)
                    result.plist_data[key] = mutate_value(result.plist_data[key])

            elif strategy == "field_remove":
                keys = list(result.plist_data.keys())
                if keys:
                    key = random.choice(keys)
                    del result.plist_data[key]

            elif strategy == "field_add":
                result.plist_data["FUZZ_" + str(random.randint(0, 9999))] = (
                    random.choice(["A" * 1000, -1, True, b"\xff" * 100])
                )

            elif strategy == "type_confuse_all":
                # Replace entire plist with a wrong type
                result.plist_data = random.choice([
                    "just a string",
                    42,
                    [1, 2, 3],
                    True,
                ])

            elif strategy == "file_entry_mutate":
                # Mutate within Files array
                files = result.plist_data.get("Files", [])
                if files and isinstance(files, list):
                    idx = random.randint(0, len(files) - 1)
                    if isinstance(files[idx], dict):
                        fkeys = list(files[idx].keys())
                        if fkeys:
                            fkey = random.choice(fkeys)
                            files[idx][fkey] = mutate_value(files[idx][fkey])

            elif strategy == "transfer_id_mutate":
                tid = result.plist_data.get("TransferID")
                if isinstance(tid, dict):
                    tid["id"] = random.choice([
                        "", "\x00" * 36, "A" * 1000,
                        str(uuid.uuid4()), "00000000-0000-0000-0000-000000000000",
                        "../../../etc/passwd",
                    ])
                elif tid is not None:
                    result.plist_data["TransferID"] = random.choice([
                        0, "string", [], None,
                    ])

            elif strategy == "bundle_id_mutate":
                result.plist_data["BundleID"] = random.choice([
                    "", "com.apple.sharingd", "com.apple.SpringBoard",
                    "../../../bin/sh", "A" * 10000,
                    "com.apple.finder\x00injected",
                ])

            elif strategy == "dict_inject":
                # Inject known AirDrop dictionary key with an interesting value
                key = random.choice(self.DICT_KEYS)
                value = random.choice(self.DICT_VALUES)
                result.plist_data[key] = copy.deepcopy(value) if isinstance(value, (list, dict)) else value
            elif strategy == "format_confuse":
                # V15: Handled as post-processing step (see end of method).
                # This branch kept for backwards compat if old inputs trigger it.
                pass

            elif strategy == "semantic_conflict":
                # V6: Generate contradictory field combinations that stress
                # error handling paths in sharingd.
                conflict = random.choice([
                    "dir_with_size",       # FileIsDirectory=True but FileSize>0
                    "negative_totalbytes", # TotalBytes as negative
                    "files_count_mismatch",# Files[] items vs actual CPIO entries
                    "zero_filesize_data",  # FileSize=0 but CPIO has data
                    "huge_filecount",      # Files[] with thousands of entries
                    "convert_nonmedia",    # ConvertMediaFormats=True, non-media file
                    "transfer_type_conflict", # TransferType says URL but has Files
                    "duplicate_filenames", # Same FileName in multiple Files entries
                    "empty_required",      # Required fields set to empty
                ])
                result.mutation_log.append(f"plist:conflict:{conflict}")

                if conflict == "dir_with_size":
                    result.plist_data.setdefault("Files", [])
                    if isinstance(result.plist_data.get("Files"), list):
                        result.plist_data["Files"] = [{
                            "FileName": "Documents",
                            "FileType": "public.folder",
                            "FileSize": random.choice([1000000, 0xFFFFFFFF, -1]),
                            "FileBomPath": "./Documents",
                            "FileIsDirectory": True,
                        }]

                elif conflict == "negative_totalbytes":
                    result.plist_data["TotalBytes"] = random.choice([
                        -1, -0x80000000, -0x7FFFFFFFFFFFFFFF,
                        0xFFFFFFFFFFFFFFFF,  # wraps to -1 as signed
                    ])

                elif conflict == "files_count_mismatch":
                    # Claim many files in plist but CPIO will only have one
                    result.plist_data["Files"] = [
                        {
                            "FileName": f"file_{i}.txt",
                            "FileType": "public.data",
                            "FileSize": 100,
                            "FileBomPath": f"./file_{i}.txt",
                            "FileIsDirectory": False,
                        }
                        for i in range(random.choice([10, 50, 100]))  # V8: capped from 1000
                    ]

                elif conflict == "zero_filesize_data":
                    if isinstance(result.plist_data.get("Files"), list) and result.plist_data["Files"]:
                        for f in result.plist_data["Files"]:
                            if isinstance(f, dict):
                                f["FileSize"] = 0

                elif conflict == "huge_filecount":
                    result.plist_data["Files"] = [
                        {"FileName": f"f{i}", "FileSize": 0, "FileIsDirectory": False}
                        for i in range(random.choice([100, 500, 5000]))
                    ]

                elif conflict == "convert_nonmedia":
                    result.plist_data["ConvertMediaFormats"] = True
                    if isinstance(result.plist_data.get("Files"), list):
                        for f in result.plist_data.get("Files", []):
                            if isinstance(f, dict):
                                f["FileType"] = random.choice([
                                    "public.data", "com.adobe.pdf",
                                    "public.executable", "com.apple.property-list",
                                ])
                                f["ShouldConvertMediaFormats"] = True

                elif conflict == "transfer_type_conflict":
                    result.plist_data["TransferType"] = {"url": {}}
                    result.plist_data["Files"] = [{
                        "FileName": "test.txt",
                        "FileSize": 100,
                        "FileIsDirectory": False,
                    }]
                    result.plist_data["Items"] = [
                        {"url": "https://evil.com/" + "A" * 10000}
                    ]

                elif conflict == "duplicate_filenames":
                    name = "collision.txt"
                    result.plist_data["Files"] = [
                        {"FileName": name, "FileSize": i * 100,
                         "FileBomPath": f"./{name}", "FileIsDirectory": False}
                        for i in range(random.choice([2, 10, 30]))  # V8: capped from 50
                    ]

                elif conflict == "empty_required":
                    for key in ["SenderComputerName", "BundleID", "TransferID",
                                "SenderID", "SenderModelName"]:
                        if key in result.plist_data:
                            result.plist_data[key] = random.choice(["", b"", 0, None, []])

            elif strategy == "field_explosion":
                # V6: Exploit the confirmed lack of field size limits.
                # RE confirmed no bounds on string/data/array fields.
                target = random.choice([
                    "huge_sender_name",
                    "huge_record_data",
                    "huge_bundle_id",
                    "many_fields",
                    "huge_icon",
                    "nested_plist_bomb",
                ])
                result.mutation_log.append(f"plist:explosion:{target}")

                if target == "huge_sender_name":
                    result.plist_data["SenderComputerName"] = "X" * random.choice([
                        256, 1024, 4096,  # V8: capped — was up to 256KB
                    ])
                elif target == "huge_record_data":
                    # RE: HTTP 500 at ~1,044,994 byte threshold
                    size = random.choice([
                        1000, 5000, 10000,  # V8: capped — was up to 200KB
                    ])
                    result.plist_data["SenderRecordData"] = b"\x30\x82" + b"\x00" * size
                elif target == "huge_bundle_id":
                    result.plist_data["BundleID"] = "com.apple." + "x" * random.choice([
                        256, 1024, 4096,  # V8: capped — was up to 64KB
                    ])
                elif target == "many_fields":
                    for i in range(random.choice([50, 100, 200])):
                        result.plist_data[f"Fuzz_{i}"] = b"\x41" * 100
                elif target == "huge_icon":
                    # FileIcon/SmallFileIcon — no image validation confirmed by RE
                    size = random.choice([0x400, 0x1000, 0x4000])  # V8: 1KB-16KB (was 16KB-256KB)
                    result.plist_data["FileIcon"] = b"\x89PNG\r\n\x1a\n" + b"\x00" * size
                    result.plist_data["SmallFileIcon"] = b"\xff\xd8\xff\xe0" + b"\x00" * size
                elif target == "nested_plist_bomb":
                    # Deeply nested dict structure
                    # Keep moderate depth to avoid Python recursion limit on deepcopy
                    inner = {"leaf": True}
                    for _ in range(random.choice([50, 100, 200])):
                        inner = {"n": inner}
                    result.plist_data["BOMB"] = inner

            elif strategy == "apple_internal":
                # V12: Inject Apple-internal/private keys that may trigger
                # hidden code paths in sharingd. Found via RE of sharingd
                # string table and com.apple.sharing.* defaults.
                internal_kv = random.choice([
                    # Debug/internal flags
                    ("SFAirDropDebugMode", True),
                    ("SFAirDropAllowHTTP", True),
                    ("SFAirDropSkipValidation", True),
                    ("SFAirDropSkipCertificateValidation", True),
                    ("SFAirDropForceAccept", True),
                    ("_internal_override", True),
                    ("_debug", 1),
                    # Proximity/BLE fields (NearbyInfo extensions)
                    ("NearbyInfoVersion", random.randint(0, 255)),
                    ("NearbyInfoActionCode", random.randint(0, 15)),
                    ("NearbyInfoStatusFlags", random.randint(0, 0xFFFF)),
                    # NameHash / DeviceHash confusion
                    ("SenderNameHash", b"\x00" * random.choice([2, 4, 8])),
                    ("SenderDeviceHash", b"\x00" * random.choice([2, 4, 8])),
                    # Transfer continuation tokens
                    ("TransferContinuationToken", os.urandom(32) if random.random() < 0.5 else "A" * 1000),
                    ("TransferResumeData", os.urandom(64)),
                    # Receiver-side fields injected from sender (type confusion)
                    ("ReceiverMediaCapabilities", {"SupportsHEIF": True, "SupportsHEVC": True}),
                    ("ReceiverEdPKData", os.urandom(32)),
                    ("ReceiverDeviceIRKData", os.urandom(16)),
                    # App clip / web URL (triggers URL validation path)
                    ("AppClipURL", "https://evil.com/" + "A" * random.choice([100, 1000])),
                    ("WebURL", "javascript:alert(1)"),
                    ("WebURL", "file:///etc/passwd"),
                    ("SharingStyle", random.randint(0, 10)),
                    ("UserActivityType", "com.apple.sharingd." + "A" * 200),
                ])
                result.plist_data[internal_kv[0]] = internal_kv[1]
                result.mutation_log.append(f"plist:apple_internal:{internal_kv[0]}")

            elif strategy == "timing_race":
                # V12: TOCTOU / state machine confusion patterns.
                # AirDrop has a strict state machine: Discover → Ask → Upload.
                # Sending out-of-order or concurrent-state fields can confuse
                # sharingd's session tracking code.
                race = random.choice([
                    "upload_fields_in_discover",
                    "discover_fields_in_upload",
                    "cancel_during_ask",
                    "duplicate_transfer_id",
                    "mixed_transfer_types",
                ])
                result.mutation_log.append(f"plist:timing_race:{race}")

                if race == "upload_fields_in_discover":
                    # Inject Upload-specific fields into a Discover request
                    result.plist_data["Files"] = [{
                        "FileName": "sneaky.txt",
                        "FileType": "public.data",
                        "FileSize": 100,
                        "FileBomPath": "./sneaky.txt",
                        "FileIsDirectory": False,
                    }]
                    result.plist_data["TotalBytes"] = 100
                    result.plist_data["TransferID"] = {"id": str(uuid.uuid4()).upper()}
                    result.plist_data["TransferType"] = {"files": {}}

                elif race == "discover_fields_in_upload":
                    # Inject Discover-specific fields into what looks like Upload
                    result.plist_data["SenderRecordData"] = b"\x30\x82\x01\x00" + b"\x00" * 260
                    result.plist_data["SenderCapabilities"] = 7
                    result.plist_data["SenderPseudonym"] = b"\x00" * 32

                elif race == "cancel_during_ask":
                    # Claim to cancel a transfer that's simultaneously being offered
                    tid = str(uuid.uuid4()).upper()
                    result.plist_data["TransferID"] = {"id": tid}
                    result.plist_data["TransferCancelled"] = True
                    result.plist_data["TransferDone"] = True
                    result.plist_data["Files"] = [{
                        "FileName": "cancel_race.txt",
                        "FileType": "public.data",
                        "FileSize": 100,
                    }]

                elif race == "duplicate_transfer_id":
                    # Use a fixed well-known transfer ID to collide with
                    # any existing session (UAF potential)
                    result.plist_data["TransferID"] = {"id": "DEADBEEF-DEAD-BEEF-DEAD-BEEFDEADBEEF"}

                elif race == "mixed_transfer_types":
                    # Set contradictory transfer type
                    result.plist_data["TransferType"] = random.choice([
                        {"files": {}, "url": {}},           # both at once
                        {"unknown_type": {}},               # invalid type
                        "files",                            # string instead of dict
                        42,                                 # int instead of dict
                        [{"files": {}}],                    # array instead of dict
                    ])

        # V15: Post-mutation format_confuse pass (8% chance).
        # Applied AFTER all plist mutations so structured changes aren't lost.
        # Encodes the mutated plist in XML, OpenStep, or JSON format — the
        # CFPropertyList parser accepts all three via flag=0.
        # This exercises code paths unreachable with FMT_BINARY alone.
        if (isinstance(result.plist_data, dict) and result.raw_bytes is None
                and random.random() < 0.08):
            result = self._apply_format_confuse(result)

        return result

    def _apply_format_confuse(self, result: AirDropInput) -> AirDropInput:
        """Encode the plist body in a non-binary format (XML, OpenStep, JSON).

        CFPropertyListCreateWithData with flag 0 auto-detects the format.
        By sending XML/OpenStep/JSON plists we exercise different parser
        code paths in CoreFoundation.
        """
        fmt = random.choice(["xml", "openstep", "json_like"])
        pdata = result.plist_data
        result.mutation_log.append(f"plist:format_confuse:{fmt}")

        if fmt == "xml":
            try:
                import plistlib
                body = plistlib.dumps(pdata, fmt=plistlib.FMT_XML)
            except Exception:
                body = b'<?xml version="1.0"?>\n<plist version="1.0"><dict/></plist>'
        elif fmt == "openstep":
            parts = []
            for k, v in pdata.items():
                if isinstance(v, str):
                    parts.append(f'"{k}" = "{v}";')
                elif isinstance(v, bool):
                    parts.append(f'"{k}" = {str(v).lower()};')
                elif isinstance(v, int):
                    parts.append(f'"{k}" = "{v}";')
            body = ("{\n" + "\n".join(parts) + "\n}").encode("utf-8")
        else:  # json_like
            import json
            try:
                import base64
                json_safe = {}
                for k, v in pdata.items():
                    if isinstance(v, bytes):
                        json_safe[k] = base64.b64encode(v).decode()
                    elif isinstance(v, dict):
                        json_safe[k] = {
                            sk: (sv.decode() if isinstance(sv, bytes) else sv)
                            for sk, sv in v.items()
                        } if all(isinstance(sv, (str, int, bool, bytes)) for sv in v.values()) else str(v)
                    else:
                        json_safe[k] = v
                body = json.dumps(json_safe).encode()
            except Exception:
                body = b'{"SenderComputerName":"Mac"}'

        path = f"/{result.endpoint}"
        result.raw_bytes = (
            f"POST {path} HTTP/1.1\r\n"
            f"Host: localhost\r\n"
            f"Content-Type: application/octet-stream\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: keep-alive\r\n"
            f"\r\n"
        ).encode() + body
        return result