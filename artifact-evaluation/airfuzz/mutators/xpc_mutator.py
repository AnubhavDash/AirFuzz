# ============================================================================
# Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
#          AirDrop and Android Quick Share Proximity Transfer Protocols
# Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
# Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
# ============================================================================
"""
XPC-layer mutator for AirDrop protocol.

Targets sharingd's XPC/Mach IPC interface with mutations specific
to XPC message handling that plists can't represent:

  - XPC type confusion (send wrong XPC type for expected key)
  - XPC dictionary structure manipulation (missing/extra keys)
  - XPC-specific value types: xpc_fd, xpc_shmem, xpc_endpoint, xpc_uuid
  - NSSecureCoding boundary violations (wrong class types)
  - XPC message size extremes (huge dictionaries, empty messages)
  - Service/method name fuzzing (wrong entrypoints)
  - XPC connection semantics abuse (double-resume, premature invalidate)
  - Mach message header corruption

Attack surface:
  sharingd exposes NSXPC interfaces that use NSSecureCoding for type-safe
  deserialization. The XPC handler methods (handleDiscoverRequestWithData:,
  handleAskRequestWithData:, handleUploadRequestWithData:) receive raw
  NSData which is then plist-decoded internally. Mutations at the XPC
  layer can trigger bugs in:
    1. The XPC deserialization path (before plist parsing)
    2. NSSecureCoding class validation (allowedClasses mismatches)
    3. Mach message size validation
    4. XPC type coercion / type-confusion paths
    5. Service entitlement checks
"""

from __future__ import annotations

import copy
import os
import plistlib
import random
import struct
import uuid
from typing import Optional

from ..core.corpus import AirDropInput


# ─── XPC Type Tags (from libxpc wire format) ─────────────────

# XPC serialized types use these tags in the Mach message wire format
XPC_TYPE_NULL = 0x00001000
XPC_TYPE_BOOL = 0x00002000
XPC_TYPE_INT64 = 0x00003000
XPC_TYPE_UINT64 = 0x00004000
XPC_TYPE_DOUBLE = 0x00005000
XPC_TYPE_DATE = 0x00006000
XPC_TYPE_DATA = 0x00008000
XPC_TYPE_STRING = 0x00009000
XPC_TYPE_UUID = 0x0000A000
XPC_TYPE_FD = 0x0000B000
XPC_TYPE_SHMEM = 0x0000C000
XPC_TYPE_ARRAY = 0x0000E000
XPC_TYPE_DICT = 0x0000F000
XPC_TYPE_ERROR = 0x00010000
XPC_TYPE_CONNECTION = 0x00011000
XPC_TYPE_ENDPOINT = 0x00012000

# XPC wire format magic
XPC_MAGIC = 0x58504321  # "XPC!"
XPC_VERSION = 5

# ─── Interesting XPC Values ──────────────────────────────────

INTERESTING_XPC_INT64 = [
    0, 1, -1, 0x7FFFFFFFFFFFFFFF, -0x8000000000000000,
    0x100000000, -0x100000000, 0xFFFFFFFF, 0xDEADBEEF,
    255, 256, 65535, 65536, 0x80000000, -0x80000000,
]

INTERESTING_XPC_UINT64 = [
    0, 1, 0xFF, 0x100, 0xFFFF, 0x10000, 0xFFFFFFFF,
    0x100000000, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFE,
    0x7FFFFFFFFFFFFFFF, 0x8000000000000000,
]

INTERESTING_XPC_STRINGS = [
    "",
    "\x00",
    "A" * 4096,
    "A" * 65536,
    "../../../etc/passwd",
    "/dev/null",
    "%n%n%n%n",
    "com.apple.sharingd",
    "com.apple.sharing.airdrop.service",
    "com.apple.springboard",
    "handleDiscoverRequestWithData:completion:",
    "handleAskRequestWithData:completion:",
    "handleUploadRequestWithData:completion:",
    "NSKeyedArchiver",
    "NSSecureCoding",
]

# Keys expected by sharingd's XPC interface
SHARINGD_XPC_KEYS = [
    "data", "method", "request", "payload", "type",
    "version", "flags", "senderID", "transferID",
    "bundleID", "sessionID", "interface", "selector",
]

# Additional keys for NSXPC interface probing
NSXPC_PROBE_KEYS = [
    "$archiver", "$version", "$objects", "$top",
    "NS.keys", "NS.objects", "NS.data", "NS.string",
    "NSKeyedArchiveRootObjectKey",
    "root",
]

# Class names for NSSecureCoding confusion
NSSECURECODING_CLASSES = [
    "NSData", "NSString", "NSDictionary", "NSArray",
    "NSNumber", "NSDate", "NSURL", "NSNull",
    "NSMutableData", "NSMutableString", "NSMutableDictionary",
    "NSMutableArray", "NSSet", "NSMutableSet",
    "NSValue", "NSDecimalNumber", "NSOrderedSet",
    "NSUUID", "NSIndexSet", "NSAttributedString",
    # Apple private classes that might bypass allowedClasses
    "SFNode", "SFTransferSession", "SFOperation",
    "SFAirDropTransfer", "SDAirDropRequest",
    "SDSharingRequest", "SDAirDropDiscoveryInfo",
]

# Method selectors to fuzz
XPC_METHODS_FUZZ = [
    "handleDiscoverRequestWithData:completion:",
    "handleAskRequestWithData:completion:",
    "handleUploadRequestWithData:completion:",
    # Undocumented/internal selectors to probe
    "handleCancelTransfer:completion:",
    "handleRejectTransfer:completion:",
    "handleAcceptTransfer:completion:",
    "processMessage:reply:",
    "validateIdentity:completion:",
    "handleRequest:forSession:",
    "_handleInternalRequest:reply:",
    "performDiscovery:withOptions:",
]

# Service names to target
XPC_SERVICES_FUZZ = [
    "com.apple.sharing.airdrop.service",
    "com.apple.sharingd.nsxpc",
    "com.apple.sharing.sharesheet",
    # Probe other sharing services
    "com.apple.sharingd",
    "com.apple.sharing.airdrop",
    "com.apple.sharing.nearby",
    "com.apple.siri.sharing",
]


class XPCMutator:
    """XPC/Mach IPC protocol-aware mutator for sharingd fuzzing."""

    def mutate(self, inp: AirDropInput, num_mutations: int = 1) -> AirDropInput:
        """Apply XPC-level mutations."""
        result = copy.deepcopy(inp)
        result.origin = "mutated"
        result.parent_id = inp.fingerprint()

        for _ in range(num_mutations):
            strategy = random.choice([
                "xpc_type_confusion",
                "xpc_dict_keys",
                "xpc_method_fuzz",
                "xpc_service_fuzz",
                "xpc_nssecurecoding",
                "xpc_nskeyed_archive",
                "xpc_size_extreme",
                "xpc_nested_bomb",
                "xpc_fd_injection",
                "xpc_shmem_inject",
                "xpc_raw_mach_header",
                "xpc_wire_format_corrupt",
                "xpc_multi_method",
                "xpc_entitlement_probe",
                "xpc_null_values",
                "xpc_type_coercion",
            ])
            result.mutation_log.append(f"xpc:{strategy}")

            if strategy == "xpc_type_confusion":
                self._xpc_type_confusion(result)

            elif strategy == "xpc_dict_keys":
                self._xpc_dict_keys(result)

            elif strategy == "xpc_method_fuzz":
                self._xpc_method_fuzz(result)

            elif strategy == "xpc_service_fuzz":
                self._xpc_service_fuzz(result)

            elif strategy == "xpc_nssecurecoding":
                self._xpc_nssecurecoding(result)

            elif strategy == "xpc_nskeyed_archive":
                self._xpc_nskeyed_archive(result)

            elif strategy == "xpc_size_extreme":
                self._xpc_size_extreme(result)

            elif strategy == "xpc_nested_bomb":
                self._xpc_nested_bomb(result)

            elif strategy == "xpc_fd_injection":
                self._xpc_fd_injection(result)

            elif strategy == "xpc_shmem_inject":
                self._xpc_shmem_inject(result)

            elif strategy == "xpc_raw_mach_header":
                result.xpc_raw = self._xpc_raw_mach_header(result)

            elif strategy == "xpc_wire_format_corrupt":
                result.xpc_raw = self._xpc_wire_format_corrupt(result)

            elif strategy == "xpc_multi_method":
                self._xpc_multi_method(result)

            elif strategy == "xpc_entitlement_probe":
                self._xpc_entitlement_probe(result)

            elif strategy == "xpc_null_values":
                self._xpc_null_values(result)

            elif strategy == "xpc_type_coercion":
                self._xpc_type_coercion(result)

        return result

    # ─── XPC Type Confusion ──────────────────────────────────

    def _xpc_type_confusion(self, inp: AirDropInput):
        """Send wrong XPC types for expected plist keys.

        sharingd expects specific types for each plist key (e.g.,
        TransferID should be a dict, Files should be an array).
        Sending wrong types can trigger type-confusion bugs in
        the deserialization path.
        """
        if not inp.plist_data:
            inp.plist_data = {"SenderComputerName": "AirFuzz"}

        # Type confusion map: replace values with wrong types
        confusions = [
            # String → other types
            lambda: random.choice(INTERESTING_XPC_INT64),
            lambda: random.choice(INTERESTING_XPC_UINT64),
            lambda: random.choice([True, False]),
            lambda: b"\xde\xad\xbe\xef" * random.randint(1, 100),
            lambda: [1, 2, 3],
            lambda: {"nested": {"deep": "confusion"}},
            lambda: None,
            lambda: float("inf"),
            lambda: float("nan"),
            lambda: float("-inf"),
            lambda: 0.0,
            lambda: [],
            lambda: {},
        ]

        keys = list(inp.plist_data.keys())
        if not keys:
            keys = ["SenderComputerName"]
            inp.plist_data["SenderComputerName"] = "AirFuzz"

        target_key = random.choice(keys)
        confusion_fn = random.choice(confusions)
        try:
            new_val = confusion_fn()
            # plistlib can't encode None/inf/nan — handle gracefully
            if new_val is None:
                new_val = b""  # NSNull equivalent in plist
            elif isinstance(new_val, float) and (
                new_val != new_val or new_val == float("inf") or new_val == float("-inf")
            ):
                new_val = 0xDEADBEEF  # Fallback for non-finite floats
            inp.plist_data[target_key] = new_val
        except Exception:
            pass

    # ─── XPC Dictionary Key Mutations ────────────────────────

    def _xpc_dict_keys(self, inp: AirDropInput):
        """Manipulate the XPC dictionary keys."""
        if not inp.plist_data:
            inp.plist_data = {}

        action = random.choice([
            "inject_xpc_keys", "inject_nsxpc_keys", "remove_required",
            "duplicate_keys", "empty_key", "huge_key", "null_key",
        ])

        if action == "inject_xpc_keys":
            # Add XPC-internal keys that sharingd might not expect
            for _ in range(random.randint(1, 5)):
                key = random.choice(SHARINGD_XPC_KEYS + NSXPC_PROBE_KEYS)
                val = random.choice([
                    b"\x00" * random.randint(1, 1000),
                    "fuzz_" + str(random.randint(0, 99999)),
                    random.randint(-2**63, 2**63 - 1),
                    True,
                    [],
                    {},
                ])
                inp.plist_data[key] = val

        elif action == "inject_nsxpc_keys":
            # Inject NSKeyedArchiver structural keys
            inp.plist_data["$archiver"] = "NSKeyedArchiver"
            inp.plist_data["$version"] = random.choice([100000, 0, -1, 0x7FFFFFFF])
            inp.plist_data["$objects"] = [
                "$null",
                {"$class": random.choice(NSSECURECODING_CLASSES)},
            ]
            inp.plist_data["$top"] = {"root": 1}

        elif action == "remove_required":
            # Remove keys that sharingd needs, forcing error paths
            required_keys = ["SenderComputerName", "TransferID", "Files",
                             "BundleID", "SenderID"]
            present = [k for k in required_keys if k in inp.plist_data]
            if present:
                remove_key = random.choice(present)
                del inp.plist_data[remove_key]

        elif action == "duplicate_keys":
            # Binary plist can have duplicate keys — undefined behavior
            if inp.plist_data:
                key = random.choice(list(inp.plist_data.keys()))
                # Can't actually duplicate in dict, but we can set
                # a case-variant to confuse lookups
                variants = [key.lower(), key.upper(), key.capitalize(),
                            key + "\x00", " " + key, key + " "]
                inp.plist_data[random.choice(variants)] = inp.plist_data[key]

        elif action == "empty_key":
            inp.plist_data[""] = random.choice([
                "empty_key_value", b"\x00", 0, True, [], {}
            ])

        elif action == "huge_key":
            huge = "K" * random.choice([256, 4096, 65536])
            inp.plist_data[huge] = "huge_key_test"

        elif action == "null_key":
            inp.plist_data["\x00"] = "null_key"
            inp.plist_data["\x00\x00\x00"] = "triple_null_key"

    # ─── XPC Method/Selector Fuzzing ─────────────────────────

    def _xpc_method_fuzz(self, inp: AirDropInput):
        """Fuzz the XPC method name / selector.

        Sets xpc_method override so the executor sends to wrong handler.
        """
        inp.xpc_method = random.choice(XPC_METHODS_FUZZ)

    def _xpc_service_fuzz(self, inp: AirDropInput):
        """Target different XPC services."""
        inp.xpc_service = random.choice(XPC_SERVICES_FUZZ)

    # ─── NSSecureCoding Boundary Attacks ─────────────────────

    def _xpc_nssecurecoding(self, inp: AirDropInput):
        """Attack NSSecureCoding's allowedClasses validation.

        NSXPC uses NSSecureCoding to validate that deserialized objects
        match the expected types in the interface declaration. Sending
        unexpected class types can trigger:
          - Class-mismatch exceptions → potential DoS
          - Gadget chain execution via unexpected init methods
          - Memory corruption if validators are incomplete
        """
        # Build an NSKeyedArchiver payload with unexpected class
        target_class = random.choice(NSSECURECODING_CLASSES)

        action = random.choice([
            "wrong_class", "nested_class", "class_cluster",
            "missing_class", "protocol_object",
        ])

        if action == "wrong_class":
            # Replace plist with NSKeyedArchiver wrapping wrong class
            archive = {
                "$archiver": "NSKeyedArchiver",
                "$version": 100000,
                "$objects": [
                    "$null",
                    {
                        "$class": 2,
                        "NS.data": inp.file_content or b"\x00" * 100,
                    },
                    {
                        "$classname": target_class,
                        "$classes": [target_class, "NSObject"],
                    },
                ],
                "$top": {"root": 1},
            }
            inp.plist_data = archive

        elif action == "nested_class":
            # Deeply nested class references
            objects = ["$null"]
            for i in range(random.randint(5, 50)):
                cls = random.choice(NSSECURECODING_CLASSES)
                objects.append({
                    "$class": len(objects) + 1,
                    "NS.data": b"\x00" * random.randint(0, 100),
                    "nested": i - 1 if i > 0 else "$null",
                })
                objects.append({
                    "$classname": cls,
                    "$classes": [cls, "NSObject"],
                })
            archive = {
                "$archiver": "NSKeyedArchiver",
                "$version": 100000,
                "$objects": objects,
                "$top": {"root": 1},
            }
            inp.plist_data = archive

        elif action == "class_cluster":
            # Use class cluster names that might resolve differently
            cluster_classes = [
                "__NSCFString", "__NSCFNumber", "__NSCFBoolean",
                "__NSCFData", "__NSCFDictionary", "__NSCFArray",
                "__NSArrayI", "__NSDictionaryI", "__NSSetI",
                "__NSDate", "__NSURL", "__NSData0",
            ]
            cls = random.choice(cluster_classes)
            archive = {
                "$archiver": "NSKeyedArchiver",
                "$version": 100000,
                "$objects": [
                    "$null",
                    {"$class": 2, "NS.string": "fuzz_payload"},
                    {"$classname": cls, "$classes": [cls, "NSObject"]},
                ],
                "$top": {"root": 1},
            }
            inp.plist_data = archive

        elif action == "missing_class":
            # Reference a $class index that doesn't exist
            archive = {
                "$archiver": "NSKeyedArchiver",
                "$version": 100000,
                "$objects": [
                    "$null",
                    {
                        "$class": random.choice([99, 999, 0xFFFFFFFF, -1]),
                        "NS.data": b"\x00" * 100,
                    },
                ],
                "$top": {"root": 1},
            }
            inp.plist_data = archive

        elif action == "protocol_object":
            # Embed a "protocol object" that looks like an XPC endpoint
            archive = {
                "$archiver": "NSKeyedArchiver",
                "$version": 100000,
                "$objects": [
                    "$null",
                    {
                        "$class": 2,
                        "NS.data": struct.pack("<Q", random.randint(0, 2**64 - 1)),
                        "port": random.randint(0, 0xFFFFFFFF),
                    },
                    {
                        "$classname": "NSXPCConnection",
                        "$classes": ["NSXPCConnection", "NSObject"],
                    },
                ],
                "$top": {"root": 1},
            }
            inp.plist_data = archive

    # ─── NSKeyedArchiver Structural Attacks ──────────────────

    def _xpc_nskeyed_archive(self, inp: AirDropInput):
        """Generate malformed NSKeyedArchiver payloads.

        NSKeyedArchiver is the serialization format used by NSXPC
        for secure coding. Structural corruption here targets the
        unarchiver's internal state machine.
        """
        action = random.choice([
            "circular_ref", "huge_objects_array", "wrong_version",
            "missing_top", "invalid_object_refs", "type_mismatch_refs",
        ])

        if action == "circular_ref":
            # Self-referencing object graph (index refers to itself)
            inp.plist_data = {
                "$archiver": "NSKeyedArchiver",
                "$version": 100000,
                "$objects": [
                    "$null",
                    {"$class": 2, "self": 1, "parent": 1},  # ref → self
                    {"$classname": "NSMutableDictionary",
                     "$classes": ["NSMutableDictionary", "NSDictionary", "NSObject"]},
                ],
                "$top": {"root": 1},
            }

        elif action == "huge_objects_array":
            # $objects with many entries → allocation stress
            count = random.choice([1000, 10000, 100000])
            objects = ["$null"]
            for i in range(min(count, 5000)):  # Cap to avoid OOM in fuzzer
                objects.append(f"string_{i}")
            inp.plist_data = {
                "$archiver": "NSKeyedArchiver",
                "$version": 100000,
                "$objects": objects,
                "$top": {"root": 1},
            }

        elif action == "wrong_version":
            inp.plist_data = {
                "$archiver": "NSKeyedArchiver",
                "$version": random.choice([0, -1, 1, 99999, 0x7FFFFFFF, 200000]),
                "$objects": ["$null", "test"],
                "$top": {"root": 1},
            }

        elif action == "missing_top":
            inp.plist_data = {
                "$archiver": "NSKeyedArchiver",
                "$version": 100000,
                "$objects": ["$null", {"$class": 2}, {"$classname": "NSData", "$classes": ["NSData", "NSObject"]}],
                # Missing $top
            }

        elif action == "invalid_object_refs":
            # Object references pointing out of bounds
            bad_ref = random.choice([999, -1, 0x7FFFFFFF, 0])
            inp.plist_data = {
                "$archiver": "NSKeyedArchiver",
                "$version": 100000,
                "$objects": [
                    "$null",
                    {"$class": bad_ref, "NS.data": b"\x00" * 10},
                ],
                "$top": {"root": bad_ref},
            }

        elif action == "type_mismatch_refs":
            # $class reference points to a non-class object
            inp.plist_data = {
                "$archiver": "NSKeyedArchiver",
                "$version": 100000,
                "$objects": [
                    "$null",
                    {"$class": 2, "NS.data": b"\xDE\xAD"},
                    "NotAClassDict",  # $class ref should be a dict
                ],
                "$top": {"root": 1},
            }

    # ─── Size Extreme Mutations ──────────────────────────────

    def _xpc_size_extreme(self, inp: AirDropInput):
        """Test XPC message size boundaries."""
        action = random.choice([
            "empty", "minimal", "huge_plist", "huge_data_field",
            "many_fields", "single_huge_value",
        ])

        if action == "empty":
            inp.plist_data = {}

        elif action == "minimal":
            inp.plist_data = {"": ""}

        elif action == "huge_plist":
            # Many small fields
            inp.plist_data = {
                f"key_{i}": f"val_{i}" for i in range(random.randint(100, 5000))
            }

        elif action == "huge_data_field":
            size = random.choice([
                0x10000, 0x100000, 0x400000, 0x1000000,  # 64K, 1M, 4M, 16M
            ])
            # Don't actually allocate 16MB — use a pattern
            actual_size = min(size, 1024 * 1024)  # Cap at 1MB
            inp.plist_data["HugeData"] = b"\x41" * actual_size

        elif action == "many_fields":
            count = random.choice([50, 200, 1000])
            types = [
                lambda: random.randint(0, 2**63),
                lambda: os.urandom(random.randint(1, 100)),
                lambda: "S" * random.randint(1, 100),
                lambda: True,
                lambda: [1, 2, 3],
            ]
            inp.plist_data = {
                f"f{i}": random.choice(types)() for i in range(count)
            }

        elif action == "single_huge_value":
            # One extremely large string value
            inp.plist_data = {
                "SenderComputerName": "X" * random.choice([4096, 65536, 262144]),
            }

    # ─── Nested Structure Bombing ────────────────────────────

    def _xpc_nested_bomb(self, inp: AirDropInput):
        """Deeply nested dictionaries/arrays to exhaust stack."""
        depth = random.choice([50, 100, 500, 1000])
        nest_type = random.choice(["dict", "array", "mixed"])

        if nest_type == "dict":
            inner = {"leaf": "deep"}
            for _ in range(depth):
                inner = {"n": inner}
            inp.plist_data = inner

        elif nest_type == "array":
            inner = ["leaf"]
            for _ in range(depth):
                inner = [inner]
            inp.plist_data = {"nested_array": inner}

        elif nest_type == "mixed":
            inner = "leaf"
            for i in range(depth):
                if i % 2 == 0:
                    inner = {"n": inner}
                else:
                    inner = [inner]
            inp.plist_data = {"bomb": inner}

    # ─── XPC File Descriptor Injection ───────────────────────

    def _xpc_fd_injection(self, inp: AirDropInput):
        """Inject file-descriptor-like values into the XPC message.

        Real xpc_fd requires Mach port rights, but we can send data
        that looks like fd references to confuse parsing. The raw
        XPC wire format includes fd values that the kernel validates,
        but corrupted values may bypass.
        """
        fd_payload = struct.pack("<I", random.choice([
            0, 1, 2,           # stdin/stdout/stderr
            0xFFFFFFFF,        # Invalid fd
            0xDEADBEEF,        # Obviously invalid
            random.randint(3, 1024),  # Plausible fd
        ]))

        # Embed in plist as data (will be in the XPC message body)
        if not inp.plist_data:
            inp.plist_data = {}
        inp.plist_data["_xpc_fd_data"] = fd_payload
        inp.plist_data["_fd_type"] = "xpc_fd"
        # Signal to XPC encoder to include this as an fd-type value
        inp.xpc_flags = getattr(inp, "xpc_flags", {})
        inp.xpc_flags["inject_fd"] = True

    # ─── XPC Shared Memory Injection ─────────────────────────

    def _xpc_shmem_inject(self, inp: AirDropInput):
        """Inject shared-memory-like values.

        xpc_shmem creates a shared memory region between processes.
        Corrupted shmem descriptors can cause:
          - Invalid memory mappings
          - Size mismatches (claimed vs actual)
          - Double-free on cleanup
        """
        shmem_descriptor = bytearray()
        # Fake shmem header: length + flags
        fake_length = random.choice([
            0, 1, 0x1000, 0x100000, 0xFFFFFFFF, 0x7FFFFFFF,
        ])
        shmem_descriptor += struct.pack("<Q", fake_length)
        shmem_descriptor += struct.pack("<I", random.randint(0, 0xFFFF))  # flags
        shmem_descriptor += os.urandom(random.randint(4, 64))  # garbage

        if not inp.plist_data:
            inp.plist_data = {}
        inp.plist_data["_xpc_shmem_data"] = bytes(shmem_descriptor)
        inp.plist_data["_shmem_type"] = "xpc_shmem"

    # ─── Raw Mach Message Header Corruption ──────────────────

    def _xpc_raw_mach_header(self, inp: AirDropInput) -> bytes:
        """Build a raw XPC wire-format message with corrupted header.

        The XPC wire format over Mach messages is:
          [mach_msg_header_t][mach_msg_body_t][XPC header][XPC payload]

        Corrupting the XPC header can trigger bugs in libxpc's parser.
        """
        # Encode plist body first
        plist_dict = dict(inp.plist_data) if inp.plist_data else {"m": "fuzz"}
        try:
            body = plistlib.dumps(plist_dict, fmt=plistlib.FMT_BINARY)
        except Exception:
            body = b"\x00" * 64

        header = bytearray()

        action = random.choice([
            "corrupt_magic", "corrupt_version", "corrupt_size",
            "truncated_header", "oversized_header",
        ])

        if action == "corrupt_magic":
            # XPC magic should be 0x58504321 ("XPC!")
            bad_magic = random.choice([
                0x00000000, 0xFFFFFFFF, 0x58504320,  # Off-by-one
                0x21435058,  # Reversed
                0xDEADBEEF,
            ])
            header += struct.pack("<I", bad_magic)
            header += struct.pack("<I", XPC_VERSION)
            header += struct.pack("<Q", len(body))
            header += body

        elif action == "corrupt_version":
            header += struct.pack("<I", XPC_MAGIC)
            bad_version = random.choice([0, 1, 2, 3, 4, 6, 99, 0xFFFFFFFF])
            header += struct.pack("<I", bad_version)
            header += struct.pack("<Q", len(body))
            header += body

        elif action == "corrupt_size":
            header += struct.pack("<I", XPC_MAGIC)
            header += struct.pack("<I", XPC_VERSION)
            bad_size = random.choice([
                0, 1, len(body) - 1, len(body) + 1,
                len(body) * 2, 0xFFFFFFFF, 0x7FFFFFFF,
                0xFFFFFFFFFFFFFFFF,  # Will truncate to 8 bytes
            ])
            header += struct.pack("<Q", bad_size & 0xFFFFFFFFFFFFFFFF)
            header += body

        elif action == "truncated_header":
            # Only partial XPC header
            header += struct.pack("<I", XPC_MAGIC)
            # Missing version + size — truncate here

        elif action == "oversized_header":
            # Extra garbage in header area
            header += struct.pack("<I", XPC_MAGIC)
            header += struct.pack("<I", XPC_VERSION)
            header += struct.pack("<Q", len(body))
            header += os.urandom(random.randint(8, 256))  # Extra garbage
            header += body

        return bytes(header)

    # ─── Wire Format Corruption ──────────────────────────────

    def _xpc_wire_format_corrupt(self, inp: AirDropInput) -> bytes:
        """Build valid XPC wire format then corrupt specific fields.

        Targets libxpc's internal deserialization of typed values.
        """
        # Build a minimal XPC dictionary in wire format
        wire = bytearray()

        # XPC header
        wire += struct.pack("<I", XPC_MAGIC)
        wire += struct.pack("<I", XPC_VERSION)

        # Build XPC dictionary entries
        entries = bytearray()

        # "data" key with plist payload
        plist_dict = dict(inp.plist_data) if inp.plist_data else {"m": "fuzz"}
        try:
            plist_bytes = plistlib.dumps(plist_dict, fmt=plistlib.FMT_BINARY)
        except Exception:
            plist_bytes = b"\x00" * 32

        # XPC_TYPE_DICT container
        entries += struct.pack("<I", XPC_TYPE_DICT)
        entries += struct.pack("<I", 1)  # 1 entry

        # Key: "data"
        key = b"data\x00"
        entries += struct.pack("<I", len(key))
        entries += key
        # Pad to 4-byte alignment
        if len(key) % 4:
            entries += b"\x00" * (4 - len(key) % 4)

        # Value: XPC_TYPE_DATA with plist bytes
        entries += struct.pack("<I", XPC_TYPE_DATA)
        entries += struct.pack("<I", len(plist_bytes))
        entries += plist_bytes
        if len(plist_bytes) % 4:
            entries += b"\x00" * (4 - len(plist_bytes) % 4)

        # Now corrupt
        corruption = random.choice([
            "flip_type_tag", "corrupt_entry_count", "truncate_value",
            "wrong_alignment", "inject_type_tag",
        ])

        entries_bytes = bytes(entries)
        data = bytearray(entries_bytes)

        if corruption == "flip_type_tag":
            # Change the type tag of the first value
            if len(data) > 4:
                # Inject random XPC type
                wrong_type = random.choice([
                    XPC_TYPE_NULL, XPC_TYPE_BOOL, XPC_TYPE_INT64,
                    XPC_TYPE_FD, XPC_TYPE_SHMEM, XPC_TYPE_ENDPOINT,
                    XPC_TYPE_CONNECTION, XPC_TYPE_ERROR,
                    0xDEADBEEF, 0x00000000, 0xFFFFFFFF,
                ])
                # Find the DATA type tag and replace it
                for i in range(0, len(data) - 3, 4):
                    if struct.unpack("<I", data[i:i+4])[0] == XPC_TYPE_DATA:
                        data[i:i+4] = struct.pack("<I", wrong_type)
                        break

        elif corruption == "corrupt_entry_count":
            # Change dictionary entry count
            if len(data) >= 8:
                bad_count = random.choice([0, 2, 100, 0xFFFFFFFF, 0x7FFFFFFF])
                data[4:8] = struct.pack("<I", bad_count)

        elif corruption == "truncate_value":
            # Truncate the value data
            if len(data) > 16:
                data = data[:random.randint(8, len(data) - 1)]

        elif corruption == "wrong_alignment":
            # Insert odd bytes to break 4-byte alignment
            insert_pos = random.randint(4, max(4, len(data) - 1))
            extra = bytes([random.randint(0, 255)] * random.randint(1, 3))
            data = data[:insert_pos] + extra + data[insert_pos:]

        elif corruption == "inject_type_tag":
            # Insert an xpc_fd or xpc_shmem type tag randomly
            dangerous_type = random.choice([
                XPC_TYPE_FD, XPC_TYPE_SHMEM, XPC_TYPE_ENDPOINT,
                XPC_TYPE_CONNECTION,
            ])
            pos = random.randint(0, max(0, len(data) - 4))
            data[pos:pos+4] = struct.pack("<I", dangerous_type)

        # Reconstruct: header + size + corrupted entries
        payload = bytes(data)
        wire += struct.pack("<Q", len(payload))
        wire += payload

        return bytes(wire)

    # ─── Multi-Method Attacks ────────────────────────────────

    def _xpc_multi_method(self, inp: AirDropInput):
        """Set up for calling multiple XPC methods in sequence.

        Uses xpc_sequence to send multiple different messages
        on the same connection, testing state machine confusion.
        """
        methods = random.sample(XPC_METHODS_FUZZ,
                                k=min(random.randint(2, 4), len(XPC_METHODS_FUZZ)))
        inp.xpc_method_sequence = methods

        # Also vary the plist between calls
        sequence_plists = []
        for method in methods:
            if "Discover" in method:
                sequence_plists.append({"SenderComputerName": "AirFuzz_Multi"})
            elif "Ask" in method:
                sequence_plists.append({
                    "TransferID": {"id": str(uuid.uuid4()).upper()},
                    "SenderComputerName": "AirFuzz_Multi",
                    "Files": [{"FileName": "fuzz.txt", "FileType": "public.data",
                               "FileSize": 100}],
                })
            elif "Upload" in method:
                sequence_plists.append({
                    "FileData": os.urandom(random.randint(10, 1000)),
                })
            else:
                sequence_plists.append({"probe": method})

        inp.xpc_sequence_plists = sequence_plists

    # ─── Entitlement Probing ─────────────────────────────────

    def _xpc_entitlement_probe(self, inp: AirDropInput):
        """Probe for entitlement-gated XPC methods.

        Some XPC methods check the caller's entitlements. By sending
        requests that should be entitlement-gated, we can discover
        bugs in the entitlement validation logic.
        """
        if not inp.plist_data:
            inp.plist_data = {}

        # Add entitlement-like keys
        entitlements = [
            ("com.apple.private.sharing.admin", True),
            ("com.apple.private.airdrop.debug", True),
            ("com.apple.security.cs.debugger", True),
            ("com.apple.private.xpc.launchd.direct", True),
            ("platform-application", True),
            ("com.apple.private.security.no-sandbox", True),
            ("task_for_pid-allow", True),
        ]
        for ent_key, ent_val in random.sample(entitlements,
                                               k=random.randint(1, 3)):
            inp.plist_data[ent_key] = ent_val

        # Also try targeting internal methods
        inp.xpc_method = random.choice([
            "_handleInternalRequest:reply:",
            "_debugDumpState:",
            "_resetConfiguration:",
            "performMaintenanceWithCompletion:",
            "_migrateData:",
        ])

    # ─── Null Value Attacks ──────────────────────────────────

    def _xpc_null_values(self, inp: AirDropInput):
        """Replace values with null/empty equivalents.

        Tests null-pointer handling in XPC message processing.
        """
        if not inp.plist_data:
            inp.plist_data = {"SenderComputerName": "AirFuzz"}

        action = random.choice(["null_all", "null_some", "null_nested"])

        if action == "null_all":
            for key in list(inp.plist_data.keys()):
                inp.plist_data[key] = b""  # closest to NSNull in plist

        elif action == "null_some":
            keys = list(inp.plist_data.keys())
            for key in random.sample(keys, k=min(len(keys),
                                                  random.randint(1, 3))):
                inp.plist_data[key] = random.choice([b"", "", 0, False, [], {}])

        elif action == "null_nested":
            inp.plist_data = {
                "outer": {
                    "inner": {
                        "deep": b"",
                        "null_str": "",
                        "zero": 0,
                        "empty_arr": [],
                        "empty_dict": {},
                    }
                }
            }

    # ─── XPC Type Coercion ───────────────────────────────────

    def _xpc_type_coercion(self, inp: AirDropInput):
        """Test XPC type coercion behavior.

        libxpc has some implicit type coercion (e.g., int → bool,
        string → data). Test boundary cases of this coercion.
        """
        if not inp.plist_data:
            inp.plist_data = {}

        coercions = [
            # int that looks like a bool
            ("ConvertMediaFormats", random.choice([0, 1, 2, -1, 0xFF])),
            # Data where string is expected
            ("SenderComputerName", os.urandom(random.randint(1, 100))),
            # String where int is expected
            ("FileSize", random.choice(["0", "-1", "99999999999999", "NaN", "Infinity"])),
            # Array where dict is expected
            ("TransferID", [str(uuid.uuid4()), str(uuid.uuid4())]),
            # Bool where data is expected
            ("SenderRecordData", random.choice([True, False])),
            # Dict where string is expected
            ("BundleID", {"nested": "confusion", "id": 42}),
            # Int where array is expected
            ("Files", random.choice(INTERESTING_XPC_INT64)),
            # Empty data where structured content is expected
            ("Items", b""),
        ]

        selected = random.sample(coercions, k=random.randint(1, 4))
        for key, value in selected:
            inp.plist_data[key] = value
