# ============================================================================
# Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
#          AirDrop and Android Quick Share Proximity Transfer Protocols
# Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
# Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
# ============================================================================
"""
XPC protocol encoder — converts AirDropInput into XPC wire-format messages.

Handles encoding of AirDropInput for the XPC transport path (bypassing
the HTTP/TLS layer entirely). This is used by XPCLocalExecutor when
--mode xpc is active.

Encoding hierarchy:
  1. If inp.xpc_raw is set → send raw bytes directly
  2. If inp has xpc_method/xpc_service overrides → use those
  3. Otherwise → encode plist_data as binary plist for the standard
     XPC handleXxxRequestWithData:completion: methods

Wire format options:
  - Binary plist (default): Standard encode for NSData parameter
  - NSKeyedArchiver: For NSXPC interface probing
  - Raw XPC wire format: Low-level XPC dictionary serialization
"""

from __future__ import annotations

import plistlib
import struct
from typing import Optional, Tuple

from ..core.corpus import AirDropInput


# XPC wire format constants
XPC_MAGIC = 0x58504321  # "XPC!"
XPC_VERSION = 5

# XPC type tags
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

# Method mapping (same as xpc_local.py but with overrides)
DEFAULT_XPC_METHODS = {
    "Discover": "handleDiscoverRequestWithData:completion:",
    "Ask": "handleAskRequestWithData:completion:",
    "Upload": "handleUploadRequestWithData:completion:",
}

DEFAULT_XPC_SERVICE = "com.apple.sharing.airdrop.service"

# Maximum encoded message size
MAX_XPC_MESSAGE_SIZE = 4 * 1024 * 1024  # 4MB


def encode_xpc_input(inp: AirDropInput) -> Tuple[bytes, str, str]:
    """
    Encode an AirDropInput for XPC transport.

    Returns (encoded_bytes, method_name, service_name).

    This is the XPC equivalent of protocol.encoder.encode_input() —
    instead of wrapping in HTTP, it encodes for Mach IPC delivery.
    """
    # Raw XPC override: bypass all encoding
    if hasattr(inp, "xpc_raw") and inp.xpc_raw is not None:
        method = _get_method(inp)
        service = _get_service(inp)
        raw = inp.xpc_raw
        return (raw[:MAX_XPC_MESSAGE_SIZE] if len(raw) > MAX_XPC_MESSAGE_SIZE else raw,
                method, service)

    # Determine method and service (with mutator overrides)
    method = _get_method(inp)
    service = _get_service(inp)

    # Build the plist data
    plist_dict = _build_xpc_plist(inp)

    # Encode based on format
    xpc_format = getattr(inp, "xpc_format", "bplist")

    try:
        if xpc_format == "nskeyed":
            # NSKeyedArchiver encoding — plist_data is already structured
            data = _encode_nskeyed_archive(plist_dict)
        elif xpc_format == "wire":
            # Raw XPC wire format dictionary
            data = _encode_xpc_wire_dict(plist_dict)
        else:
            # Default: binary plist
            data = _encode_bplist(plist_dict)
    except Exception:
        # Last resort: encode a minimal valid plist
        data = _encode_bplist({"SenderComputerName": "AirFuzz"})

    # Cap size
    if len(data) > MAX_XPC_MESSAGE_SIZE:
        data = data[:MAX_XPC_MESSAGE_SIZE]

    return data, method, service


def _get_method(inp: AirDropInput) -> str:
    """Get XPC method selector, respecting mutator overrides."""
    if hasattr(inp, "xpc_method") and inp.xpc_method:
        return inp.xpc_method
    return DEFAULT_XPC_METHODS.get(inp.endpoint,
                                    "handleDiscoverRequestWithData:completion:")


def _get_service(inp: AirDropInput) -> str:
    """Get XPC service name, respecting mutator overrides."""
    if hasattr(inp, "xpc_service") and inp.xpc_service:
        return inp.xpc_service
    return DEFAULT_XPC_SERVICE


def _build_xpc_plist(inp: AirDropInput) -> dict:
    """Build the plist dictionary for XPC payload.

    Robust to mutated plist_data that may contain non-dict types
    or values that plistlib can't serialize.
    """
    try:
        if inp.plist_data and isinstance(inp.plist_data, dict):
            plist_dict = dict(inp.plist_data)
        elif inp.plist_data:
            # plist_data was mutated to a non-dict — wrap it
            plist_dict = {"_mutated": str(inp.plist_data)[:10000]}
        else:
            plist_dict = {}
    except (TypeError, ValueError):
        plist_dict = {}

    # Add required XPC-specific headers if missing
    if "SenderComputerName" not in plist_dict:
        plist_dict["SenderComputerName"] = "AirFuzz"

    # For Upload, include file data
    if inp.endpoint in ("Upload", "upload"):
        if inp.file_content and "FileData" not in plist_dict:
            plist_dict["FileData"] = inp.file_content

    # Sanitize values that plistlib can't encode
    plist_dict = _sanitize_for_plist(plist_dict)

    return plist_dict


def _sanitize_for_plist(obj, depth: int = 0):
    """Recursively sanitize values so plistlib can encode them.

    plistlib supports: dict, list, str, bytes, int, float, bool, datetime.
    Everything else is converted to a best-effort representation.
    """
    if depth > 100:
        return b""  # Prevent stack overflow on nested bombs

    if isinstance(obj, dict):
        return {str(k): _sanitize_for_plist(v, depth + 1) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_sanitize_for_plist(v, depth + 1) for v in obj]
    if isinstance(obj, bool):
        return obj
    if isinstance(obj, int):
        # plistlib can't handle ints > 8 bytes or negative ints outside int64
        if obj > 2**63 - 1:
            return 2**63 - 1
        if obj < -(2**63):
            return -(2**63)
        return obj
    if isinstance(obj, float):
        import math
        if math.isnan(obj) or math.isinf(obj):
            return 0
        return obj
    if isinstance(obj, (str, bytes)):
        return obj
    if obj is None:
        return b""  # plist has no null — use empty data
    # datetime, etc.
    try:
        return obj
    except Exception:
        return str(obj).encode()


def _encode_bplist(plist_dict: dict) -> bytes:
    """Encode as binary plist (standard path)."""
    try:
        return plistlib.dumps(plist_dict, fmt=plistlib.FMT_BINARY)
    except Exception:
        try:
            return plistlib.dumps(plist_dict, fmt=plistlib.FMT_XML)
        except Exception:
            # Last resort: empty plist
            return plistlib.dumps({}, fmt=plistlib.FMT_BINARY)


def _encode_nskeyed_archive(plist_dict: dict) -> bytes:
    """Encode as NSKeyedArchiver plist.

    If the dict already has $archiver key, encode as-is.
    Otherwise, wrap in NSKeyedArchiver envelope.
    """
    if "$archiver" in plist_dict:
        # Already an NSKeyedArchiver structure — encode directly
        return _encode_bplist(plist_dict)

    # Wrap in NSKeyedArchiver envelope
    # We encode the plist_dict as an NSDictionary
    objects = ["$null"]
    # Object 1: the dictionary (encoded as class ref 2)
    obj_dict = {"$class": 2}
    keys_list = []
    values_list = []
    obj_index = 3  # Next available object index

    for key, value in plist_dict.items():
        keys_list.append(key)
        if isinstance(value, (str, int, float, bool)):
            values_list.append(value)
        elif isinstance(value, bytes):
            objects.append(value)
            values_list.append(obj_index)
            obj_index += 1
        elif isinstance(value, dict):
            objects.append(value)
            values_list.append(obj_index)
            obj_index += 1
        elif isinstance(value, list):
            objects.append(value)
            values_list.append(obj_index)
            obj_index += 1
        else:
            values_list.append(str(value))

    obj_dict["NS.keys"] = keys_list
    obj_dict["NS.objects"] = values_list
    objects.append(obj_dict)  # index 1
    objects.append({
        "$classname": "NSMutableDictionary",
        "$classes": ["NSMutableDictionary", "NSDictionary", "NSObject"],
    })  # index 2

    archive = {
        "$archiver": "NSKeyedArchiver",
        "$version": 100000,
        "$objects": objects,
        "$top": {"root": 1},
    }
    return _encode_bplist(archive)


def _encode_xpc_wire_dict(plist_dict: dict) -> bytes:
    """Encode as raw XPC wire-format dictionary.

    This builds a low-level XPC serialized dictionary, as it would
    appear in a Mach message (after the mach_msg_header_t).

    Wire format:
      [4: XPC_MAGIC][4: version][8: payload_size][payload]

    Payload for dictionary:
      [4: XPC_TYPE_DICT][4: entry_count]
      For each entry:
        [4: key_len][key_bytes + padding][4: value_type][4: value_len][value + padding]
    """
    payload = bytearray()

    # Dictionary container
    payload += struct.pack("<I", XPC_TYPE_DICT)
    payload += struct.pack("<I", len(plist_dict))

    for key, value in plist_dict.items():
        # Key (null-terminated, 4-byte aligned)
        key_bytes = key.encode("utf-8") + b"\x00"
        payload += struct.pack("<I", len(key_bytes))
        payload += key_bytes
        # Pad to 4-byte alignment
        pad = (4 - len(key_bytes) % 4) % 4
        payload += b"\x00" * pad

        # Value
        _encode_xpc_value(payload, value)

    # Build full message: header + payload
    msg = bytearray()
    msg += struct.pack("<I", XPC_MAGIC)
    msg += struct.pack("<I", XPC_VERSION)
    msg += struct.pack("<Q", len(payload))
    msg += payload

    return bytes(msg)


def _encode_xpc_value(buf: bytearray, value) -> None:
    """Encode a single XPC value into the buffer."""
    if value is None or value == b"":
        buf += struct.pack("<I", XPC_TYPE_NULL)
        buf += struct.pack("<I", 0)

    elif isinstance(value, bool):
        buf += struct.pack("<I", XPC_TYPE_BOOL)
        buf += struct.pack("<I", 1 if value else 0)

    elif isinstance(value, int):
        if value < 0:
            buf += struct.pack("<I", XPC_TYPE_INT64)
            buf += struct.pack("<q", value)
        else:
            buf += struct.pack("<I", XPC_TYPE_UINT64)
            buf += struct.pack("<Q", value & 0xFFFFFFFFFFFFFFFF)

    elif isinstance(value, float):
        buf += struct.pack("<I", XPC_TYPE_DOUBLE)
        buf += struct.pack("<d", value)

    elif isinstance(value, str):
        encoded = value.encode("utf-8") + b"\x00"
        buf += struct.pack("<I", XPC_TYPE_STRING)
        buf += struct.pack("<I", len(encoded))
        buf += encoded
        pad = (4 - len(encoded) % 4) % 4
        buf += b"\x00" * pad

    elif isinstance(value, bytes):
        buf += struct.pack("<I", XPC_TYPE_DATA)
        buf += struct.pack("<I", len(value))
        buf += value
        pad = (4 - len(value) % 4) % 4
        buf += b"\x00" * pad

    elif isinstance(value, dict):
        # Nested dictionary
        inner = bytearray()
        inner += struct.pack("<I", XPC_TYPE_DICT)
        inner += struct.pack("<I", len(value))
        for k, v in value.items():
            k_bytes = str(k).encode("utf-8") + b"\x00"
            inner += struct.pack("<I", len(k_bytes))
            inner += k_bytes
            pad = (4 - len(k_bytes) % 4) % 4
            inner += b"\x00" * pad
            _encode_xpc_value(inner, v)
        buf += bytes(inner)

    elif isinstance(value, (list, tuple)):
        # Array
        inner = bytearray()
        inner += struct.pack("<I", XPC_TYPE_ARRAY)
        inner += struct.pack("<I", len(value))
        for item in value:
            _encode_xpc_value(inner, item)
        buf += bytes(inner)

    else:
        # Fallback: encode as string
        s = str(value).encode("utf-8") + b"\x00"
        buf += struct.pack("<I", XPC_TYPE_STRING)
        buf += struct.pack("<I", len(s))
        buf += s
        pad = (4 - len(s) % 4) % 4
        buf += b"\x00" * pad


def encode_xpc_sequence(inp: AirDropInput) -> list[Tuple[bytes, str, str]]:
    """Encode a multi-method XPC sequence.

    If the input has xpc_method_sequence and xpc_sequence_plists set
    (from XPCMutator._xpc_multi_method), encode each step.

    Returns list of (encoded_bytes, method, service).
    """
    if not hasattr(inp, "xpc_method_sequence") or not inp.xpc_method_sequence:
        return [encode_xpc_input(inp)]

    methods = inp.xpc_method_sequence
    plists = getattr(inp, "xpc_sequence_plists", [{}] * len(methods))
    service = _get_service(inp)

    results = []
    for method, plist_dict in zip(methods, plists):
        try:
            data = _encode_bplist(plist_dict)
        except Exception:
            data = _encode_bplist({})
        results.append((data, method, service))

    return results
