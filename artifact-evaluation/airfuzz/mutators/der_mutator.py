# ============================================================================
# Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
#          AirDrop and Android Quick Share Proximity Transfer Protocols
# Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
# Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
# ============================================================================
"""
DER/X.509 certificate mutator for AirDrop SenderRecordData.

The SenderRecordData field in Discover/Ask requests contains a DER-encoded
Apple identity validation record. sharingd passes this to
SFAppleIDParseValidationRecordData which does DER/X.509 parsing with:
  - No pre-validation of total length
  - No maximum size limit
  - Deep recursive ASN.1 parsing via SecCertificateCreateWithData

RE findings:
  - HTTP 500 confirmed at ~1,044,994 byte threshold (likely stack/heap exhaustion)
  - No bounds checking on DER length fields vs actual data
  - Nested SEQUENCE containers parsed recursively → stack overflow potential
  - Extensions parsed without depth limit
  - OID parsing uses variable-length encoding → integer overflow potential

Attack strategies:
  1. Valid DER structure with corrupted inner fields
  2. Length field mismatches (claimed > actual, claimed < actual)
  3. Deeply nested SEQUENCE/SET containers
  4. Huge length fields causing allocation attempts
  5. Circular/self-referencing structures via IMPLICIT/EXPLICIT tags
  6. Type confusion: wrong tag for expected structure
  7. Truncated mid-parse (cut in the middle of a TLV)
  8. Valid X.509 envelope with malformed Apple-specific extensions
"""

from __future__ import annotations

import copy
import random
import struct
from typing import Optional

from ..core.corpus import AirDropInput


# ─── ASN.1/DER Constants ─────────────────────────────────────

# Tag classes
UNIVERSAL = 0x00
APPLICATION = 0x40
CONTEXT = 0x80
PRIVATE = 0xC0

# Common universal tags
TAG_BOOLEAN = 0x01
TAG_INTEGER = 0x02
TAG_BITSTRING = 0x03
TAG_OCTETSTRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_UTF8STRING = 0x0C
TAG_SEQUENCE = 0x30
TAG_SET = 0x31
TAG_PRINTABLESTRING = 0x13
TAG_IA5STRING = 0x16
TAG_UTCTIME = 0x17
TAG_GENERALIZEDTIME = 0x18

# Context-specific tags used in X.509
TAG_EXPLICIT_0 = 0xA0  # [0] EXPLICIT for version
TAG_EXPLICIT_1 = 0xA1  # [1] EXPLICIT for issuerUniqueID
TAG_EXPLICIT_2 = 0xA2  # [2] EXPLICIT for subjectUniqueID
TAG_EXPLICIT_3 = 0xA3  # [3] EXPLICIT for extensions

# Known OIDs
OID_SHA256_RSA = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b"  # sha256WithRSAEncryption
OID_RSA = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01"          # rsaEncryption
OID_CN = b"\x55\x04\x03"                                      # commonName
OID_OU = b"\x55\x04\x0b"                                      # organizationalUnit
OID_O = b"\x55\x04\x0a"                                       # organization
OID_BASIC_CONSTRAINTS = b"\x55\x1d\x13"
OID_KEY_USAGE = b"\x55\x1d\x0f"
OID_SUBJECT_KEY_ID = b"\x55\x1d\x0e"
OID_AUTH_KEY_ID = b"\x55\x1d\x23"
# Apple-specific OIDs
OID_APPLE_PUSH = b"\x2a\x86\x48\x86\xf7\x63\x64\x06\x02\x03"
OID_APPLE_SHARING = b"\x2a\x86\x48\x86\xf7\x63\x64\x06\x19"

# Interesting length values
INTERESTING_LENGTHS = [
    0, 1, 0x7F, 0x80, 0xFF, 0x100, 0x7FFF, 0x8000,
    0xFFFF, 0x10000, 0x7FFFFFFF, 0xFFFFFFFF,
]


def _der_length(n: int) -> bytes:
    """Encode a DER length field."""
    if n < 0x80:
        return bytes([n])
    elif n < 0x100:
        return bytes([0x81, n])
    elif n < 0x10000:
        return bytes([0x82, (n >> 8) & 0xFF, n & 0xFF])
    elif n < 0x1000000:
        return bytes([0x83, (n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF])
    else:
        return bytes([0x84, (n >> 24) & 0xFF, (n >> 16) & 0xFF,
                      (n >> 8) & 0xFF, n & 0xFF])


def _der_tlv(tag: int, value: bytes) -> bytes:
    """Build a DER TLV (Tag-Length-Value) triplet."""
    return bytes([tag]) + _der_length(len(value)) + value


def _der_integer(n: int) -> bytes:
    """Encode a DER INTEGER."""
    if n == 0:
        return _der_tlv(TAG_INTEGER, b"\x00")
    # Encode as minimal big-endian signed
    neg = n < 0
    if neg:
        n = -n - 1
    result = []
    while n > 0:
        result.append(n & 0xFF)
        n >>= 8
    result.reverse()
    if neg:
        result = [b ^ 0xFF for b in result]
        if result[0] < 0x80:
            result.insert(0, 0xFF)
    else:
        if result and result[0] >= 0x80:
            result.insert(0, 0x00)
    return _der_tlv(TAG_INTEGER, bytes(result) if result else b"\x00")


def _der_oid(oid_bytes: bytes) -> bytes:
    """Wrap OID bytes in a DER OID tag."""
    return _der_tlv(TAG_OID, oid_bytes)


def _der_bitstring(data: bytes) -> bytes:
    """DER BIT STRING (unused bits = 0)."""
    return _der_tlv(TAG_BITSTRING, b"\x00" + data)


def _der_octetstring(data: bytes) -> bytes:
    """DER OCTET STRING."""
    return _der_tlv(TAG_OCTETSTRING, data)


def _der_utf8string(s: str) -> bytes:
    """DER UTF8String."""
    return _der_tlv(TAG_UTF8STRING, s.encode("utf-8"))


def _der_printablestring(s: str) -> bytes:
    """DER PrintableString."""
    return _der_tlv(TAG_PRINTABLESTRING, s.encode("ascii", errors="replace"))


def _rdn(oid: bytes, value: str) -> bytes:
    """Build an RDN: SET { SEQUENCE { OID, UTF8String } }."""
    attr = _der_tlv(TAG_SEQUENCE, _der_oid(oid) + _der_utf8string(value))
    return _der_tlv(TAG_SET, attr)


def _build_valid_x509() -> bytes:
    """Build a structurally valid X.509 certificate (self-signed, RSA-like).

    This creates a realistic enough DER structure that Apple's
    SecCertificateCreateWithData will attempt deep parsing.
    """
    # Serial number
    serial = _der_integer(random.randint(1, 0xFFFFFFFFFFFFFFFF))

    # Algorithm identifier: sha256WithRSA
    algo = _der_tlv(TAG_SEQUENCE, _der_oid(OID_SHA256_RSA) + _der_tlv(TAG_NULL, b""))

    # Issuer: CN=Apple Root CA, O=Apple Inc.
    issuer = _der_tlv(TAG_SEQUENCE,
                      _rdn(OID_CN, "Apple Root CA") +
                      _rdn(OID_O, "Apple Inc.") +
                      _rdn(OID_OU, "Apple Certification Authority"))

    # Validity: notBefore, notAfter
    validity = _der_tlv(TAG_SEQUENCE,
                        _der_tlv(TAG_UTCTIME, b"240101000000Z") +
                        _der_tlv(TAG_UTCTIME, b"340101000000Z"))

    # Subject
    subject = _der_tlv(TAG_SEQUENCE,
                       _rdn(OID_CN, "com.apple.sharing") +
                       _rdn(OID_OU, "Apple ID Sharing"))

    # SubjectPublicKeyInfo: RSA 2048 (fake key material)
    rsa_key = b"\x00" * 256  # Fake 2048-bit key
    spki = _der_tlv(TAG_SEQUENCE,
                    _der_tlv(TAG_SEQUENCE,
                             _der_oid(OID_RSA) + _der_tlv(TAG_NULL, b"")) +
                    _der_bitstring(rsa_key))

    # Extensions
    basic_constraints = _der_tlv(TAG_SEQUENCE,
                                 _der_oid(OID_BASIC_CONSTRAINTS) +
                                 _der_tlv(TAG_BOOLEAN, b"\xFF") +
                                 _der_octetstring(_der_tlv(TAG_SEQUENCE, b"")))

    key_usage = _der_tlv(TAG_SEQUENCE,
                         _der_oid(OID_KEY_USAGE) +
                         _der_tlv(TAG_BOOLEAN, b"\xFF") +
                         _der_octetstring(_der_bitstring(b"\x06\xC0")))

    # Apple sharing extension
    apple_ext = _der_tlv(TAG_SEQUENCE,
                         _der_oid(OID_APPLE_SHARING) +
                         _der_octetstring(b"\x01\x02\x03\x04"))

    extensions = _der_tlv(TAG_EXPLICIT_3,
                          _der_tlv(TAG_SEQUENCE,
                                   basic_constraints + key_usage + apple_ext))

    # Version v3
    version = _der_tlv(TAG_EXPLICIT_0, _der_integer(2))

    # TBSCertificate
    tbs = _der_tlv(TAG_SEQUENCE,
                   version + serial + algo + issuer + validity +
                   subject + spki + extensions)

    # SignatureAlgorithm
    sig_algo = algo

    # Signature (fake)
    signature = _der_bitstring(b"\x00" * 256)

    # Full certificate
    cert = _der_tlv(TAG_SEQUENCE, tbs + sig_algo + signature)
    return cert


class DERMutator:
    """Generates and mutates DER/X.509 structures for SenderRecordData."""

    STRATEGIES = [
        "valid_cert",              # Structurally valid X.509 (baseline)
        "length_overflow",         # DER length field > actual data
        "length_underflow",        # DER length field < actual data
        "nested_sequences",        # Deeply nested SEQUENCE containers
        "huge_allocation",         # Length field claiming gigabytes
        "truncated_tlv",           # Cut mid-TLV
        "wrong_tag",               # Wrong tag for expected structure
        "oid_overflow",            # OID with overflowing variable-length int
        "extension_bomb",          # Huge number of X.509 extensions
        "serial_overflow",         # Giant serial number
        "name_bomb",               # Deeply nested RDN in subject/issuer
        "bitstring_corrupt",       # Corrupt BIT STRING unused-bits byte
        "mixed_formats",           # Mix DER with PEM or other formats
        "zero_length_fields",      # Zero-length where non-zero expected
        "duplicate_extensions",    # Same extension OID multiple times
        "negative_integer",        # Negative where unsigned expected
    ]

    def mutate(self, inp: AirDropInput, num_mutations: int = 1) -> AirDropInput:
        """Apply DER mutations to SenderRecordData."""
        result = copy.deepcopy(inp)
        result.origin = "mutated"
        result.parent_id = inp.fingerprint()

        for _ in range(num_mutations):
            # V8: Bias 40% toward valid_cert (the only strategy that exercises
            # deep cert parsing; other 15 strategies get rejected early)
            if random.random() < 0.4:
                strategy = "valid_cert"
            else:
                strategy = random.choice(self.STRATEGIES)
            result.mutation_log.append(f"der:{strategy}")

            # Generate or mutate the SenderRecordData
            der_data = self._apply(strategy)

            # Inject into plist
            if not isinstance(result.plist_data, dict):
                result.plist_data = {}
            result.plist_data["SenderRecordData"] = der_data

            # Ensure we have minimal valid plist context
            result.plist_data.setdefault("SenderComputerName", "Mac")
            result.plist_data.setdefault("SenderID",
                                         "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")

        return result

    def _apply(self, strategy: str) -> bytes:
        if strategy == "valid_cert":
            return _build_valid_x509()

        elif strategy == "length_overflow":
            # Build valid cert, then corrupt a length field to claim more
            cert = bytearray(_build_valid_x509())
            if len(cert) > 10:
                # Find a length field (byte after a tag) and inflate it
                pos = random.randint(1, min(50, len(cert) - 5))
                # Replace length with a larger one
                claimed = random.choice([
                    len(cert) * 2,
                    len(cert) + 0x10000,
                    0x7FFFFFFF,
                ])
                # Overwrite 4 bytes at pos with 0x84 + big-endian length
                replacement = bytes([0x84,
                                     (claimed >> 24) & 0xFF,
                                     (claimed >> 16) & 0xFF,
                                     (claimed >> 8) & 0xFF,
                                     claimed & 0xFF])
                cert[pos:pos + 1] = replacement
            return bytes(cert)

        elif strategy == "length_underflow":
            cert = bytearray(_build_valid_x509())
            if len(cert) > 10:
                # Set outer SEQUENCE length to very small value
                # cert[0] = 0x30 (SEQUENCE tag)
                # Replace length encoding with a short one
                cert[1:2] = bytes([0x01])  # claim only 1 byte of content
            return bytes(cert)

        elif strategy == "nested_sequences":
            # Build deeply nested SEQUENCE: SEQUENCE(SEQUENCE(SEQUENCE(...)))
            # Use moderate depth to avoid Python recursion limit on deepcopy
            depth = random.choice([50, 100, 200, 500])
            inner = b"\x00"  # NULL at the core
            for _ in range(depth):
                inner = _der_tlv(TAG_SEQUENCE, inner)
            return inner

        elif strategy == "huge_allocation":
            # DER that claims enormous size to trigger allocation failure
            tag = random.choice([TAG_SEQUENCE, TAG_OCTETSTRING, TAG_BITSTRING])
            size = random.choice([
                0x7FFFFFFF,   # INT32_MAX
                0x0FFFFFFF,   # 256MB
                0x40000000,   # 1GB
                1_044_994,    # Exact threshold from RE that caused HTTP 500
                1_044_995,
                1_000_000,
            ])
            # Tag + length field claiming huge size + minimal actual data
            data = bytes([tag, 0x84,
                          (size >> 24) & 0xFF,
                          (size >> 16) & 0xFF,
                          (size >> 8) & 0xFF,
                          size & 0xFF])
            # Append some actual data (much less than claimed)
            data += b"\x00" * random.randint(100, 10000)
            return data

        elif strategy == "truncated_tlv":
            cert = _build_valid_x509()
            # Truncate at a random point
            cut = random.randint(4, max(5, len(cert) - 10))
            return cert[:cut]

        elif strategy == "wrong_tag":
            cert = bytearray(_build_valid_x509())
            if len(cert) > 20:
                # Randomly change some tags
                for _ in range(random.randint(1, 5)):
                    pos = random.randint(0, len(cert) - 1)
                    # Replace with wrong tag
                    cert[pos] = random.choice([
                        TAG_BOOLEAN, TAG_INTEGER, TAG_OCTETSTRING,
                        TAG_NULL, TAG_SET, TAG_SEQUENCE, TAG_BITSTRING,
                        TAG_EXPLICIT_0, TAG_EXPLICIT_3,
                        0xFF, 0x00, 0x1F,  # Invalid/reserved
                    ])
            return bytes(cert)

        elif strategy == "oid_overflow":
            # OID with variable-length integer that overflows
            # OID sub-identifiers use base-128 encoding (high bit = continuation)
            # Build an OID with ridiculous sub-identifiers
            oid_bytes = b"\x2a\x86\x48"  # Start of a real OID
            # Add sub-identifier that overflows: all continuation bytes
            overflow_sub = b"\x8F\x8F\x8F\x8F\x8F\x8F\x8F\x8F\x8F\x7F"
            oid_bytes += overflow_sub * random.randint(1, 5)
            oid = _der_oid(oid_bytes)
            # Wrap in a cert-like structure
            return _der_tlv(TAG_SEQUENCE,
                            _der_tlv(TAG_SEQUENCE, oid) +
                            b"\x00" * 100)

        elif strategy == "extension_bomb":
            # X.509 cert with hundreds of extensions
            cert_base = _build_valid_x509()
            # Build many extensions
            exts = b""
            for i in range(random.choice([50, 200, 1000])):
                # Random OID
                oid = bytes([0x55, 0x1D, i & 0xFF])
                ext = _der_tlv(TAG_SEQUENCE,
                               _der_oid(oid) +
                               _der_octetstring(b"\x00" * random.randint(1, 100)))
                exts += ext
            ext_block = _der_tlv(TAG_EXPLICIT_3, _der_tlv(TAG_SEQUENCE, exts))
            # Inject after the base cert's TBS
            return _der_tlv(TAG_SEQUENCE,
                            _der_tlv(TAG_SEQUENCE, ext_block) +
                            b"\x00" * 100)

        elif strategy == "serial_overflow":
            # Certificate with giant serial number
            serial_size = random.choice([256, 1024, 65536])
            serial = _der_tlv(TAG_INTEGER, b"\x00" + b"\xFF" * serial_size)
            algo = _der_tlv(TAG_SEQUENCE,
                            _der_oid(OID_SHA256_RSA) + _der_tlv(TAG_NULL, b""))
            tbs = _der_tlv(TAG_SEQUENCE,
                           _der_tlv(TAG_EXPLICIT_0, _der_integer(2)) +
                           serial + algo +
                           _der_tlv(TAG_SEQUENCE, _rdn(OID_CN, "Fuzz")) +
                           b"\x00" * 50)
            return _der_tlv(TAG_SEQUENCE, tbs + algo + _der_bitstring(b"\x00" * 32))

        elif strategy == "name_bomb":
            # Huge subject/issuer name with many RDNs
            rdns = b""
            for i in range(random.choice([50, 200, 1000])):
                rdns += _rdn(OID_CN, f"FuzzRDN{i}" + "X" * random.randint(0, 100))
            name = _der_tlv(TAG_SEQUENCE, rdns)
            return _der_tlv(TAG_SEQUENCE,
                            _der_tlv(TAG_SEQUENCE, name) +
                            b"\x00" * 100)

        elif strategy == "bitstring_corrupt":
            cert = bytearray(_build_valid_x509())
            # Find BIT STRING tags (0x03) and corrupt the unused-bits byte
            for i in range(len(cert) - 2):
                if cert[i] == TAG_BITSTRING:
                    # Byte after length is "unused bits" — must be 0-7
                    # Find the content start (skip length encoding)
                    j = i + 1
                    if j < len(cert) and cert[j] < 0x80:
                        j += 1  # short form length
                    elif j < len(cert):
                        num_len_bytes = cert[j] & 0x7F
                        j += 1 + num_len_bytes
                    if j < len(cert):
                        cert[j] = random.choice([8, 128, 255, 0xFF])
                    break
            return bytes(cert)

        elif strategy == "mixed_formats":
            # Mix DER with PEM markers or other formats
            cert = _build_valid_x509()
            wrapper = random.choice([
                # PEM-wrapped DER (sharingd expects raw DER)
                b"-----BEGIN CERTIFICATE-----\n" + cert + b"\n-----END CERTIFICATE-----",
                # Prepend garbage
                b"\xEF\xBB\xBF" + cert,  # UTF-8 BOM
                # Multiple concatenated certs
                cert + cert + cert,
                # DER + random padding
                cert + b"\x00" * random.choice([1, 100, 10000]),
                # Binary plist wrapping DER
                b"bplist00" + cert,
            ])
            return wrapper

        elif strategy == "zero_length_fields":
            # Valid structure but zero-length where content is expected
            algo = _der_tlv(TAG_SEQUENCE,
                            _der_oid(OID_SHA256_RSA) + _der_tlv(TAG_NULL, b""))
            tbs = _der_tlv(TAG_SEQUENCE,
                           _der_tlv(TAG_EXPLICIT_0, _der_integer(2)) +
                           _der_integer(1) +
                           algo +
                           _der_tlv(TAG_SEQUENCE, b"") +  # Empty issuer
                           _der_tlv(TAG_SEQUENCE, b"") +  # Empty validity
                           _der_tlv(TAG_SEQUENCE, b"") +  # Empty subject
                           _der_tlv(TAG_SEQUENCE, b""))    # Empty SPKI
            return _der_tlv(TAG_SEQUENCE, tbs + algo + _der_bitstring(b""))

        elif strategy == "duplicate_extensions":
            # Same extension OID appearing multiple times
            ext = _der_tlv(TAG_SEQUENCE,
                           _der_oid(OID_BASIC_CONSTRAINTS) +
                           _der_tlv(TAG_BOOLEAN, b"\xFF") +
                           _der_octetstring(_der_tlv(TAG_SEQUENCE, b"")))
            # Duplicate it many times
            exts = ext * random.choice([5, 50, 200])
            ext_block = _der_tlv(TAG_EXPLICIT_3, _der_tlv(TAG_SEQUENCE, exts))
            return _der_tlv(TAG_SEQUENCE,
                            _der_tlv(TAG_SEQUENCE,
                                     _der_tlv(TAG_EXPLICIT_0, _der_integer(2)) +
                                     _der_integer(1) +
                                     _der_tlv(TAG_SEQUENCE,
                                              _der_oid(OID_SHA256_RSA) +
                                              _der_tlv(TAG_NULL, b"")) +
                                     ext_block) +
                            b"\x00" * 100)

        elif strategy == "negative_integer":
            # Negative integers where unsigned expected (e.g., serial, key size)
            neg_serial = _der_tlv(TAG_INTEGER, b"\xFF" * random.choice([1, 4, 8, 32]))
            algo = _der_tlv(TAG_SEQUENCE,
                            _der_oid(OID_SHA256_RSA) + _der_tlv(TAG_NULL, b""))
            tbs = _der_tlv(TAG_SEQUENCE,
                           _der_tlv(TAG_EXPLICIT_0, _der_integer(2)) +
                           neg_serial + algo +
                           _der_tlv(TAG_SEQUENCE, _rdn(OID_CN, "NegTest")) +
                           b"\x00" * 50)
            return _der_tlv(TAG_SEQUENCE, tbs + algo + _der_bitstring(b"\x00" * 32))

        # Fallback
        return _build_valid_x509()
