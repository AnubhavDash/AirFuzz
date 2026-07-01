# ============================================================================
# Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
#          AirDrop and Android Quick Share Proximity Transfer Protocols
# Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
# Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
# ============================================================================
"""
DVZip-layer mutator for AirDrop protocol.

DVZip is Apple's chunked zlib compression format used in AirDrop Upload:
  [4-byte BE chunk_length][zlib_compressed_chunk]...

Mutations target:
  - Chunk length fields (mismatch, overflow, zero, huge)
  - Zlib data corruption
  - Missing/extra chunks
  - Decompression bombs
  - Format confusion (gzip instead of raw zlib)
  - Chunk boundary manipulation
"""

from __future__ import annotations

import copy
import random
import struct
import zlib
from typing import Optional

from ..core.corpus import AirDropInput


# ─── Interesting chunk lengths ────────────────────────────────

INTERESTING_CHUNK_LENGTHS = [
    0,
    1,
    0x10000,      # Normal chunk size
    0x7FFFFFFF,   # INT32_MAX
    0x80000000,   # INT32_MAX+1
    0xFFFFFFFF,   # UINT32_MAX
    0xFFFFFFFE,
    0x7FFFFFFE,
    0x10001,      # Off by one from normal
    0x0FFFF,      # One less than normal
]


class DVZipMutator:
    """Protocol-aware DVZip compression mutator."""

    def mutate(self, inp: AirDropInput, num_mutations: int = 1) -> AirDropInput:
        """Apply DVZip-level mutations."""
        result = copy.deepcopy(inp)
        result.origin = "mutated"
        result.parent_id = inp.fingerprint()

        for _ in range(num_mutations):
            strategy = random.choice([
                "chunk_length_mismatch", "chunk_length_overflow",
                "corrupt_zlib_data", "missing_chunks",
                "extra_chunks", "decompression_bomb",
                "zero_length_chunk", "truncated_chunk",
                "wrong_compression", "chunk_size_mutate",
                "empty_dvzip", "single_huge_chunk",
                "interleaved_garbage", "negative_length",
            ])
            result.mutation_log.append(f"dvzip:{strategy}")

            # Build base CPIO to compress
            from ..protocol.encoder import build_cpio
            cpio_data = build_cpio(result.filename, result.file_content)

            if strategy == "chunk_length_mismatch":
                result.dvzip_raw = self._chunk_length_mismatch(cpio_data)

            elif strategy == "chunk_length_overflow":
                result.dvzip_raw = self._chunk_length_overflow(cpio_data)

            elif strategy == "corrupt_zlib_data":
                result.dvzip_raw = self._corrupt_zlib_data(cpio_data)

            elif strategy == "missing_chunks":
                result.dvzip_raw = self._missing_chunks(cpio_data)

            elif strategy == "extra_chunks":
                result.dvzip_raw = self._extra_chunks(cpio_data)

            elif strategy == "decompression_bomb":
                result.dvzip_raw = self._decompression_bomb()

            elif strategy == "zero_length_chunk":
                result.dvzip_raw = self._zero_length_chunk(cpio_data)

            elif strategy == "truncated_chunk":
                result.dvzip_raw = self._truncated_chunk(cpio_data)

            elif strategy == "wrong_compression":
                result.dvzip_raw = self._wrong_compression(cpio_data)

            elif strategy == "chunk_size_mutate":
                result.dvzip_raw = self._chunk_size_mutate(cpio_data)

            elif strategy == "empty_dvzip":
                result.dvzip_raw = b""

            elif strategy == "single_huge_chunk":
                result.dvzip_raw = self._single_huge_chunk(cpio_data)

            elif strategy == "interleaved_garbage":
                result.dvzip_raw = self._interleaved_garbage(cpio_data)

            elif strategy == "negative_length":
                result.dvzip_raw = self._negative_length(cpio_data)

        return result

    def _normal_dvzip(self, data: bytes, chunk_size: int = 0x10000) -> bytes:
        """Standard DVZip encoding for reference."""
        out = bytearray()
        off = 0
        while off < len(data):
            c = zlib.compress(data[off:off + chunk_size], 6)
            out += struct.pack(">I", len(c)) + c
            off += chunk_size
        return bytes(out)

    def _chunk_length_mismatch(self, data: bytes) -> bytes:
        """Declared chunk length doesn't match actual compressed data."""
        compressed = zlib.compress(data, 6)
        # Declare wrong length
        wrong_len = random.choice([
            len(compressed) + random.randint(1, 1000),
            len(compressed) - random.randint(1, min(len(compressed), 100)),
            len(compressed) * 2,
            0,
            1,
        ])
        return struct.pack(">I", wrong_len) + compressed

    def _chunk_length_overflow(self, data: bytes) -> bytes:
        """Chunk length that would cause integer overflow."""
        compressed = zlib.compress(data, 6)
        length = random.choice(INTERESTING_CHUNK_LENGTHS)
        return struct.pack(">I", length) + compressed

    def _corrupt_zlib_data(self, data: bytes) -> bytes:
        """Valid chunk length but corrupted zlib content."""
        out = bytearray()
        off = 0
        chunk_size = 0x10000
        while off < len(data):
            c = bytearray(zlib.compress(data[off:off + chunk_size], 6))
            # Corrupt random bytes
            num_corruptions = random.randint(1, min(10, len(c)))
            for _ in range(num_corruptions):
                if c:
                    pos = random.randint(0, len(c) - 1)
                    c[pos] ^= random.randint(1, 255)
            out += struct.pack(">I", len(c)) + bytes(c)
            off += chunk_size
        return bytes(out)

    def _missing_chunks(self, data: bytes) -> bytes:
        """DVZip with chunks missing from the middle."""
        chunks = self._split_dvzip(self._normal_dvzip(data))
        if len(chunks) > 1:
            # Remove random chunks
            remove_count = random.randint(1, max(1, len(chunks) - 1))
            indices = sorted(random.sample(range(len(chunks)), remove_count), reverse=True)
            for idx in indices:
                del chunks[idx]
        return self._join_chunks(chunks)

    def _extra_chunks(self, data: bytes) -> bytes:
        """Add extra chunks after the valid data."""
        normal = self._normal_dvzip(data)
        # Append extra chunks
        extra = bytearray()
        for _ in range(random.randint(1, 5)):
            garbage = random.choice([
                zlib.compress(b"\x00" * random.randint(1, 10000)),
                zlib.compress(b"FUZZ" * 100),
                b"\xff" * 100,
            ])
            extra += struct.pack(">I", len(garbage)) + garbage
        return normal + bytes(extra)

    def _decompression_bomb(self) -> bytes:
        """Chunk that decompresses to enormous size (zip bomb)."""
        # Create data that compresses extremely well
        bomb_data = b"\x00" * (1024 * 1024 * 10)  # 10MB of zeros
        compressed = zlib.compress(bomb_data, 9)
        # This ~10KB of compressed data expands to 10MB
        return struct.pack(">I", len(compressed)) + compressed

    def _zero_length_chunk(self, data: bytes) -> bytes:
        """Chunk with zero length."""
        normal = self._normal_dvzip(data)
        # Prepend a zero-length chunk
        return struct.pack(">I", 0) + normal

    def _truncated_chunk(self, data: bytes) -> bytes:
        """Chunk that's truncated mid-stream."""
        compressed = zlib.compress(data, 6)
        # Declare full length but only send partial data
        truncate_at = random.randint(1, max(1, len(compressed) - 1))
        return struct.pack(">I", len(compressed)) + compressed[:truncate_at]

    def _wrong_compression(self, data: bytes) -> bytes:
        """Use wrong compression format."""
        import gzip
        import io

        method = random.choice(["gzip", "raw", "none", "double"])
        if method == "gzip":
            buf = io.BytesIO()
            with gzip.GzipFile(fileobj=buf, mode="wb") as g:
                g.write(data)
            compressed = buf.getvalue()
        elif method == "raw":
            compressed = data  # No compression
        elif method == "none":
            compressed = b"\x00" * len(data)
        elif method == "double":
            compressed = zlib.compress(zlib.compress(data, 6), 6)

        return struct.pack(">I", len(compressed)) + compressed

    def _chunk_size_mutate(self, data: bytes) -> bytes:
        """Vary the chunk size used for splitting."""
        chunk_size = random.choice([
            1,          # Tiny chunks
            16,         # Very small
            255,        # Just under 256
            256,        # Power of 2
            0xFFFF,     # 64KB - 1
            0x10000,    # Normal (64KB)
            0x100000,   # 1MB chunks
            len(data),  # Single chunk
        ])
        return self._normal_dvzip(data, chunk_size)

    def _single_huge_chunk(self, data: bytes) -> bytes:
        """Entire data as one chunk with inflated length field."""
        compressed = zlib.compress(data, 6)
        # Use a huge length value
        fake_len = random.choice([
            0x7FFFFFFF,
            len(compressed),
            len(compressed) + 0x10000,
        ])
        return struct.pack(">I", fake_len) + compressed

    def _interleaved_garbage(self, data: bytes) -> bytes:
        """Valid chunks with garbage bytes between them."""
        out = bytearray()
        off = 0
        chunk_size = 0x10000
        while off < len(data):
            c = zlib.compress(data[off:off + chunk_size], 6)
            out += struct.pack(">I", len(c)) + c
            # Add garbage between chunks
            garbage_len = random.randint(1, 100)
            out += bytes(random.randint(0, 255) for _ in range(garbage_len))
            off += chunk_size
        return bytes(out)

    def _negative_length(self, data: bytes) -> bytes:
        """Chunk length that looks negative when interpreted as signed."""
        compressed = zlib.compress(data, 6)
        # 0x80000000+ looks negative as signed int32
        neg_len = random.choice([0x80000000, 0xFFFFFFFF, 0x80000001, 0xFFFFFFFE])
        return struct.pack(">I", neg_len) + compressed

    # ─── Helper: split/join DVZip chunks ──────────────────────

    def _split_dvzip(self, dvzip_data: bytes) -> list[tuple[int, bytes]]:
        """Split DVZip into [(length, compressed_data), ...]."""
        chunks = []
        off = 0
        while off + 4 <= len(dvzip_data):
            chunk_len = struct.unpack(">I", dvzip_data[off:off + 4])[0]
            off += 4
            if off + chunk_len > len(dvzip_data):
                chunks.append((chunk_len, dvzip_data[off:]))
                break
            chunks.append((chunk_len, dvzip_data[off:off + chunk_len]))
            off += chunk_len
        return chunks

    def _join_chunks(self, chunks: list[tuple[int, bytes]]) -> bytes:
        """Join chunks back into DVZip format."""
        out = bytearray()
        for length, data in chunks:
            out += struct.pack(">I", length) + data
        return bytes(out)
