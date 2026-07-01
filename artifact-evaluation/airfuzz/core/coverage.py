# ============================================================================
# Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
#          AirDrop and Android Quick Share Proximity Transfer Protocols
# Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
# Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
# ============================================================================
"""
AFL-style shared bitmap for edge coverage tracking.

The bitmap is a flat 65536-byte array where each byte represents an
edge (transition between two basic blocks).  Edge index is computed as:

    idx = (prev_loc >> 1) ^ cur_loc

where prev_loc and cur_loc are 16-bit hashes of basic-block addresses.
The byte value is a saturating hit count (bucketed for comparison).

This module manages the global bitmap, virgin-bits tracking (which edges
have never been seen), and coverage comparison for corpus triage.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from typing import Optional

import numpy as np

# ─── Constants ────────────────────────────────────────────────

MAP_SIZE = 65536  # Must match stalker.js MAP_SIZE

# AFL hit-count buckets: collapse raw counts into classes
# 1→1, 2→2, 3→4, 4-7→8, 8-15→16, 16-31→32, 32-127→64, 128+→128
_BUCKET_LUT = np.zeros(256, dtype=np.uint8)
_BUCKET_LUT[1] = 1
_BUCKET_LUT[2] = 2
_BUCKET_LUT[3] = 4
_BUCKET_LUT[4:8] = 8
_BUCKET_LUT[8:16] = 16
_BUCKET_LUT[16:32] = 32
_BUCKET_LUT[32:128] = 64
_BUCKET_LUT[128:] = 128


def classify_counts(raw: np.ndarray) -> np.ndarray:
    """Convert raw hit counts to AFL bucket classes."""
    return _BUCKET_LUT[raw]


# ─── Bitmap ───────────────────────────────────────────────────

class Bitmap:
    """AFL-style edge coverage bitmap."""

    __slots__ = ("map", "_size")

    def __init__(self, size: int = MAP_SIZE):
        self._size = size
        self.map = np.zeros(size, dtype=np.uint8)

    def reset(self):
        self.map.fill(0)

    def update_from_raw(self, raw_bytes: bytes | bytearray):
        """Load raw bitmap bytes (from Frida Stalker)."""
        arr = np.frombuffer(raw_bytes, dtype=np.uint8)
        if len(arr) >= self._size:
            self.map[:] = arr[:self._size]
        else:
            self.map[:len(arr)] = arr

    def edge_count(self) -> int:
        """Number of unique edges hit (non-zero entries)."""
        return int(np.count_nonzero(self.map))

    def total_hits(self) -> int:
        return int(np.sum(self.map))

    def classified(self) -> np.ndarray:
        """Return bucket-classified version of the bitmap."""
        return classify_counts(self.map)

    def hash(self) -> bytes:
        """32-byte hash of the classified bitmap (for dedup)."""
        return hashlib.sha256(self.classified().tobytes()).digest()

    def to_bytes(self) -> bytes:
        return self.map.tobytes()

    @classmethod
    def from_bytes(cls, data: bytes, size: int = MAP_SIZE) -> "Bitmap":
        bm = cls(size)
        bm.update_from_raw(data)
        return bm

    def __or__(self, other: "Bitmap") -> "Bitmap":
        result = Bitmap(self._size)
        result.map = np.maximum(self.map, other.map)
        return result


# ─── Virgin Bits Tracker ──────────────────────────────────────

class VirginMap:
    """
    Tracks which edges have NEVER been seen (virgin bits).

    Starts as all-0xFF.  When an edge is hit, the corresponding byte
    is AND-masked with the complement of the hit-count bucket.
    A byte going from 0xFF to something else means a NEW edge was
    discovered.  A byte changing its value (but not from 0xFF) means
    a new hit-count bucket was reached — also interesting.
    """

    __slots__ = ("map", "_size")

    def __init__(self, size: int = MAP_SIZE):
        self._size = size
        self.map = np.full(size, 0xFF, dtype=np.uint8)

    def has_new_coverage(self, trace: Bitmap) -> tuple[bool, bool]:
        """
        Check if a trace bitmap reveals new coverage.

        Returns (has_new_edges, has_new_hit_counts):
          - has_new_edges: at least one previously-unseen edge
          - has_new_hit_counts: at least one edge reached a new bucket
        """
        classified = trace.classified()
        new_edges = False
        new_hits = False

        # Vectorized check: where classified > 0 and virgin has bits set
        active = classified > 0
        if not np.any(active):
            return False, False

        # Check virgin bits at active positions
        virgin_at = self.map[active]
        class_at = classified[active]

        # New edge: virgin was 0xFF and now we have coverage
        new_edge_mask = virgin_at == 0xFF
        if np.any(new_edge_mask):
            new_edges = True

        # New hit-count bucket: virgin AND ~classified != virgin
        # (i.e., the classified bits have a bucket not yet recorded)
        updated = virgin_at & ~class_at
        changed = updated != virgin_at
        if np.any(changed):
            new_hits = True

        return new_edges, new_hits

    def update(self, trace: Bitmap):
        """Record the trace's coverage into virgin map."""
        classified = trace.classified()
        active = classified > 0
        self.map[active] &= ~classified[active]

    def total_edges_found(self) -> int:
        """Count of edges discovered so far (non-0xFF entries)."""
        return int(np.count_nonzero(self.map != 0xFF))

    def save(self, path: str):
        with open(path, "wb") as f:
            f.write(self.map.tobytes())

    def load(self, path: str):
        with open(path, "rb") as f:
            data = f.read()
        self.map = np.frombuffer(data, dtype=np.uint8).copy()


# ─── Coverage Diff ────────────────────────────────────────────

@dataclass
class CoverageDiff:
    """Describes what new coverage a test case added."""
    new_edges: int = 0
    new_hit_buckets: int = 0
    total_edges: int = 0
    is_interesting: bool = False

    @property
    def score(self) -> float:
        """Higher = more interesting."""
        return self.new_edges * 100.0 + self.new_hit_buckets * 10.0


def compute_diff(virgin: VirginMap, trace: Bitmap) -> CoverageDiff:
    """Compute what new coverage a trace provides vs virgin map."""
    classified = trace.classified()
    active = classified > 0

    diff = CoverageDiff(total_edges=trace.edge_count())

    if not np.any(active):
        return diff

    virgin_at = virgin.map[active]
    class_at = classified[active]

    # New edges: places where virgin == 0xFF
    new_edge_count = int(np.sum(virgin_at == 0xFF))
    diff.new_edges = new_edge_count

    # New hit-count buckets: places where AND-mask changes virgin
    updated = virgin_at & ~class_at
    diff.new_hit_buckets = int(np.sum(updated != virgin_at)) - new_edge_count

    diff.is_interesting = diff.new_edges > 0 or diff.new_hit_buckets > 0
    return diff


# ─── Trace Fingerprint ───────────────────────────────────────

def trace_fingerprint(trace: Bitmap) -> bytes:
    """
    Compact fingerprint of a trace for deduplication.
    Uses the set of active edge indices (not counts).
    """
    active_indices = np.nonzero(trace.map)[0].astype(np.uint16)
    return hashlib.sha256(active_indices.tobytes()).digest()
