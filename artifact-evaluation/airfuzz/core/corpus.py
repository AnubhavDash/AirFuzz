# ============================================================================
# Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
#          AirDrop and Android Quick Share Proximity Transfer Protocols
# Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
# Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
# ============================================================================
"""
Seed corpus management for AirFuzz.

Each entry in the corpus stores:
  - The structured input (AirDropInput) at each protocol layer
  - The raw bytes that were sent
  - The coverage bitmap from execution
  - Scheduling metadata (energy, times_fuzzed, times_selected)

Supports:
  - Adding new seeds when they discover new coverage
  - Corpus minimization (keep smallest input per unique edge)
  - Saving/loading corpus to disk
  - Statistics and reporting
"""

from __future__ import annotations

import hashlib
import json
import os
import pickle
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import numpy as np

from .coverage import Bitmap, VirginMap, CoverageDiff, compute_diff, MAP_SIZE


# ─── AirDrop Input ────────────────────────────────────────────

@dataclass
class AirDropInput:
    """
    Structured representation of a fuzz input at all protocol layers.

    This is what mutators operate on.  The encoder converts this to
    raw bytes for transmission.
    """

    # Target endpoint: "Discover", "Ask", "Upload"
    endpoint: str = "Discover"

    # HTTP layer
    http_method: str = "POST"
    http_headers: dict = field(default_factory=dict)

    # Plist layer (the request body for Discover/Ask)
    plist_data: dict = field(default_factory=dict)

    # File layer (for Upload)
    filename: str = "test.txt"
    file_content: bytes = b"hello world\n"

    # CPIO layer overrides
    cpio_entries: list = field(default_factory=list)  # [(name, data, mode)]

    # DVZip layer overrides
    dvzip_chunk_size: int = 0x10000
    dvzip_raw: Optional[bytes] = None  # If set, bypass normal encoding

    # Raw override: skip all encoding, send these exact bytes
    raw_bytes: Optional[bytes] = None

    # XPC layer overrides (used when --mode xpc)
    xpc_raw: Optional[bytes] = None       # Raw XPC wire-format bytes (bypass plist encoding)
    xpc_method: Optional[str] = None      # Override XPC method selector
    xpc_service: Optional[str] = None     # Override target XPC service name
    xpc_format: str = "bplist"             # Encoding: "bplist", "nskeyed", "wire"
    xpc_method_sequence: list = field(default_factory=list)  # Multi-method sequence
    xpc_sequence_plists: list = field(default_factory=list)  # Plists for each step
    xpc_flags: dict = field(default_factory=dict)  # Extra XPC flags (fd inject, etc.)

    # V14: Protocol sequence — additional steps to send after this input
    # on the same TLS connection. Enables Discover→Ask→Upload chains.
    sequence_steps: list = field(default_factory=list)  # list[AirDropInput]

    # V21: Connection-level attack mode — how bytes are sent at TCP/TLS level.
    # "normal": single send (default)
    # "split": break wire into random chunks with small delays
    # "slow": send 1 byte at a time (exercises incremental HTTP parser)
    # "pipeline": send wire_bytes + a second request back-to-back
    # "halfclose": send partial data then shutdown(SHUT_WR)
    # "doublesend": send wire_bytes twice immediately
    # "reset": send wire_bytes then RST the connection (no clean close)
    conn_mode: str = "normal"

    # Metadata
    origin: str = "seed"  # "seed", "mutated", "splice", "havoc"
    parent_id: Optional[str] = None
    mutation_log: list = field(default_factory=list)

    def __getstate__(self):
        return self.__dict__

    def __setstate__(self, state):
        # V14 compat: add sequence_steps if missing (old .pkl files)
        if 'sequence_steps' not in state:
            state['sequence_steps'] = []
        # V15 compat: add XPC fields if missing
        for xpc_field, default in [
            ('xpc_raw', None), ('xpc_method', None), ('xpc_service', None),
            ('xpc_format', 'bplist'), ('xpc_method_sequence', []),
            ('xpc_sequence_plists', []), ('xpc_flags', {}),
        ]:
            if xpc_field not in state:
                state[xpc_field] = default
        # V21 compat: add conn_mode if missing
        if 'conn_mode' not in state:
            state['conn_mode'] = 'normal'
        self.__dict__.update(state)

    def size(self) -> int:
        """Approximate size of this input."""
        base = 0
        if self.raw_bytes:
            base = len(self.raw_bytes)
        else:
            base = len(str(self.plist_data)) + len(self.file_content)
        # Include sequence steps
        for step in self.sequence_steps:
            base += step.size()
        return base

    def fingerprint(self) -> str:
        """Content-based fingerprint for dedup."""
        h = hashlib.sha256()
        h.update(self.endpoint.encode())
        h.update(json.dumps(self.http_headers, sort_keys=True).encode())
        h.update(pickle.dumps(self.plist_data))
        h.update(self.file_content)
        if self.raw_bytes:
            h.update(self.raw_bytes)
        # XPC overrides
        if self.xpc_raw:
            h.update(self.xpc_raw)
        if self.xpc_method:
            h.update(self.xpc_method.encode())
        if self.xpc_service:
            h.update(self.xpc_service.encode())
        h.update(self.xpc_format.encode())
        if self.xpc_method_sequence:
            h.update(pickle.dumps(self.xpc_method_sequence))
        # Include sequence steps in fingerprint
        for step in self.sequence_steps:
            h.update(step.endpoint.encode())
            h.update(pickle.dumps(step.plist_data))
        return h.hexdigest()[:16]


# ─── Corpus Entry ─────────────────────────────────────────────

@dataclass
class CorpusEntry:
    """A single entry in the fuzzing corpus."""

    id: str                          # Unique identifier
    input: AirDropInput              # The structured input
    bitmap_hash: bytes = b""         # SHA-256 of classified bitmap
    edge_count: int = 0              # Number of edges hit
    new_edges: int = 0               # Edges this entry uniquely found
    new_hit_buckets: int = 0         # New hit-count buckets found
    raw_size: int = 0                # Size of encoded bytes sent

    # Scheduling metadata (used by AFLFast)
    times_selected: int = 0          # How many times chosen for fuzzing
    times_fuzzed: int = 0            # How many mutations generated from this
    times_found_new: int = 0         # How many children found new coverage
    energy: float = 1.0              # Current energy (mutations to generate)
    depth: int = 0                   # Depth in the mutation tree
    exec_time_us: int = 0            # Execution time in microseconds
    handicap: int = 0                # Handicap for late-discovered seeds

    # Timestamps
    created_at: float = field(default_factory=time.time)
    last_fuzzed_at: float = 0.0

    # Response info
    response_status: int = 0
    response_outcome: str = ""       # "normal", "crash", "hang", etc.

    @property
    def score(self) -> float:
        """AFL-style score: more new edges + less fuzzed = higher priority."""
        age_factor = 1.0 / max(self.times_fuzzed + 1, 1)
        edge_factor = self.new_edges * 100 + self.new_hit_buckets * 10
        size_factor = 1.0 / max(self.raw_size / 1024, 1)
        return edge_factor * age_factor * size_factor


# ─── Corpus ───────────────────────────────────────────────────

class Corpus:
    """
    Manages the seed queue with coverage-guided deduplication.

    Key invariants:
      - Every entry in the corpus discovered at least one new edge
        or hit-count bucket (or is a seed)
      - No two entries have exactly the same coverage fingerprint
      - The virgin map tracks all globally discovered coverage
    """

    def __init__(self, output_dir: str = "./airfuzz_output"):
        self.entries: list[CorpusEntry] = []
        self.virgin = VirginMap()
        self.output_dir = Path(output_dir)
        self.corpus_dir = self.output_dir / "corpus"
        self.crashes_dir = self.output_dir / "crashes"
        self.hangs_dir = self.output_dir / "hangs"
        self._seen_hashes: set[bytes] = set()
        self._crash_hashes: set[str] = set()   # for crash dedup
        self._dup_crash_count = 0               # duplicate crashes suppressed
        self._id_counter = 0
        self._total_execs = 0
        self._start_time = time.time()

        # Create directories
        for d in (self.corpus_dir, self.crashes_dir, self.hangs_dir):
            d.mkdir(parents=True, exist_ok=True)

    def _next_id(self) -> str:
        self._id_counter += 1
        return f"id:{self._id_counter:06d}"

    @property
    def size(self) -> int:
        return len(self.entries)

    @property
    def total_edges(self) -> int:
        return self.virgin.total_edges_found()

    def add_seed(self, inp: AirDropInput) -> CorpusEntry:
        """Add a seed input (always accepted, no coverage check)."""
        entry = CorpusEntry(
            id=self._next_id(),
            input=inp,
            raw_size=inp.size(),
            depth=0,
        )
        self.entries.append(entry)
        self._save_entry(entry, self.corpus_dir)
        return entry

    def evaluate(self, inp: AirDropInput, trace: Bitmap,
                 exec_time_us: int = 0, response_status: int = 0,
                 response_outcome: str = "normal",
                 raw_size: int = 0) -> tuple[Optional[CorpusEntry], CoverageDiff]:
        """
        Evaluate a test case against current coverage.

        Returns (entry_or_None, diff):
          - entry is non-None if the input was added to corpus (new coverage)
          - diff describes what new coverage was found
        """
        # Note: _total_execs is incremented by the main fuzzing loop for ALL
        # executions, not just those that reach evaluate(). This prevents
        # underreporting when most executions produce 0 new edges.
        diff = compute_diff(self.virgin, trace)

        bm_hash = trace.hash()

        # Dedup: if exact same coverage fingerprint, skip
        if bm_hash in self._seen_hashes and not diff.is_interesting:
            return None, diff

        if not diff.is_interesting:
            return None, diff

        # New coverage found — add to corpus
        self.virgin.update(trace)
        self._seen_hashes.add(bm_hash)

        entry = CorpusEntry(
            id=self._next_id(),
            input=inp,
            bitmap_hash=bm_hash,
            edge_count=trace.edge_count(),
            new_edges=diff.new_edges,
            new_hit_buckets=diff.new_hit_buckets,
            raw_size=raw_size or inp.size(),
            exec_time_us=exec_time_us,
            response_status=response_status,
            response_outcome=response_outcome,
            depth=(self._find_parent_depth(inp) + 1),
        )
        self.entries.append(entry)
        self._save_entry(entry, self.corpus_dir)

        return entry, diff

    def save_crash(self, inp: AirDropInput, trace: Bitmap,
                   crash_info: str = "") -> str:
        """Save a crash-inducing input (deduplicated by coverage bitmap + structure).

        V15: Enhanced dedup — uses both bitmap hash AND structural input hash.
        When bitmaps are empty (e.g. Frida died before stop_coverage), falls
        back to structural dedup: endpoint + plist key set + size bucket +
        mutation layer. This prevents saving 50 copies of the same crash
        while still catching structurally distinct crashes with empty bitmaps.

        Returns the path to the saved crash, or empty string if duplicate.
        """
        import hashlib as _hl

        # Primary dedup: classified bitmap hash + endpoint
        bm_hash = trace.hash().hex()[:16]
        ep = inp.endpoint[:100] if hasattr(inp, 'endpoint') else ""
        dedup_key = f"{bm_hash}:{ep}"

        # V15: Secondary structural dedup for empty-bitmap crashes.
        # When Frida dies before coverage collection, bitmap is all-zeros.
        # Use input structure to deduplicate instead.
        is_empty_bitmap = (trace.edge_count() == 0)
        if is_empty_bitmap:
            # Build structural fingerprint
            pkeys = ""
            if inp.plist_data and isinstance(inp.plist_data, dict):
                pkeys = ",".join(sorted(inp.plist_data.keys())[:10])
            size_bucket = inp.size() // 256  # 256-byte granularity
            has_raw = "R" if inp.raw_bytes else "N"
            has_cpio = "C" if inp.cpio_entries else "N"
            # Include primary mutation layer for dedup
            layers = set()
            for m in (inp.mutation_log or []):
                if ":" in str(m):
                    layers.add(str(m).split(":")[0])
            layer_sig = ",".join(sorted(layers)[:5])
            struct_str = f"{ep}|{pkeys}|{size_bucket}|{has_raw}{has_cpio}|{layer_sig}"
            struct_hash = _hl.md5(struct_str.encode()).hexdigest()[:12]
            dedup_key = f"empty:{struct_hash}"

        if dedup_key in self._crash_hashes:
            self._dup_crash_count += 1
            return ""  # duplicate — suppress

        self._crash_hashes.add(dedup_key)

        entry = CorpusEntry(
            id=self._next_id(),
            input=inp,
            edge_count=trace.edge_count(),
            response_outcome="crash",
        )
        path = self._save_entry(entry, self.crashes_dir)
        # Also save crash info
        info_path = path.with_suffix(".info.txt")
        info_path.write_text(crash_info)
        return str(path)

    def save_hang(self, inp: AirDropInput, trace: Bitmap,
                  hang_info: str = "") -> str:
        """Save a hang-inducing input."""
        entry = CorpusEntry(
            id=self._next_id(),
            input=inp,
            edge_count=trace.edge_count(),
            response_outcome="hang",
        )
        path = self._save_entry(entry, self.hangs_dir)
        info_path = path.with_suffix(".info.txt")
        info_path.write_text(hang_info)
        return str(path)

    def _find_parent_depth(self, inp: AirDropInput) -> int:
        if inp.parent_id:
            # parent_id is a content fingerprint, match against entry fingerprints
            for e in self.entries:
                if e.input.fingerprint() == inp.parent_id:
                    return e.depth
                # Also check corpus ID in case caller used that
                if e.id == inp.parent_id:
                    return e.depth
        return 0

    def _save_entry(self, entry: CorpusEntry, directory: Path) -> Path:
        """Save entry to disk."""
        safe_id = entry.id.replace(":", "_")
        path = directory / f"{safe_id}.pkl"
        with open(path, "wb") as f:
            pickle.dump(entry, f)
        return path

    def load(self, directory: Optional[str] = None):
        """Load corpus entries from disk."""
        load_dir = Path(directory) if directory else self.corpus_dir
        if not load_dir.exists():
            return
        for p in sorted(load_dir.glob("*.pkl")):
            with open(p, "rb") as f:
                entry = pickle.load(f)
            self.entries.append(entry)
            if entry.bitmap_hash:
                self._seen_hashes.add(entry.bitmap_hash)

    def stats(self) -> dict:
        """Return corpus statistics."""
        now = time.time()
        elapsed = now - self._start_time

        # Windowed speed: execs in last 5 seconds for accurate instantaneous rate
        if not hasattr(self, '_speed_window'):
            self._speed_window = []  # list of (timestamp, total_execs)
        self._speed_window.append((now, self._total_execs))
        # Trim to last 5 seconds
        cutoff = now - 5.0
        self._speed_window = [(t, e) for t, e in self._speed_window if t >= cutoff]
        if len(self._speed_window) >= 2:
            dt = self._speed_window[-1][0] - self._speed_window[0][0]
            de = self._speed_window[-1][1] - self._speed_window[0][1]
            windowed_speed = de / max(dt, 0.01)
        else:
            windowed_speed = self._total_execs / max(elapsed, 0.01)

        unique_crashes = len(list(self.crashes_dir.glob("*.pkl")))
        return {
            "corpus_size": len(self.entries),
            "total_edges": self.total_edges,
            "total_execs": self._total_execs,
            "execs_per_sec": windowed_speed,
            "elapsed_sec": elapsed,
            "crashes": unique_crashes,
            "dup_crashes": self._dup_crash_count,
            "hangs": len(list(self.hangs_dir.glob("*.pkl"))),
            "max_depth": max((e.depth for e in self.entries), default=0),
            "avg_size": (
                sum(e.raw_size for e in self.entries) / max(len(self.entries), 1)
            ),
        }

    def minimize(self):
        """
        Corpus minimization: keep the smallest input for each unique
        coverage fingerprint.

        After minimization, every unique edge set is still represented,
        but with fewer/smaller inputs. This speeds up subsequent
        fuzzing cycles by reducing the queue size.
        """
        if not self.entries:
            return

        # Group entries by bitmap hash — entries with the same hash
        # covered the exact same set of edges, so only the smallest is needed.
        by_hash: dict[bytes, list[CorpusEntry]] = {}
        no_hash: list[CorpusEntry] = []

        for e in self.entries:
            if e.bitmap_hash:
                by_hash.setdefault(e.bitmap_hash, []).append(e)
            else:
                no_hash.append(e)

        # For each hash group, keep the smallest entry
        keepers = []
        for bm_hash, group in by_hash.items():
            best = min(group, key=lambda x: x.raw_size)
            keepers.append(best)

        # Keep unhashed entries (seeds without coverage data)
        keepers.extend(no_hash)

        # Sort by creation time to preserve discovery order
        keepers.sort(key=lambda x: x.created_at)

        removed = len(self.entries) - len(keepers)
        self.entries = keepers

        return removed
