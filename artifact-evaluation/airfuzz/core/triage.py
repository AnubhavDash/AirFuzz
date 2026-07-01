# ============================================================================
# Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
#          AirDrop and Android Quick Share Proximity Transfer Protocols
# Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
# Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
# ============================================================================
"""
Crash triage and deduplication for AirFuzz.

Analyzes a set of crash/hang inputs and groups them by:
  1. Coverage fingerprint (same edges → likely same bug)
  2. Crash signature (outcome + status + error pattern)
  3. Endpoint + mutation ancestry

Produces a triage report ranking unique bugs by:
  - Severity (crash > hang > error)
  - Reproducibility
  - Input size (smaller = easier to analyze)

Usage:
  python3 -m airfuzz triage --crash-dir ./airfuzz_output/crashes/
  python3 -m airfuzz triage --output-dir ./airfuzz_output/
"""

from __future__ import annotations

import hashlib
import pickle
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .corpus import AirDropInput, CorpusEntry
from ..protocol.encoder import encode_input


@dataclass
class CrashSignature:
    """Unique crash signature for deduplication."""
    endpoint: str
    outcome: str         # "crash", "hang", etc.
    status: int
    error_pattern: str   # Normalized error message
    bitmap_hash: bytes

    @property
    def key(self) -> str:
        """Deduplication key — primarily based on coverage + outcome."""
        h = hashlib.sha256()
        h.update(self.endpoint.encode())
        h.update(self.outcome.encode())
        h.update(self.bitmap_hash)
        return h.hexdigest()[:12]

    def __hash__(self):
        return hash(self.key)

    def __eq__(self, other):
        return isinstance(other, CrashSignature) and self.key == other.key


@dataclass
class TriageGroup:
    """A group of crashes with the same signature."""
    signature: CrashSignature
    entries: list[tuple[Path, AirDropInput]] = field(default_factory=list)
    info_texts: list[str] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.entries)

    @property
    def smallest(self) -> Optional[tuple[Path, AirDropInput]]:
        if not self.entries:
            return None
        return min(self.entries, key=lambda x: len(encode_input(x[1])))

    @property
    def severity(self) -> int:
        """Higher = more severe. Used for sorting."""
        s = self.signature
        if s.outcome == "crash":
            if "SIGSEGV" in s.error_pattern or "SIGABRT" in s.error_pattern:
                return 100
            if s.status == 0:
                return 90
            return 80
        if s.outcome == "hang":
            return 50
        if s.status >= 500:
            return 40
        return 10


def _normalize_error(msg: str) -> str:
    """Normalize error messages for dedup (strip addresses, PIDs, etc.)."""
    import re
    # Remove UUIDs first (before number replacement breaks them)
    msg = re.sub(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}',
                 'UUID', msg)
    # Remove hex addresses
    msg = re.sub(r'0x[0-9a-fA-F]+', '0xADDR', msg)
    # Remove PIDs and thread IDs (4+ digit numbers)
    msg = re.sub(r'\b\d{4,}\b', 'NUM', msg)
    return msg.strip()


def _load_entry(path: Path) -> tuple[AirDropInput, str, bytes]:
    """Load crash entry, return (input, outcome, bitmap_hash)."""
    with open(path, "rb") as f:
        obj = pickle.load(f)

    if isinstance(obj, CorpusEntry):
        return obj.input, obj.response_outcome, obj.bitmap_hash
    elif isinstance(obj, AirDropInput):
        return obj, "unknown", b""
    else:
        raise ValueError(f"Unknown type: {type(obj)}")


def _load_info(pkl_path: Path) -> str:
    """Load crash info text if it exists."""
    info_path = pkl_path.with_suffix(".info.txt")
    if info_path.exists():
        return info_path.read_text()
    return ""


def triage_crashes(crash_dir: Path, hang_dir: Optional[Path] = None) -> list[TriageGroup]:
    """
    Load and triage all crashes (and optionally hangs).

    Returns groups sorted by severity (highest first).
    """
    groups: dict[str, TriageGroup] = {}

    dirs = [(crash_dir, "crash")]
    if hang_dir and hang_dir.exists():
        dirs.append((hang_dir, "hang"))

    for directory, default_outcome in dirs:
        if not directory.exists():
            continue

        for pkl_path in sorted(directory.glob("*.pkl")):
            try:
                inp, outcome, bm_hash = _load_entry(pkl_path)
                info = _load_info(pkl_path)

                if outcome in ("", "unknown"):
                    outcome = default_outcome

                error_pattern = _normalize_error(info)

                sig = CrashSignature(
                    endpoint=inp.endpoint,
                    outcome=outcome,
                    status=0,  # Don't have status in saved data — use 0
                    error_pattern=error_pattern,
                    bitmap_hash=bm_hash,
                )

                key = sig.key
                if key not in groups:
                    groups[key] = TriageGroup(signature=sig)

                groups[key].entries.append((pkl_path, inp))
                if info:
                    groups[key].info_texts.append(info)

            except Exception as e:
                print(f"  Warning: Failed to load {pkl_path.name}: {e}",
                      file=sys.stderr)

    # Sort by severity (descending), then by count (descending)
    result = sorted(groups.values(),
                    key=lambda g: (g.severity, g.count), reverse=True)
    return result


def print_triage_report(groups: list[TriageGroup]):
    """Pretty-print the triage report."""
    total_inputs = sum(g.count for g in groups)

    print()
    print("=" * 70)
    print("  AirFuzz — Crash Triage Report")
    print("=" * 70)
    print(f"  Total inputs: {total_inputs}")
    print(f"  Unique bugs:  {len(groups)}")
    print("=" * 70)
    print()

    for i, group in enumerate(groups):
        sig = group.signature
        smallest = group.smallest

        print(f"  Bug #{i+1}  [{sig.key}]")
        print(f"  {'─' * 50}")
        print(f"    Severity:   {group.severity}")
        print(f"    Outcome:    {sig.outcome}")
        print(f"    Endpoint:   {sig.endpoint}")
        print(f"    Count:      {group.count} inputs")

        if sig.error_pattern:
            preview = sig.error_pattern[:120]
            print(f"    Error:      {preview}")

        if smallest:
            path, inp = smallest
            wire_size = len(encode_input(inp))
            print(f"    Smallest:   {path.name} ({wire_size} bytes)")
            if inp.mutation_log:
                print(f"    Mutations:  {inp.mutation_log[:5]}")

        if group.info_texts:
            print(f"    Info:       {group.info_texts[0][:100]}")

        print()

    # Summary table
    print("  Summary by outcome:")
    by_outcome = defaultdict(int)
    for g in groups:
        by_outcome[g.signature.outcome] += g.count
    for outcome, count in sorted(by_outcome.items()):
        print(f"    {outcome:12s}: {count} inputs")
    print()


def triage_main(args):
    """Entry point for `python -m airfuzz triage`."""
    output_dir = Path(args.output_dir) if args.output_dir else None
    crash_dir = Path(args.crash_dir) if args.crash_dir else None
    hang_dir = None

    if output_dir:
        crash_dir = crash_dir or output_dir / "crashes"
        hang_dir = output_dir / "hangs"
    elif not crash_dir:
        print("Error: Specify --crash-dir or --output-dir")
        sys.exit(1)

    if not crash_dir.exists():
        print(f"Error: {crash_dir} does not exist")
        sys.exit(1)

    print(f"[*] Triaging crashes from {crash_dir}...")
    groups = triage_crashes(crash_dir, hang_dir)

    if not groups:
        print("  No crashes/hangs found.")
        return

    print_triage_report(groups)

    # Export smallest inputs per group
    if args.export_dir:
        export = Path(args.export_dir)
        export.mkdir(parents=True, exist_ok=True)
        for i, group in enumerate(groups):
            smallest = group.smallest
            if smallest:
                path, inp = smallest
                wire = encode_input(inp)
                # Save raw wire
                raw_path = export / f"bug_{i+1:03d}_{group.signature.key}.raw"
                raw_path.write_bytes(wire)
                # Save pickle
                pkl_path = export / f"bug_{i+1:03d}_{group.signature.key}.pkl"
                with open(pkl_path, "wb") as f:
                    pickle.dump(inp, f)
        print(f"[*] Exported {len(groups)} unique bugs to {export}")
