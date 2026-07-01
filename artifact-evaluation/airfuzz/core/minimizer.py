# ============================================================================
# Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
#          AirDrop and Android Quick Share Proximity Transfer Protocols
# Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
# Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
# ============================================================================
"""
AirFuzz crash/input minimizer.

Reduces a crash-inducing input to its minimal form while
preserving the crash behavior. Uses two strategies:

  1. **Structural minimization**: remove plist fields, CPIO entries,
     HTTP headers one-at-a-time and re-test.
  2. **Byte-level minimization**: binary-search shrink of raw bytes
     (similar to afl-tmin).

Usage from CLI:
  sudo python3 -m airfuzz.core.minimizer \\
    --crash ./airfuzz_output/crashes/crash_001.pkl \\
    --mode local --target fe80::... -o minimized.pkl

Usage from code:
  minimizer = Minimizer(executor)
  minimal = minimizer.minimize(crash_input, max_rounds=100)
"""

from __future__ import annotations

import copy
import pickle
import time
from pathlib import Path
from typing import Callable, Optional

from .corpus import AirDropInput
from .coverage import Bitmap
from ..protocol.encoder import encode_input
from ..protocol.decoder import FuzzResponse, Outcome


class Minimizer:
    """
    Minimizes a crash/hang-inducing input while preserving the behavior.

    Strategy:
      1. Remove each plist field → test → keep removal if still triggers
      2. Remove each HTTP header → test → keep removal if still triggers
      3. Shrink file_content via binary search
      4. Remove CPIO entries one by one
      5. Byte-level trim of raw wire output
    """

    def __init__(self, execute_fn: Callable[[AirDropInput], FuzzResponse],
                 target_outcome: Optional[Outcome] = None,
                 target_status: Optional[int] = None,
                 verbose: bool = True):
        """
        Args:
            execute_fn: Callable that takes AirDropInput, returns FuzzResponse.
            target_outcome: The outcome to preserve (e.g. Outcome.CRASH).
                           If None, any crash/hang is considered a match.
            target_status: HTTP status to match (e.g. 500). If None, ignored.
            verbose: Print progress.
        """
        self.execute = execute_fn
        self.target_outcome = target_outcome
        self.target_status = target_status
        self.verbose = verbose
        self._execs = 0
        self._reductions = 0

    def minimize(self, inp: AirDropInput, max_rounds: int = 200) -> AirDropInput:
        """
        Minimize input while preserving crash behavior.

        Returns the smallest input that still triggers the target behavior.
        """
        current = copy.deepcopy(inp)

        if not self._triggers(current):
            if self.verbose:
                print("  [!] Input does not trigger target behavior. Returning as-is.")
            return current

        initial_size = len(encode_input(current))
        if self.verbose:
            print(f"  [*] Starting minimization: {initial_size} bytes")
            print(f"      Target: outcome={self.target_outcome}, status={self.target_status}")

        rounds = 0

        # Phase 1: Structural — remove plist fields
        current = self._minimize_plist(current)
        rounds += 1

        # Phase 2: Structural — remove HTTP headers
        current = self._minimize_headers(current)
        rounds += 1

        # Phase 3: Structural — remove CPIO entries
        if current.cpio_entries:
            current = self._minimize_cpio_entries(current)
            rounds += 1

        # Phase 4: Shrink file content (binary search)
        if len(current.file_content) > 1:
            current = self._minimize_file_content(current)
            rounds += 1

        # Phase 5: Shrink plist string/bytes values
        current = self._minimize_plist_values(current)
        rounds += 1

        # Phase 6: Byte-level trim of raw encoding
        if current.raw_bytes:
            current = self._minimize_raw(current, max_rounds - rounds)

        final_size = len(encode_input(current))
        if self.verbose:
            reduction = (1 - final_size / max(initial_size, 1)) * 100
            print(f"\n  [*] Minimization complete:")
            print(f"      {initial_size} → {final_size} bytes "
                  f"({reduction:.1f}% reduction)")
            print(f"      {self._execs} executions, "
                  f"{self._reductions} successful reductions")

        return current

    def _triggers(self, inp: AirDropInput) -> bool:
        """Test if input still triggers the target behavior."""
        self._execs += 1
        try:
            resp = self.execute(inp)
        except Exception:
            return False

        if self.target_outcome is not None:
            if resp.outcome != self.target_outcome:
                return False
        else:
            # Default: match any crash or hang
            if not (resp.is_crash or resp.is_hang):
                return False

        if self.target_status is not None:
            if resp.status != self.target_status:
                return False

        return True

    def _minimize_plist(self, inp: AirDropInput) -> AirDropInput:
        """Remove plist fields one at a time."""
        if not isinstance(inp.plist_data, dict) or not inp.plist_data:
            return inp

        if self.verbose:
            print(f"  [1] Minimizing plist ({len(inp.plist_data)} fields)...")

        current = copy.deepcopy(inp)
        keys = list(current.plist_data.keys())

        for key in keys:
            if key not in current.plist_data:
                continue
            candidate = copy.deepcopy(current)
            del candidate.plist_data[key]
            if self._triggers(candidate):
                current = candidate
                self._reductions += 1
                if self.verbose:
                    print(f"      Removed field: {key!r}")

        return current

    def _minimize_headers(self, inp: AirDropInput) -> AirDropInput:
        """Remove HTTP headers one at a time."""
        if not inp.http_headers:
            return inp

        if self.verbose:
            print(f"  [2] Minimizing headers ({len(inp.http_headers)} headers)...")

        current = copy.deepcopy(inp)
        keys = list(current.http_headers.keys())

        for key in keys:
            if key not in current.http_headers:
                continue
            candidate = copy.deepcopy(current)
            del candidate.http_headers[key]
            if self._triggers(candidate):
                current = candidate
                self._reductions += 1
                if self.verbose:
                    print(f"      Removed header: {key!r}")

        return current

    def _minimize_cpio_entries(self, inp: AirDropInput) -> AirDropInput:
        """Remove CPIO entries one at a time."""
        if not inp.cpio_entries:
            return inp

        if self.verbose:
            print(f"  [3] Minimizing CPIO entries ({len(inp.cpio_entries)} entries)...")

        current = copy.deepcopy(inp)

        i = len(current.cpio_entries) - 1
        while i >= 0 and current.cpio_entries:
            candidate = copy.deepcopy(current)
            removed = candidate.cpio_entries.pop(i)
            if self._triggers(candidate):
                current = candidate
                self._reductions += 1
                if self.verbose:
                    name = removed[0] if isinstance(removed, tuple) else str(removed)
                    print(f"      Removed CPIO entry: {name!r}")
            i -= 1

        return current

    def _minimize_file_content(self, inp: AirDropInput) -> AirDropInput:
        """Binary-search shrink of file_content."""
        if len(inp.file_content) <= 1:
            return inp

        if self.verbose:
            print(f"  [4] Minimizing file content ({len(inp.file_content)} bytes)...")

        current = copy.deepcopy(inp)
        content = current.file_content

        # Try empty
        candidate = copy.deepcopy(current)
        candidate.file_content = b""
        if self._triggers(candidate):
            self._reductions += 1
            if self.verbose:
                print(f"      Reduced to 0 bytes (empty)")
            return candidate

        # Binary search for minimum size
        lo, hi = 1, len(content)
        while lo < hi:
            mid = (lo + hi) // 2
            candidate = copy.deepcopy(current)
            candidate.file_content = content[:mid]
            if self._triggers(candidate):
                hi = mid
                current = candidate
                self._reductions += 1
            else:
                lo = mid + 1

        if self.verbose:
            print(f"      Reduced to {len(current.file_content)} bytes")

        return current

    def _minimize_plist_values(self, inp: AirDropInput) -> AirDropInput:
        """Shrink string and bytes values in plist fields."""
        if not isinstance(inp.plist_data, dict) or not inp.plist_data:
            return inp

        if self.verbose:
            print(f"  [5] Minimizing plist values...")

        current = copy.deepcopy(inp)

        for key in list(current.plist_data.keys()):
            val = current.plist_data[key]

            if isinstance(val, str) and len(val) > 1:
                # Try empty string
                candidate = copy.deepcopy(current)
                candidate.plist_data[key] = ""
                if self._triggers(candidate):
                    current = candidate
                    self._reductions += 1
                    continue

                # Try shorter string (binary search)
                lo, hi = 1, len(val)
                while lo < hi:
                    mid = (lo + hi) // 2
                    candidate = copy.deepcopy(current)
                    candidate.plist_data[key] = val[:mid]
                    if self._triggers(candidate):
                        hi = mid
                        current = candidate
                        self._reductions += 1
                    else:
                        lo = mid + 1

            elif isinstance(val, bytes) and len(val) > 1:
                # Try empty
                candidate = copy.deepcopy(current)
                candidate.plist_data[key] = b""
                if self._triggers(candidate):
                    current = candidate
                    self._reductions += 1
                    continue

                # Binary search
                lo, hi = 1, len(val)
                while lo < hi:
                    mid = (lo + hi) // 2
                    candidate = copy.deepcopy(current)
                    candidate.plist_data[key] = val[:mid]
                    if self._triggers(candidate):
                        hi = mid
                        current = candidate
                        self._reductions += 1
                    else:
                        lo = mid + 1

        return current

    def _minimize_raw(self, inp: AirDropInput, max_rounds: int) -> AirDropInput:
        """Byte-level minimization for raw_bytes override."""
        if not inp.raw_bytes or len(inp.raw_bytes) <= 1:
            return inp

        if self.verbose:
            print(f"  [6] Minimizing raw bytes ({len(inp.raw_bytes)} bytes)...")

        current = copy.deepcopy(inp)
        raw = current.raw_bytes
        rounds = 0

        # Pass 1: Try removing progressively larger blocks
        block_sizes = [len(raw) // 2, len(raw) // 4, len(raw) // 8,
                       32, 16, 8, 4, 2, 1]

        for bsize in block_sizes:
            if bsize <= 0 or rounds >= max_rounds:
                break
            i = 0
            while i + bsize <= len(current.raw_bytes) and rounds < max_rounds:
                candidate = copy.deepcopy(current)
                data = bytearray(candidate.raw_bytes)
                candidate.raw_bytes = bytes(data[:i] + data[i + bsize:])
                rounds += 1
                if self._triggers(candidate):
                    current = candidate
                    self._reductions += 1
                else:
                    i += bsize

        # Pass 2: Try zeroing remaining bytes (simplification)
        for i in range(len(current.raw_bytes)):
            if rounds >= max_rounds:
                break
            if current.raw_bytes[i] == 0:
                continue
            candidate = copy.deepcopy(current)
            data = bytearray(candidate.raw_bytes)
            data[i] = 0
            candidate.raw_bytes = bytes(data)
            rounds += 1
            if self._triggers(candidate):
                current = candidate
                self._reductions += 1

        if self.verbose:
            print(f"      Reduced to {len(current.raw_bytes)} bytes")

        return current


# ─── CLI Entry Point ──────────────────────────────────────────

def main(args=None):
    import argparse

    if args is None:
        parser = argparse.ArgumentParser(
            description="AirFuzz input minimizer — reduce crash inputs to minimal form",
        )
        parser.add_argument("--crash", required=True,
                            help="Path to crash pickle (.pkl)")
        parser.add_argument("--mode", choices=["local", "remote"],
                            default="local")
        parser.add_argument("--target", "-t", type=str, default=None)
        parser.add_argument("--port", "-p", type=int, default=8770)
        parser.add_argument("--interface", default="awdl0")
        parser.add_argument("--timeout", type=float, default=10)
        parser.add_argument("--max-rounds", type=int, default=200)
        parser.add_argument("-o", "--output", type=str, default=None)
        args = parser.parse_args()

    # Load crash input
    crash_path = Path(args.crash)
    with open(crash_path, "rb") as f:
        obj = pickle.load(f)
    # Support both CorpusEntry and bare AirDropInput
    if hasattr(obj, 'input'):
        crash_input = obj.input
    else:
        crash_input = obj
    print(f"[*] Loaded crash input from {crash_path}")
    print(f"    Endpoint: {crash_input.endpoint}")
    print(f"    Wire size: {len(encode_input(crash_input))} bytes")

    # Build executor based on mode
    if args.mode == "local":
        from ..targets.macos_local import MacOSLocalExecutor
        executor = MacOSLocalExecutor(
            target=args.target, port=args.port,
            interface=args.interface, timeout=args.timeout,
        )
        executor.setup()

        def execute_fn(inp):
            resp, _bm = executor.execute(inp)
            return resp
    else:
        from ..targets.ios_remote import iOSRemoteExecutor
        if not args.target:
            parser.error("Remote mode requires --target")
        executor = iOSRemoteExecutor(
            args.target, args.port, args.interface, args.timeout,
        )
        executor.setup()

        def execute_fn(inp):
            resp, _bm = executor.execute(inp)
            return resp

    # Determine target outcome from the crash info file
    info_path = crash_path.with_suffix(".txt")
    target_outcome = None
    if info_path.exists():
        info_text = info_path.read_text()
        if "crash" in info_text.lower():
            target_outcome = Outcome.CRASH
        elif "hang" in info_text.lower():
            target_outcome = Outcome.HANG

    # Minimize
    minimizer = Minimizer(
        execute_fn=execute_fn,
        target_outcome=target_outcome,
    )
    minimal = minimizer.minimize(crash_input, max_rounds=args.max_rounds)

    # Save
    output_path = args.output or str(crash_path).replace(".pkl", "_minimized.pkl")
    with open(output_path, "wb") as f:
        pickle.dump(minimal, f)

    wire = encode_input(minimal)
    print(f"\n[*] Saved minimized input to {output_path}")
    print(f"    Wire size: {len(wire)} bytes")

    # Also save as raw bytes for easy replay
    raw_path = Path(output_path).with_suffix(".raw")
    raw_path.write_bytes(wire)
    print(f"    Raw wire: {raw_path}")

    if hasattr(executor, "teardown"):
        executor.teardown()


if __name__ == "__main__":
    main()
