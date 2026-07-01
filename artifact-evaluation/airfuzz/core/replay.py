# ============================================================================
# Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
#          AirDrop and Android Quick Share Proximity Transfer Protocols
# Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
# Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
# ============================================================================
"""
Crash/hang replayer for AirFuzz.

Re-sends a saved crash input to the target and reports the outcome.
Useful for confirming reproducibility after a fuzzing session.

Usage:
  # Replay a single crash
  sudo python3 -m airfuzz replay --crash ./airfuzz_output/crashes/id_000042.pkl \\
    --target fe80::... --port 8770

  # Replay all crashes in a directory
  sudo python3 -m airfuzz replay --crash-dir ./airfuzz_output/crashes/ \\
    --target fe80::... --port 8770

  # Replay with raw wire dump
  sudo python3 -m airfuzz replay --crash ./crash.pkl --dump-raw crash.raw
"""

from __future__ import annotations

import pickle
import sys
import time
from pathlib import Path
from typing import Optional

from .corpus import AirDropInput, CorpusEntry
from ..protocol.encoder import encode_input
from ..protocol.decoder import FuzzResponse, Outcome


def replay_input(inp: AirDropInput, executor, verbose: bool = True) -> FuzzResponse:
    """Replay a single input and return the response."""
    wire = encode_input(inp)
    if verbose:
        print(f"    Endpoint: {inp.endpoint}")
        print(f"    Wire size: {len(wire)} bytes")
        print(f"    Plist keys: {list(inp.plist_data.keys()) if inp.plist_data else '(none)'}")
        print(f"    Mutations: {inp.mutation_log or '(seed)'}")

    resp, bitmap = executor.execute(inp)

    if verbose:
        print(f"    Outcome: {resp.outcome.value}")
        print(f"    Status: {resp.status}")
        print(f"    Elapsed: {resp.elapsed_ms:.0f}ms")
        print(f"    Edges: {bitmap.edge_count()}")
        if resp.error_msg:
            print(f"    Error: {resp.error_msg}")
        if resp.body:
            print(f"    Body: {resp.body[:200]!r}")

    return resp


def load_crash(path: Path) -> AirDropInput:
    """Load a crash pickle — supports both CorpusEntry and bare AirDropInput."""
    with open(path, "rb") as f:
        obj = pickle.load(f)
    if isinstance(obj, CorpusEntry):
        return obj.input
    elif isinstance(obj, AirDropInput):
        return obj
    else:
        raise ValueError(f"Unknown pickle type: {type(obj)}")


def replay_main(args):
    """Entry point for `python -m airfuzz replay`."""
    # Build executor
    if args.mode == "local":
        from ..targets.macos_local import MacOSLocalExecutor
        executor = MacOSLocalExecutor(
            target=args.target, port=args.port,
            interface=args.interface, timeout=args.timeout,
        )
    else:
        from ..targets.ios_remote import iOSRemoteExecutor
        if not args.target:
            print("Error: Remote mode requires --target")
            sys.exit(1)
        executor = iOSRemoteExecutor(
            args.target, args.port, args.interface, args.timeout,
        )

    print("[*] Setting up executor...")
    executor.setup()

    crashes = []
    if args.crash:
        crashes = [Path(args.crash)]
    elif args.crash_dir:
        crash_dir = Path(args.crash_dir)
        crashes = sorted(crash_dir.glob("*.pkl"))
    else:
        print("Error: Specify --crash or --crash-dir")
        sys.exit(1)

    if not crashes:
        print("No crash files found.")
        sys.exit(0)

    print(f"[*] Replaying {len(crashes)} input(s)...\n")

    results = {"reproduced": 0, "not_reproduced": 0, "error": 0}

    for i, crash_path in enumerate(crashes):
        print(f"  [{i+1}/{len(crashes)}] {crash_path.name}")
        try:
            inp = load_crash(crash_path)
        except Exception as e:
            print(f"    LOAD ERROR: {e}")
            results["error"] += 1
            continue

        # Optionally dump raw wire bytes
        if args.dump_raw:
            wire = encode_input(inp)
            raw_path = Path(args.dump_raw) if len(crashes) == 1 else \
                Path(args.dump_raw) / crash_path.with_suffix(".raw").name
            raw_path.parent.mkdir(parents=True, exist_ok=True)
            raw_path.write_bytes(wire)
            print(f"    Raw dumped: {raw_path}")

        # Replay with retries
        reproduced = False
        for attempt in range(args.retries):
            try:
                resp = replay_input(inp, executor, verbose=(attempt == 0))
                if resp.is_crash or resp.is_hang:
                    reproduced = True
                    if attempt > 0:
                        print(f"    Reproduced on attempt {attempt + 1}")
                    break
            except Exception as e:
                print(f"    Execution error (attempt {attempt + 1}): {e}")
                time.sleep(1)

        if reproduced:
            print(f"    >>> REPRODUCED ({resp.outcome.value})")
            results["reproduced"] += 1
        else:
            print(f"    >>> NOT REPRODUCED")
            results["not_reproduced"] += 1
        print()

    # Summary
    print("=" * 50)
    print(f"  Replay Summary")
    print("=" * 50)
    print(f"  Total:          {len(crashes)}")
    print(f"  Reproduced:     {results['reproduced']}")
    print(f"  Not reproduced: {results['not_reproduced']}")
    print(f"  Load errors:    {results['error']}")
    print("=" * 50)

    if hasattr(executor, "teardown"):
        executor.teardown()
