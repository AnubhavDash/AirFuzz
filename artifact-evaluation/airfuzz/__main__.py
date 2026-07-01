# ============================================================================
# Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
#          AirDrop and Android Quick Share Proximity Transfer Protocols
# Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
# Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
# ============================================================================
"""AirFuzz package entry point — allows `python -m airfuzz`.

Subcommands:
  fuzz      — Run the fuzzer (default)
  replay    — Replay saved crash inputs
  minimize  — Minimize crash inputs
  triage    — Deduplicate and rank crashes
"""

import sys


def main():
    # If no subcommand or first arg starts with '-', default to fuzz
    if len(sys.argv) < 2 or sys.argv[1].startswith("-"):
        from .main import main as fuzz_main
        fuzz_main()
        return

    subcmd = sys.argv[1]

    if subcmd == "fuzz":
        sys.argv = [sys.argv[0]] + sys.argv[2:]
        from .main import main as fuzz_main
        fuzz_main()

    elif subcmd == "replay":
        import argparse
        parser = argparse.ArgumentParser(
            prog="airfuzz replay",
            description="Replay saved crash/hang inputs against the target",
        )
        parser.add_argument("--crash", type=str, default=None,
                            help="Path to a single crash .pkl file")
        parser.add_argument("--crash-dir", type=str, default=None,
                            help="Directory of crash .pkl files")
        parser.add_argument("--mode", choices=["local", "remote"],
                            default="local")
        parser.add_argument("--target", "-t", type=str, default=None)
        parser.add_argument("--port", "-p", type=int, default=8770)
        parser.add_argument("--interface", default="awdl0")
        parser.add_argument("--timeout", type=float, default=10)
        parser.add_argument("--retries", type=int, default=3,
                            help="Number of replay attempts per crash")
        parser.add_argument("--dump-raw", type=str, default=None,
                            help="Dump raw wire bytes to file/dir")
        args = parser.parse_args(sys.argv[2:])
        from .core.replay import replay_main
        replay_main(args)

    elif subcmd == "minimize":
        import argparse
        parser = argparse.ArgumentParser(
            prog="airfuzz minimize",
            description="Minimize crash inputs to smallest reproducer",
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
        args = parser.parse_args(sys.argv[2:])
        from .core.minimizer import main as minimize_main
        minimize_main(args)

    elif subcmd == "triage":
        import argparse
        parser = argparse.ArgumentParser(
            prog="airfuzz triage",
            description="Deduplicate and rank crashes/hangs",
        )
        parser.add_argument("--crash-dir", type=str, default=None,
                            help="Directory containing crash .pkl files")
        parser.add_argument("--output-dir", type=str, default=None,
                            help="AirFuzz output directory (auto-finds crashes/hangs)")
        parser.add_argument("--export-dir", type=str, default=None,
                            help="Export smallest-per-bug inputs to this dir")
        args = parser.parse_args(sys.argv[2:])
        from .core.triage import triage_main
        triage_main(args)

    else:
        print(f"Unknown subcommand: {subcmd}")
        print("Available: fuzz, replay, minimize, triage")
        print("Run 'python -m airfuzz <subcmd> --help' for usage.")
        sys.exit(1)


main()
