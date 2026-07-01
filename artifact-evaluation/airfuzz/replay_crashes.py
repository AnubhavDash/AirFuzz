#!/usr/bin/env python3
# ============================================================================
# Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
#          AirDrop and Android Quick Share Proximity Transfer Protocols
# Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
# Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
# ============================================================================
"""
AirFuzz Crash Replay & Analysis Tool.

Replays saved crashes from airfuzz_output directories against a live
sharingd instance, classifies them, and produces a summary report.

Usage:
  # Replay all crashes from the latest output directory
  sudo python3 -m airfuzz.replay_crashes

  # Replay crashes from a specific directory
  sudo python3 -m airfuzz.replay_crashes --dir ./airfuzz_output_v10

  # Replay with verbose output (show mutation logs, response details)
  sudo python3 -m airfuzz.replay_crashes --dir ./airfuzz_output --verbose

  # Replay and export unique crashes to a report
  sudo python3 -m airfuzz.replay_crashes --dir ./airfuzz_output --report crash_report.md
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import pickle
import plistlib
import socket
import ssl
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

# Add parent to path for module imports
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from airfuzz.core.corpus import AirDropInput, CorpusEntry
from airfuzz.protocol.encoder import encode_input
from airfuzz.protocol.decoder import parse_http_response, Outcome


# ─── Crash Classification ────────────────────────────────────

@dataclass
class ReplayResult:
    crash_file: str
    input: AirDropInput
    status: int
    response_body: bytes
    elapsed_ms: float
    outcome: str
    is_crash: bool
    is_hang: bool
    error_msg: str
    mutation_log: list
    dedup_hash: str


def find_crash_dirs(base_dir: str) -> list[str]:
    """Find all crash/hang directories under base_dir."""
    dirs = []
    for sub in ["crashes", "hangs"]:
        d = os.path.join(base_dir, sub)
        if os.path.isdir(d):
            dirs.append(d)
    return dirs


def load_crash_inputs(crash_dir: str) -> list[tuple[str, AirDropInput]]:
    """Load crash inputs from .pkl files."""
    inputs = []
    for f in sorted(glob.glob(os.path.join(crash_dir, "*.pkl"))):
        try:
            with open(f, "rb") as fh:
                obj = pickle.load(fh)
            if isinstance(obj, CorpusEntry):
                inputs.append((f, obj.input))
            elif isinstance(obj, AirDropInput):
                inputs.append((f, obj))
            elif isinstance(obj, dict) and "input" in obj:
                inputs.append((f, obj["input"]))
            else:
                print(f"  [?] Unknown format in {f}: {type(obj).__name__}")
        except Exception as e:
            print(f"  [!] Failed to load {f}: {e}")
    return inputs


def get_awdl_ip() -> Optional[str]:
    try:
        out = subprocess.check_output(["ifconfig", "awdl0"], text=True)
        for line in out.split("\n"):
            if "inet6 fe80" in line:
                return line.strip().split()[1].split("%")[0]
    except Exception:
        return None


def find_sharingd_pid() -> Optional[int]:
    try:
        out = subprocess.check_output(["pgrep", "-x", "sharingd"], text=True)
        return int(out.strip().split("\n")[0])
    except Exception:
        return None


def send_and_recv(target: str, port: int, wire_bytes: bytes,
                  timeout: float = 5.0) -> tuple[Optional[bytes], float, str]:
    """Send fuzz payload to sharingd over TLS, read response."""
    scope_id = socket.if_nametoindex("awdl0")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    raw = None
    tls = None
    try:
        raw = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        raw.settimeout(timeout)
        raw.setsockopt(socket.SOL_SOCKET, 0x1104, 1)
        raw.connect((target, port, 0, scope_id))
        tls = ctx.wrap_socket(raw, server_hostname=None)

        t0 = time.monotonic()
        tls.send(wire_bytes)

        buf = b""
        tls.settimeout(3.0)
        while True:
            try:
                c = tls.recv(65536)
                if not c:
                    break
                buf += c
                if b"\r\n\r\n" in buf:
                    hdr_end = buf.index(b"\r\n\r\n") + 4
                    hdr = buf[:hdr_end].decode("utf-8", errors="replace").lower()
                    for line in hdr.split("\r\n"):
                        if line.startswith("content-length:"):
                            try:
                                cl = int(line.split(":", 1)[1].strip())
                                if len(buf) - hdr_end >= cl:
                                    elapsed = (time.monotonic() - t0) * 1000
                                    return buf, elapsed, "connected"
                            except ValueError:
                                pass
                            break
                    # No content-length or fully received
                    if len(buf) > hdr_end:
                        break
            except (socket.timeout, ssl.SSLError):
                break

        elapsed = (time.monotonic() - t0) * 1000
        return (buf if buf else None), elapsed, "connected"

    except ConnectionRefusedError:
        return None, 0, "refused"
    except ConnectionResetError:
        return None, 0, "reset"
    except socket.timeout:
        return None, timeout * 1000, "timeout"
    except Exception as e:
        return None, 0, f"error:{e}"
    finally:
        if tls:
            try:
                tls.close()
            except Exception:
                pass
        elif raw:
            try:
                raw.close()
            except Exception:
                pass


def replay_one(target: str, port: int, crash_file: str,
               inp: AirDropInput, timeout: float = 5.0) -> ReplayResult:
    """Replay a single crash input and classify the result."""
    wire = encode_input(inp)
    pid_before = find_sharingd_pid()

    resp_bytes, elapsed_ms, conn_outcome = send_and_recv(target, port, wire, timeout)

    # Check for crash — wait a beat for sharingd to die if it's going to
    time.sleep(0.3)
    is_crash = False
    if pid_before is not None:
        try:
            os.kill(pid_before, 0)
        except ProcessLookupError:
            is_crash = True
        except PermissionError:
            pass
    # Also check if PID changed (launchd restarted it already)
    if not is_crash and pid_before is not None:
        new_pid = find_sharingd_pid()
        if new_pid is not None and new_pid != pid_before:
            is_crash = True

    is_hang = elapsed_ms > timeout * 900 and resp_bytes is None
    status = 0
    body = b""
    error_msg = ""

    if resp_bytes:
        try:
            status, _, body = parse_http_response(resp_bytes)
        except Exception:
            status = -1
            body = resp_bytes

    if is_crash:
        outcome = "CRASH"
        error_msg = f"sharingd PID {pid_before} died"
    elif is_hang:
        outcome = "HANG"
        error_msg = f"timeout after {elapsed_ms:.0f}ms"
    elif status >= 500:
        outcome = "SERVER_ERROR"
        error_msg = f"HTTP {status}"
    elif conn_outcome == "refused":
        outcome = "CONN_REFUSED"
        error_msg = "connection refused"
    elif conn_outcome == "reset":
        outcome = "CONN_RESET"
        error_msg = "connection reset"
    elif resp_bytes is None:
        outcome = "NO_RESPONSE"
        error_msg = conn_outcome
    else:
        outcome = "NORMAL"

    # Dedup hash: based on outcome + endpoint + status + body hash
    h = hashlib.sha256()
    h.update(outcome.encode())
    h.update(inp.endpoint.encode())
    h.update(str(status).encode())
    if body:
        h.update(hashlib.md5(body).digest())
    dedup = h.hexdigest()[:12]

    return ReplayResult(
        crash_file=crash_file,
        input=inp,
        status=status,
        response_body=body,
        elapsed_ms=elapsed_ms,
        outcome=outcome,
        is_crash=is_crash,
        is_hang=is_hang,
        error_msg=error_msg,
        mutation_log=inp.mutation_log if inp.mutation_log else [],
        dedup_hash=dedup,
    )


def generate_report(results: list[ReplayResult], output_path: str):
    """Generate a Markdown crash report."""
    # Deduplicate
    seen = {}
    for r in results:
        if r.dedup_hash not in seen:
            seen[r.dedup_hash] = r

    unique = list(seen.values())
    crashes = [r for r in unique if r.is_crash]
    hangs = [r for r in unique if r.is_hang]
    errors = [r for r in unique if r.outcome == "SERVER_ERROR"]
    normal = [r for r in unique if r.outcome == "NORMAL"]

    with open(output_path, "w") as f:
        f.write(f"# AirFuzz Crash Replay Report\n\n")
        f.write(f"**Date**: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"**Total inputs replayed**: {len(results)}\n")
        f.write(f"**Unique behaviors**: {len(unique)}\n")
        f.write(f"**Confirmed crashes**: {len(crashes)}\n")
        f.write(f"**Confirmed hangs**: {len(hangs)}\n")
        f.write(f"**Server errors (5xx)**: {len(errors)}\n")
        f.write(f"**Normal responses**: {len(normal)}\n\n")

        if crashes:
            f.write("## Confirmed Crashes\n\n")
            for i, r in enumerate(crashes, 1):
                f.write(f"### Crash #{i}: {r.error_msg}\n\n")
                f.write(f"- **File**: `{r.crash_file}`\n")
                f.write(f"- **Endpoint**: `{r.input.endpoint}`\n")
                f.write(f"- **Elapsed**: {r.elapsed_ms:.0f}ms\n")
                f.write(f"- **Mutations**: {', '.join(r.mutation_log[:5])}\n")
                f.write(f"- **Dedup hash**: `{r.dedup_hash}`\n\n")

        if hangs:
            f.write("## Confirmed Hangs\n\n")
            for i, r in enumerate(hangs, 1):
                f.write(f"### Hang #{i}\n\n")
                f.write(f"- **File**: `{r.crash_file}`\n")
                f.write(f"- **Endpoint**: `{r.input.endpoint}`\n")
                f.write(f"- **Elapsed**: {r.elapsed_ms:.0f}ms\n")
                f.write(f"- **Mutations**: {', '.join(r.mutation_log[:5])}\n\n")

        if errors:
            f.write("## Server Errors (5xx)\n\n")
            for i, r in enumerate(errors, 1):
                f.write(f"### Error #{i}: HTTP {r.status}\n\n")
                f.write(f"- **File**: `{r.crash_file}`\n")
                f.write(f"- **Endpoint**: `{r.input.endpoint}`\n")
                f.write(f"- **Mutations**: {', '.join(r.mutation_log[:5])}\n")
                if r.response_body:
                    try:
                        plist = plistlib.loads(r.response_body)
                        f.write(f"- **Response**: `{plist}`\n")
                    except Exception:
                        f.write(f"- **Response size**: {len(r.response_body)} bytes\n")
                f.write("\n")

    print(f"\n  Report saved to {output_path}")


def main():
    parser = argparse.ArgumentParser(
        description="AirFuzz Crash Replay & Analysis Tool",
    )
    parser.add_argument("--dir", "-d", type=str, default=None,
                        help="Output directory to replay from (default: latest airfuzz_output_*)")
    parser.add_argument("--port", "-p", type=int, default=8770)
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--verbose", "-v", action="store_true")
    parser.add_argument("--report", "-r", type=str, default=None,
                        help="Path to save Markdown report")
    parser.add_argument("--max", type=int, default=0,
                        help="Max crashes to replay (0=all)")
    args = parser.parse_args()

    # Find output directory
    if args.dir:
        base_dir = args.dir
    else:
        # Find latest airfuzz_output_* directory
        candidates = sorted(glob.glob("./airfuzz_output*"), key=os.path.getmtime)
        if not candidates:
            print("  [!] No airfuzz_output* directories found")
            sys.exit(1)
        base_dir = candidates[-1]
        print(f"  Using latest output: {base_dir}")

    # Find and load crashes
    crash_dirs = find_crash_dirs(base_dir)
    if not crash_dirs:
        # Also check directly in the base dir
        if glob.glob(os.path.join(base_dir, "*.pkl")):
            crash_dirs = [base_dir]
        else:
            print(f"  [!] No crash/hang directories in {base_dir}")
            sys.exit(1)

    all_inputs = []
    for d in crash_dirs:
        inputs = load_crash_inputs(d)
        print(f"  Loaded {len(inputs)} inputs from {d}")
        all_inputs.extend(inputs)

    if not all_inputs:
        print("  [!] No crash inputs found")
        sys.exit(1)

    if args.max > 0:
        all_inputs = all_inputs[:args.max]

    # Find target
    target = get_awdl_ip()
    if target is None:
        print("  [!] AWDL not active. Enable AirDrop or run: sudo ifconfig awdl0 up")
        sys.exit(1)

    pid = find_sharingd_pid()
    if pid is None:
        print("  [!] sharingd not running")
        sys.exit(1)

    print(f"\n  Target: [{target}]:{args.port} (sharingd PID {pid})")
    print(f"  Replaying {len(all_inputs)} crash inputs...\n")
    print(f"  {'#':<4} {'Endpoint':<14} {'Status':<8} {'Time(ms)':<10} {'Outcome':<15} {'Mutations'}")
    print(f"  {'-'*4} {'-'*14} {'-'*8} {'-'*10} {'-'*15} {'-'*40}")

    results = []
    for i, (path, inp) in enumerate(all_inputs, 1):
        # Wait between replays to avoid overwhelming sharingd
        if i > 1:
            time.sleep(0.5)

        # Check sharingd is still alive
        if find_sharingd_pid() is None:
            print(f"\n  [!] sharingd died! Waiting for recovery...")
            time.sleep(10)
            new_pid = find_sharingd_pid()
            if new_pid is None:
                print("  [!] sharingd not recovering. Stopping replay.")
                break
            print(f"  [*] sharingd recovered (PID {new_pid})")
            time.sleep(3)

        result = replay_one(target, args.port, path, inp, args.timeout)
        results.append(result)

        # Status indicator
        if result.is_crash:
            indicator = "*** CRASH ***"
        elif result.is_hang:
            indicator = "*** HANG ***"
        elif result.outcome == "SERVER_ERROR":
            indicator = "SERVER_ERROR"
        else:
            indicator = result.outcome

        mutations_str = ", ".join(result.mutation_log[:3]) if result.mutation_log else "(none)"
        print(f"  {i:<4} {inp.endpoint:<14} {result.status:<8} {result.elapsed_ms:<10.0f} {indicator:<15} {mutations_str}")

        if args.verbose and (result.is_crash or result.is_hang or result.outcome == "SERVER_ERROR"):
            print(f"       Error: {result.error_msg}")
            if result.response_body:
                try:
                    plist = plistlib.loads(result.response_body)
                    print(f"       Response plist: {plist}")
                except Exception:
                    print(f"       Response: {result.response_body[:200]}")
            print()

    # Summary
    crashes = sum(1 for r in results if r.is_crash)
    hangs = sum(1 for r in results if r.is_hang)
    errors = sum(1 for r in results if r.outcome == "SERVER_ERROR")
    unique_hashes = len(set(r.dedup_hash for r in results))

    print(f"\n  {'='*60}")
    print(f"  Replay Summary")
    print(f"  {'='*60}")
    print(f"  Total replayed:     {len(results)}")
    print(f"  Unique behaviors:   {unique_hashes}")
    print(f"  Confirmed crashes:  {crashes}")
    print(f"  Confirmed hangs:    {hangs}")
    print(f"  Server errors:      {errors}")
    print(f"  Normal:             {len(results) - crashes - hangs - errors}")
    print()

    # Generate report if requested
    if args.report:
        generate_report(results, args.report)


if __name__ == "__main__":
    main()
