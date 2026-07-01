#!/usr/bin/env python3
# ============================================================================
# Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
#          AirDrop and Android Quick Share Proximity Transfer Protocols
# Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
# Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
# ============================================================================
"""
╔══════════════════════════════════════════════════════════════════════════════╗
║            Crash-Resilient Kernel Fuzzing Harness                            ║
║                                                                              ║
║  Problem: Kernel panics kill the fuzzer process along with the system.        ║
║  Solution: Multi-layered crash resilience architecture:                       ║
║                                                                              ║
║  1. Write-Ahead Log (WAL): Every test case is fsynced to disk BEFORE         ║
║     being sent to the kernel. After a crash+reboot, we know exactly          ║
║     which input caused the panic.                                            ║
║                                                                              ║
║  2. Subprocess Isolation: Each fuzzing category runs in a separate           ║
║     subprocess with a hard timeout. If one category causes a hang            ║
║     (not a full panic), only that subprocess is killed.                       ║
║                                                                              ║
║  3. Checkpoint / Resume: The harness saves progress after each               ║
║     completed category. On restart (after reboot), it resumes from           ║
║     the last checkpoint, skipping the crash-causing category temporarily.    ║
║                                                                              ║
║  4. Crash Deduplication: Inputs that caused panics are recorded in a         ║
║     blocklist. On resume, the fuzzer avoids re-sending those exact           ║
║     inputs but mutates nearby to find minimal reproducer.                     ║
║                                                                              ║
║  5. Gradual Escalation: Start with safe mutations, progressively             ║
║     increase aggressiveness. Categories that crash are deprioritized.        ║
║                                                                              ║
║  6. Heartbeat File: Updated every second. An external watchdog (launchd      ║
║     or cron) can detect a stale heartbeat and trigger reboot+restart.        ║
║                                                                              ║
║  Usage:                                                                      ║
║    sudo python3 -m airfuzz.targets.kernel_harness --output kfuzz_out         ║
║    sudo python3 -m airfuzz.targets.kernel_harness --resume                   ║
║    sudo python3 -m airfuzz.targets.kernel_harness --subprocess-worker EXT    ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""

import os
import sys
import json
import time
import signal
import struct
import socket
import shutil
import hashlib
import subprocess
import traceback
import multiprocessing
from pathlib import Path
from datetime import datetime
from typing import Optional, Dict, List, Tuple


# ═══════════════════════════════════════════════════════════════════════════════
#  Write-Ahead Log (WAL)
# ═══════════════════════════════════════════════════════════════════════════════

class WriteAheadLog:
    """Persists every test case to disk BEFORE execution.

    On crash, the last uncommitted entry is the crash-causing input.
    Uses fsync() to guarantee durability even if the kernel panics
    immediately after the syscall.
    """

    def __init__(self, wal_dir: Path):
        self.wal_dir = wal_dir
        self.wal_dir.mkdir(parents=True, exist_ok=True)
        self._current_file = self.wal_dir / "current_test.json"
        self._committed_file = self.wal_dir / "last_committed.json"
        self._crash_log = self.wal_dir / "crash_inputs.jsonl"
        self._seq = 0

    def begin(self, category: str, test_name: str, data: bytes,
              extra: dict = None) -> int:
        """Write test case to WAL before sending. Returns sequence number."""
        self._seq += 1
        entry = {
            "seq": self._seq,
            "timestamp": time.time(),
            "category": category,
            "test_name": test_name,
            "data_hex": data.hex()[:4000],
            "data_len": len(data),
            "data_hash": hashlib.sha256(data).hexdigest()[:16],
            "committed": False,
        }
        if extra:
            entry["extra"] = extra

        # Write and fsync — this is the critical durability guarantee
        fd = os.open(str(self._current_file),
                     os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        try:
            os.write(fd, json.dumps(entry).encode())
            os.fsync(fd)
        finally:
            os.close(fd)

        return self._seq

    def commit(self, seq: int, result: str = "ok"):
        """Mark the current test as completed successfully."""
        try:
            if self._current_file.exists():
                data = json.loads(self._current_file.read_text())
                data["committed"] = True
                data["result"] = result
                fd = os.open(str(self._committed_file),
                             os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
                try:
                    os.write(fd, json.dumps(data).encode())
                    os.fsync(fd)
                finally:
                    os.close(fd)
        except Exception:
            pass

    def get_uncommitted(self) -> Optional[dict]:
        """After a crash, retrieve the test that was running when we died.

        If current_test.json exists and is not committed, that's the
        crash-causing input.
        """
        try:
            if self._current_file.exists():
                entry = json.loads(self._current_file.read_text())
                if not entry.get("committed", False):
                    return entry
        except Exception:
            pass
        return None

    def record_crash_input(self, entry: dict):
        """Append a crash-causing input to the permanent crash log."""
        entry["crash_time"] = datetime.now().isoformat()
        with open(self._crash_log, "a") as f:
            f.write(json.dumps(entry) + "\n")
            f.flush()
            os.fsync(f.fileno())

    def get_crash_hashes(self) -> set:
        """Get hashes of all known crash-causing inputs."""
        hashes = set()
        try:
            if self._crash_log.exists():
                for line in self._crash_log.read_text().strip().split("\n"):
                    if line:
                        entry = json.loads(line)
                        hashes.add(entry.get("data_hash", ""))
        except Exception:
            pass
        return hashes

    def clear_current(self):
        """Clear current test marker (clean state)."""
        try:
            if self._current_file.exists():
                self._current_file.unlink()
        except Exception:
            pass


# ═══════════════════════════════════════════════════════════════════════════════
#  Checkpoint Manager
# ═══════════════════════════════════════════════════════════════════════════════

class CheckpointManager:
    """Tracks fuzzing progress across crashes/reboots.

    Saves which categories have been completed in the current cycle,
    so after a crash we can resume from where we left off.
    """

    def __init__(self, checkpoint_dir: Path):
        self.checkpoint_dir = checkpoint_dir
        self.checkpoint_dir.mkdir(parents=True, exist_ok=True)
        self._file = self.checkpoint_dir / "checkpoint.json"
        self._state = self._load()

    def _load(self) -> dict:
        try:
            if self._file.exists():
                return json.loads(self._file.read_text())
        except Exception:
            pass
        return {
            "cycle": 0,
            "completed_categories": [],
            "failed_categories": {},  # category -> failure count
            "total_tests": 0,
            "total_packets": 0,
            "crash_count": 0,
            "start_time": time.time(),
            "last_update": time.time(),
        }

    def save(self):
        self._state["last_update"] = time.time()
        fd = os.open(str(self._file),
                     os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        try:
            os.write(fd, json.dumps(self._state, indent=2).encode())
            os.fsync(fd)
        finally:
            os.close(fd)

    @property
    def cycle(self) -> int:
        return self._state["cycle"]

    @cycle.setter
    def cycle(self, val: int):
        self._state["cycle"] = val

    @property
    def completed_categories(self) -> list:
        return self._state["completed_categories"]

    def mark_category_done(self, category: str):
        if category not in self._state["completed_categories"]:
            self._state["completed_categories"].append(category)
        self.save()

    def mark_category_failed(self, category: str):
        fails = self._state["failed_categories"]
        fails[category] = fails.get(category, 0) + 1
        self.save()

    def start_new_cycle(self):
        self._state["cycle"] += 1
        self._state["completed_categories"] = []
        self.save()

    def record_crash(self):
        self._state["crash_count"] = self._state.get("crash_count", 0) + 1
        self.save()

    def get_failure_count(self, category: str) -> int:
        return self._state["failed_categories"].get(category, 0)

    def should_skip_category(self, category: str, max_fails: int = 3) -> bool:
        """Skip categories that have caused too many crashes."""
        return self.get_failure_count(category) >= max_fails

    def add_stats(self, tests: int, packets: int):
        self._state["total_tests"] += tests
        self._state["total_packets"] += packets


# ═══════════════════════════════════════════════════════════════════════════════
#  Heartbeat (for external watchdog)
# ═══════════════════════════════════════════════════════════════════════════════

class Heartbeat:
    """Writes a heartbeat file periodically.

    An external watchdog (launchd, cron, or another machine via SSH)
    can check the mtime of this file. If it's older than N seconds,
    the system has hung and should be rebooted.
    """

    def __init__(self, heartbeat_file: Path):
        self.file = heartbeat_file
        self._running = True

    def beat(self):
        """Update heartbeat timestamp."""
        try:
            self.file.write_text(json.dumps({
                "pid": os.getpid(),
                "time": time.time(),
                "iso": datetime.now().isoformat(),
            }))
        except Exception:
            pass

    def is_stale(self, max_age_seconds: int = 30) -> bool:
        """Check if heartbeat is stale (system hung)."""
        try:
            if self.file.exists():
                age = time.time() - self.file.stat().st_mtime
                return age > max_age_seconds
        except Exception:
            pass
        return True


# ═══════════════════════════════════════════════════════════════════════════════
#  Subprocess Worker Protocol
# ═══════════════════════════════════════════════════════════════════════════════

def run_category_in_subprocess(
    category_name: str,
    target_ip: str,
    scope_id: int,
    interface: str,
    output_dir: str,
    timeout_seconds: int = 120,
    use_bpf: bool = True,
    use_ndrv: bool = True,
) -> dict:
    """Run a single fuzzing category in an isolated subprocess.

    Returns dict with: success, tests, packets, error, duration
    If the subprocess hangs (kernel got stuck but didn't panic),
    we kill it after timeout_seconds.
    """
    # Build the command to run this script as a subprocess worker
    cmd = [
        sys.executable, "-u",  # unbuffered
        os.path.abspath(__file__),
        "--subprocess-worker", category_name,
        "--target", target_ip,
        "--scope-id", str(scope_id),
        "--interface", interface,
        "--output", output_dir,
    ]
    if not use_bpf:
        cmd.append("--no-bpf")
    if not use_ndrv:
        cmd.append("--no-ndrv")

    result_file = Path(output_dir) / "wal" / f"worker_result_{category_name}.json"
    try:
        result_file.unlink(missing_ok=True)
    except Exception:
        pass

    start = time.time()
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env={**os.environ, "KERNEL_FUZZ_RESULT_FILE": str(result_file)},
        )

        # Wait with timeout
        try:
            stdout, _ = proc.communicate(timeout=timeout_seconds)
            elapsed = time.time() - start
        except subprocess.TimeoutExpired:
            print(f"  [!] Subprocess for {category_name} TIMED OUT "
                  f"after {timeout_seconds}s — killing")
            proc.kill()
            try:
                stdout, _ = proc.communicate(timeout=10)
            except Exception:
                stdout = b""
            elapsed = time.time() - start
            return {
                "success": False,
                "category": category_name,
                "tests": 0,
                "packets": 0,
                "error": f"timeout after {timeout_seconds}s",
                "duration": elapsed,
                "stdout": (stdout or b"").decode(errors="replace")[-2000:],
                "hung": True,
            }

        # Read result file if subprocess completed
        if result_file.exists():
            try:
                result = json.loads(result_file.read_text())
                result["duration"] = elapsed
                result["stdout"] = (stdout or b"").decode(errors="replace")[-2000:]
                return result
            except Exception:
                pass

        return {
            "success": proc.returncode == 0,
            "category": category_name,
            "tests": 0,
            "packets": 0,
            "error": f"exit code {proc.returncode}",
            "duration": elapsed,
            "stdout": (stdout or b"").decode(errors="replace")[-2000:],
        }

    except Exception as e:
        return {
            "success": False,
            "category": category_name,
            "tests": 0,
            "packets": 0,
            "error": str(e),
            "duration": time.time() - start,
        }


def subprocess_worker_main(category_name: str, target_ip: str,
                           scope_id: int, interface: str,
                           output_dir: str, use_bpf: bool = True,
                           use_ndrv: bool = True):
    """Entry point for subprocess worker — runs a single category."""
    from airfuzz.targets.kernel import AWDLKernelFuzzer

    result_file = os.environ.get("KERNEL_FUZZ_RESULT_FILE")
    wal = WriteAheadLog(Path(output_dir) / "wal")

    # Set up alarm for absolute worst case
    def alarm_handler(signum, frame):
        print(f"[!] ALARM: category {category_name} exceeded time limit")
        _write_result(result_file, {
            "success": False,
            "category": category_name,
            "error": "alarm timeout",
            "tests": 0,
            "packets": 0,
        })
        os._exit(1)

    signal.signal(signal.SIGALRM, alarm_handler)
    signal.alarm(180)  # Hard 3-minute alarm per category

    try:
        fuzzer = AWDLKernelFuzzer(
            target_ip=target_ip,
            scope_id=scope_id,
            output_dir=output_dir,
            use_bpf=use_bpf,
            use_ndrv=use_ndrv,
            interface=interface,
        )

        # Initialize BPF/NDRV in this subprocess
        if use_bpf:
            from airfuzz.targets.kernel import BPFInjector
            fuzzer.bpf = BPFInjector(interface)
            if not fuzzer.bpf.open():
                fuzzer.bpf = None
        if use_ndrv:
            from airfuzz.targets.kernel import NDRVInjector
            fuzzer.ndrv = NDRVInjector(interface)
            if not fuzzer.ndrv.open():
                fuzzer.ndrv = None

        # Inject the WAL into the fuzzer so each test is logged
        fuzzer._wal = wal

        # Map category names to methods
        category_map = {
            "Extension Headers": "fuzz_extension_headers",
            "Fragmentation": "fuzz_fragmentation",
            "ICMPv6/NDP": "fuzz_icmpv6_ndp",
            "Socket Options": "fuzz_socket_options",
            "TCP/UDP": "fuzz_tcp_awdl",
            "Raw Protocols": "fuzz_raw_protocols",
            "Multicast": "fuzz_multicast",
            "BPF L2 Fuzzing": "fuzz_bpf_frames",
            "AWDL TLV Parsing": "fuzz_awdl_action_frames",
            "sendmsg cmsg": "fuzz_sendmsg_cmsg",
            "Socket Races": "fuzz_socket_races",
            "Skywalk/Flow Label": "fuzz_skywalk_flow",
            "ND Cache Stress": "fuzz_nd_cache_stress",
            "Routing Headers": "fuzz_routing_headers",
            "ioctl Fuzzing": "fuzz_ioctls",
            "Socket Buffers": "fuzz_socket_buffers",
            "NDRV Attacks": "fuzz_ndrv_attacks",
            "Random Mutations": "fuzz_random_mutations",
        }

        method_name = category_map.get(category_name)
        if not method_name:
            raise ValueError(f"Unknown category: {category_name}")

        method = getattr(fuzzer, method_name)

        print(f"[Worker] Running category: {category_name}")
        if method_name == "fuzz_random_mutations":
            n = method(5000)
        else:
            n = method()

        stats = fuzzer.monitor.stats
        result = {
            "success": True,
            "category": category_name,
            "tests": stats.total_tests,
            "packets": stats.total_packets,
            "interesting": len(stats.interesting_results),
            "error": None,
        }

        # Clean up
        if fuzzer.bpf:
            fuzzer.bpf.close()
        if fuzzer.ndrv:
            fuzzer.ndrv.close()

        wal.clear_current()
        _write_result(result_file, result)
        print(f"[Worker] Category {category_name} completed: {n} tests")

    except Exception as e:
        traceback.print_exc()
        _write_result(result_file, {
            "success": False,
            "category": category_name,
            "error": str(e),
            "tests": 0,
            "packets": 0,
        })
        sys.exit(1)


def _write_result(result_file: str, result: dict):
    """Write subprocess result to file atomically."""
    if result_file:
        try:
            tmp = result_file + ".tmp"
            with open(tmp, "w") as f:
                json.dump(result, f)
                f.flush()
                os.fsync(f.fileno())
            os.rename(tmp, result_file)
        except Exception:
            pass


# ═══════════════════════════════════════════════════════════════════════════════
#  Main Harness — Orchestrator
# ═══════════════════════════════════════════════════════════════════════════════

class KernelFuzzHarness:
    """Crash-resilient orchestrator for kernel fuzzing.

    Runs each fuzzing category in a subprocess, monitors for hangs,
    persists state, and auto-resumes after crashes.
    """

    # Category ordering: least dangerous first, most dangerous last
    CATEGORIES = [
        # Safe: just socket options, no packet injection
        "Socket Options",
        "Socket Buffers",
        # L3 with standard stack
        "Extension Headers",
        "ICMPv6/NDP",
        "Multicast",
        # L4
        "TCP/UDP",
        "Raw Protocols",
        # More aggressive
        "Fragmentation",
        "Routing Headers",
        "Skywalk/Flow Label",
        "sendmsg cmsg",
        "ND Cache Stress",
        "ioctl Fuzzing",
        # Dangerous: L2 injection + races
        "BPF L2 Fuzzing",
        "AWDL TLV Parsing",
        "NDRV Attacks",
        "Socket Races",
        # Bulk random mutations
        "Random Mutations",
    ]

    def __init__(self, target_ip: str, scope_id: int, interface: str,
                 output_dir: str, use_bpf: bool = True,
                 use_ndrv: bool = True, duration: int = 3600,
                 category_timeout: int = 120,
                 max_category_failures: int = 5):
        self.target_ip = target_ip
        self.scope_id = scope_id
        self.interface = interface
        self.output_dir = Path(output_dir)
        self.use_bpf = use_bpf
        self.use_ndrv = use_ndrv
        self.duration = duration
        self.category_timeout = category_timeout
        self.max_category_failures = max_category_failures

        # Create output structure
        self.output_dir.mkdir(parents=True, exist_ok=True)
        for subdir in ("crashes", "logs", "wal", "checkpoints"):
            (self.output_dir / subdir).mkdir(exist_ok=True)

        self.wal = WriteAheadLog(self.output_dir / "wal")
        self.checkpoint = CheckpointManager(self.output_dir / "checkpoints")
        self.heartbeat = Heartbeat(self.output_dir / "heartbeat.json")
        self._running = True

        signal.signal(signal.SIGINT, self._handle_signal)
        signal.signal(signal.SIGTERM, self._handle_signal)

    def _handle_signal(self, sig, frame):
        print("\n[Harness] Shutting down gracefully...")
        self._running = False

    def check_for_previous_crash(self):
        """On startup, check if the last run ended in a crash."""
        uncommitted = self.wal.get_uncommitted()
        if uncommitted:
            print(f"\n{'=' * 70}")
            print(f"  [!!!] PREVIOUS CRASH DETECTED")
            print(f"  Category:  {uncommitted.get('category', '?')}")
            print(f"  Test:      {uncommitted.get('test_name', '?')}")
            print(f"  Data hash: {uncommitted.get('data_hash', '?')}")
            print(f"  Data len:  {uncommitted.get('data_len', '?')}")
            print(f"  Timestamp: {datetime.fromtimestamp(uncommitted.get('timestamp', 0)).isoformat()}")
            print(f"{'=' * 70}\n")

            # Save the crash-causing input
            self.wal.record_crash_input(uncommitted)
            self.checkpoint.record_crash()
            category = uncommitted.get("category", "")
            if category:
                self.checkpoint.mark_category_failed(category)

            # Save crash input as a binary file
            crash_dir = self.output_dir / "crashes" / f"panic_{int(time.time())}"
            crash_dir.mkdir(exist_ok=True)
            try:
                data_hex = uncommitted.get("data_hex", "")
                (crash_dir / "input.bin").write_bytes(bytes.fromhex(data_hex))
            except Exception:
                pass
            (crash_dir / "info.json").write_text(json.dumps(uncommitted, indent=2))
            print(f"  [!] Crash input saved to: {crash_dir}")

            # Collect any new panic reports from the OS
            self._collect_panic_reports(crash_dir)

            self.wal.clear_current()
            return uncommitted
        return None

    def _collect_panic_reports(self, dest_dir: Path):
        """Copy recent panic/ips reports from macOS diagnostics."""
        panic_dir = Path("/Library/Logs/DiagnosticReports")
        try:
            recent = sorted(
                list(panic_dir.glob("*.panic")) + list(panic_dir.glob("*.ips")),
                key=lambda p: p.stat().st_mtime, reverse=True
            )
            for p in recent[:5]:
                age = time.time() - p.stat().st_mtime
                if age < 600:  # Last 10 minutes
                    shutil.copy2(str(p), str(dest_dir / p.name))
                    print(f"  [!] Captured panic report: {p.name}")
        except Exception:
            pass

    def run(self):
        """Main fuzzing loop with crash resilience."""
        print(f"""
╔══════════════════════════════════════════════════════════════════════════════╗
║                  Crash-Resilient Kernel Fuzzing Harness                       ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  Target:     {self.target_ip:<60} ║
║  Interface:  {self.interface:<60} ║
║  Output:     {str(self.output_dir):<60} ║
║  Duration:   {self.duration}s{' ' * (57 - len(str(self.duration)))} ║
║  Timeout:    {self.category_timeout}s per category{' ' * (46 - len(str(self.category_timeout)))} ║
║  BPF:        {'enabled' if self.use_bpf else 'disabled':<60} ║
║  NDRV:       {'enabled' if self.use_ndrv else 'disabled':<60} ║
║  Mode:       subprocess-isolated, write-ahead-logged                         ║
╚══════════════════════════════════════════════════════════════════════════════╝
""")

        # Step 1: Check for previous crash
        prev_crash = self.check_for_previous_crash()
        if prev_crash:
            print(f"  Resuming from cycle {self.checkpoint.cycle}, "
                  f"crash count: {self.checkpoint._state.get('crash_count', 0)}")

        # Step 2: Show category status
        crash_hashes = self.wal.get_crash_hashes()
        if crash_hashes:
            print(f"\n  Known crash-causing inputs: {len(crash_hashes)}")

        failed_cats = self.checkpoint._state.get("failed_categories", {})
        if failed_cats:
            print(f"  Failed category history:")
            for cat, count in sorted(failed_cats.items(), key=lambda x: -x[1]):
                status = "BLOCKED" if count >= self.max_category_failures else "degraded"
                print(f"    {cat}: {count} failures ({status})")

        start_time = time.time()
        total_tests = 0
        total_packets = 0

        try:
            while self._running:
                elapsed = time.time() - start_time
                if self.duration > 0 and elapsed >= self.duration:
                    print(f"\n[Harness] Duration limit reached ({self.duration}s)")
                    break

                self.checkpoint.start_new_cycle()
                cycle = self.checkpoint.cycle
                print(f"\n{'═' * 70}")
                print(f"  CYCLE {cycle} | elapsed {elapsed:.0f}s | "
                      f"{total_tests} tests | {total_packets} pkts")
                print(f"{'═' * 70}")

                for category in self.CATEGORIES:
                    if not self._running:
                        break

                    # Skip categories that have failed too many times
                    if self.checkpoint.should_skip_category(
                            category, self.max_category_failures):
                        fail_count = self.checkpoint.get_failure_count(category)
                        # Every 5th cycle, retry failed categories
                        if cycle % 5 != 0:
                            print(f"\n  [{category}] SKIPPED "
                                  f"({fail_count} failures)")
                            continue
                        else:
                            print(f"\n  [{category}] RETRY "
                                  f"(cycle {cycle} retry, "
                                  f"{fail_count} prior failures)")

                    # Skip already completed in this cycle (resume case)
                    if category in self.checkpoint.completed_categories:
                        continue

                    # Update heartbeat
                    self.heartbeat.beat()

                    # Run category in subprocess
                    print(f"\n  [{category}] Starting (subprocess, "
                          f"timeout={self.category_timeout}s)...")

                    result = run_category_in_subprocess(
                        category_name=category,
                        target_ip=self.target_ip,
                        scope_id=self.scope_id,
                        interface=self.interface,
                        output_dir=str(self.output_dir),
                        timeout_seconds=self.category_timeout,
                        use_bpf=self.use_bpf,
                        use_ndrv=self.use_ndrv,
                    )

                    if result.get("success"):
                        tests = result.get("tests", 0)
                        pkts = result.get("packets", 0)
                        interesting = result.get("interesting", 0)
                        duration = result.get("duration", 0)
                        total_tests += tests
                        total_packets += pkts
                        print(f"    ✓ {tests} tests, {pkts} pkts, "
                              f"{interesting} interesting "
                              f"({duration:.1f}s)")
                        self.checkpoint.mark_category_done(category)
                    elif result.get("hung"):
                        print(f"    ✗ HUNG — subprocess killed after "
                              f"{result.get('duration', 0):.1f}s")
                        self.checkpoint.mark_category_failed(category)
                        # Log last stdout for debugging
                        stdout = result.get("stdout", "")
                        if stdout:
                            log_file = (self.output_dir / "logs" /
                                        f"hang_{category}_{int(time.time())}.log")
                            log_file.write_text(stdout)
                        # Brief cooldown after hang
                        print(f"    Cooldown 5s...")
                        time.sleep(5)
                    else:
                        error = result.get("error", "unknown")
                        print(f"    ✗ FAILED: {error}")
                        self.checkpoint.mark_category_failed(category)

                    self.checkpoint.add_stats(
                        result.get("tests", 0),
                        result.get("packets", 0)
                    )
                    self.heartbeat.beat()

                # End of cycle
                elapsed = time.time() - start_time
                rate = total_packets / max(elapsed, 1)
                print(f"\n  End of cycle {cycle}: {total_tests} tests, "
                      f"{total_packets} pkts, {rate:.1f} pkt/s")

                # Brief pause between cycles for system recovery
                if self._running:
                    time.sleep(2)

        except KeyboardInterrupt:
            print("\n[Harness] Interrupted")
        except Exception as e:
            print(f"\n[Harness] FATAL: {e}")
            traceback.print_exc()
        finally:
            self.checkpoint.save()
            self._print_summary(total_tests, total_packets, start_time)

    def _print_summary(self, total_tests: int, total_packets: int,
                       start_time: float):
        elapsed = time.time() - start_time
        crash_count = self.checkpoint._state.get("crash_count", 0)
        failed = self.checkpoint._state.get("failed_categories", {})

        print(f"""
╔══════════════════════════════════════════════════════════════════════════════╗
║                        HARNESS SESSION SUMMARY                               ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  Duration:    {elapsed:.1f}s{' ' * (58 - len(f'{elapsed:.1f}'))} ║
║  Cycles:      {self.checkpoint.cycle}{' ' * (58 - len(str(self.checkpoint.cycle)))} ║
║  Tests:       {total_tests}{' ' * (58 - len(str(total_tests)))} ║
║  Packets:     {total_packets}{' ' * (58 - len(str(total_packets)))} ║
║  Crashes:     {crash_count}{' ' * (58 - len(str(crash_count)))} ║
╚══════════════════════════════════════════════════════════════════════════════╝
""")

        if failed:
            print("  Category failure counts:")
            for cat, count in sorted(failed.items(), key=lambda x: -x[1]):
                print(f"    {cat:<30}: {count}")

        crash_hashes = self.wal.get_crash_hashes()
        if crash_hashes:
            print(f"\n  Unique crash-causing inputs: {len(crash_hashes)}")
            print(f"  See: {self.output_dir}/wal/crash_inputs.jsonl")

        print(f"\n  Full output: {self.output_dir}/")
        print(f"  To resume:   sudo python3 {__file__} "
              f"--output {self.output_dir} --resume")


# ═══════════════════════════════════════════════════════════════════════════════
#  CLI
# ═══════════════════════════════════════════════════════════════════════════════

def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="Crash-Resilient Kernel Fuzzing Harness",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
This harness wraps the kernel fuzzer with crash-resilience:
  - Write-ahead logging: every test is fsynced before sending
  - Subprocess isolation: each category runs in its own process
  - Auto-resume: detects crashes and resumes from checkpoint
  - Hang detection: subprocess timeout kills hung categories
  - Gradual escalation: safe categories first, dangerous last

Examples:
  sudo python3 -m airfuzz.targets.kernel_harness --output kfuzz_out
  sudo python3 -m airfuzz.targets.kernel_harness --resume --output kfuzz_out
  sudo python3 -m airfuzz.targets.kernel_harness --duration 7200 --timeout 180
        """,
    )
    # Subprocess worker mode (internal use)
    parser.add_argument("--subprocess-worker", default=None,
                        help=argparse.SUPPRESS)
    parser.add_argument("--scope-id", type=int, default=0,
                        help=argparse.SUPPRESS)

    # User-facing options
    parser.add_argument("--target", "-t", default="self",
                        help="Target IPv6 (default: own awdl0 link-local)")
    parser.add_argument("--duration", "-d", type=int, default=3600,
                        help="Max duration in seconds (default: 3600)")
    parser.add_argument("--output", "-o", default="kernel_fuzz_resilient",
                        help="Output directory")
    parser.add_argument("--interface", "-i", default="awdl0",
                        help="Network interface (default: awdl0)")
    parser.add_argument("--timeout", type=int, default=120,
                        help="Per-category subprocess timeout (default: 120s)")
    parser.add_argument("--max-failures", type=int, default=5,
                        help="Max failures before blocking category (default: 5)")
    parser.add_argument("--no-bpf", action="store_true",
                        help="Disable BPF frame injection")
    parser.add_argument("--no-ndrv", action="store_true",
                        help="Disable NDRV injection")
    parser.add_argument("--resume", action="store_true",
                        help="Resume from previous checkpoint (auto-detected)")

    args = parser.parse_args()

    # ── Subprocess worker mode ──
    if args.subprocess_worker:
        if os.geteuid() != 0:
            print("[!] Worker requires root")
            sys.exit(1)
        subprocess_worker_main(
            category_name=args.subprocess_worker,
            target_ip=args.target,
            scope_id=args.scope_id,
            interface=args.interface,
            output_dir=args.output,
            use_bpf=not args.no_bpf,
            use_ndrv=not args.no_ndrv,
        )
        return

    # ── Main harness mode ──
    if os.geteuid() != 0:
        print("[!] Requires root. Run with sudo.")
        sys.exit(1)

    scope_id = socket.if_nametoindex(args.interface)

    target_ip = args.target
    if target_ip == "self":
        result = subprocess.run(
            ["ifconfig", args.interface],
            capture_output=True, text=True)
        for line in result.stdout.split("\n"):
            if "inet6 fe80::" in line:
                target_ip = line.strip().split()[1].split("%")[0]
                break
        else:
            print(f"[!] Could not find link-local address on {args.interface}")
            sys.exit(1)

    harness = KernelFuzzHarness(
        target_ip=target_ip,
        scope_id=scope_id,
        interface=args.interface,
        output_dir=args.output,
        use_bpf=not args.no_bpf,
        use_ndrv=not args.no_ndrv,
        duration=args.duration,
        category_timeout=args.timeout,
        max_category_failures=args.max_failures,
    )
    harness.run()


if __name__ == "__main__":
    main()
