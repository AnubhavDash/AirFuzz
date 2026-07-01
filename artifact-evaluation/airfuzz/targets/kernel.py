#!/usr/bin/env python3
# ============================================================================
# Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
#          AirDrop and Android Quick Share Proximity Transfer Protocols
# Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
# Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
# ============================================================================
"""
╔══════════════════════════════════════════════════════════════════════════════╗
║                    AWDL Kernel Fuzzer v3.0 — Integrated Target               ║
║                                                                              ║
║  Target: macOS XNU kernel network stack on awdl0 (Skywalk / IO80211)         ║
║                                                                              ║
║  Attack surfaces:                                                            ║
║    L2: BPF raw frame injection, AWDL Action Frame TLV parsing                ║
║    L3: IPv6 ext headers, fragmentation, flow label/traffic class             ║
║    L3: ICMPv6/NDP, neighbor cache poisoning, MLD                             ║
║    L4: TCP/UDP on AWDL, raw protocol numbers                                 ║
║    Syscall: socket options, sendmsg cmsg, socket races, ioctl                ║
║                                                                              ║
║  Historic CVEs:                                                              ║
║    CVE-2020-9906  AWDL buffer overflow → kernel RCE (Ian Beer / P0)          ║
║    CVE-2020-3843  WiFi driver memory corruption                              ║
║    CVE-2024-27804 IPv6 kernel memory corruption                              ║
║    CVE-2023-40404 Networking kernel UAF via raw sockets                       ║
║    CVE-2024-44302 xnu IPv6 extension header parsing                          ║
║                                                                              ║
║  Usage:                                                                      ║
║    sudo python3 -m airfuzz fuzz --mode kernel --output kernel_fuzz_out       ║
║    sudo python3 awdl_kernel_fuzz_v3.py --duration 7200                       ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""

import socket
import struct
import os
import sys
import time
import random
import signal
import json
import traceback
import subprocess
import gc
import fcntl
import threading
import select
import errno
from datetime import datetime
from dataclasses import dataclass, field
from typing import List, Optional, Tuple, Dict, Any
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed


# ═══════════════════════════════════════════════════════════════════════════════
#  Constants
# ═══════════════════════════════════════════════════════════════════════════════

# macOS socket constants
SO_RECV_ANYIF = 0x1104
SO_INTCOPROC_ALLOW = 0x1105
SO_STATISTICS_EVENT = 0x1107
AF_NDRV = 27

# IP protocol numbers
IPPROTO_HOPOPTS = 0
IPPROTO_ICMPV6 = 58
IPPROTO_TCP = 6
IPPROTO_UDP = 17
IPPROTO_RAW = 255
IPPROTO_ROUTING = 43
IPPROTO_FRAGMENT = 44
IPPROTO_DSTOPTS = 60
IPPROTO_NONE = 59
IPPROTO_MH = 135

# ICMPv6 types
ICMPV6_ECHO_REQUEST = 128
ICMPV6_ECHO_REPLY = 129
ICMPV6_PACKET_TOO_BIG = 2
ICMPV6_PARAM_PROBLEM = 4
ICMPV6_ROUTER_SOLICIT = 133
ICMPV6_ROUTER_ADVERT = 134
ICMPV6_NEIGHBOR_SOLICIT = 135
ICMPV6_NEIGHBOR_ADVERT = 136
ICMPV6_REDIRECT = 137
ICMPV6_MLD_QUERY = 130
ICMPV6_MLD_REPORT = 131
ICMPV6_MLD_DONE = 132
ICMPV6_MLD2_REPORT = 143

# BPF ioctl constants
BIOCSETIF = 0x8020426c
BIOCGDLT = 0x4004426a
BIOCGBLEN = 0x40044266
BIOCIMMEDIATE = 0x80044270
BIOCSHDRCMPLT = 0x80044275
BIOCSDLT = 0x80044278
BIOCSBLEN = 0xC0044266
BIOCSRTIMEOUT = 0x8010426d
BIOCFLUSH = 0x20004268
BIOCPROMISC = 0x20004269
BIOCSETFNR = 0x8010427E

# macOS ioctl constants for network interfaces
SIOCGIFFLAGS = 0xC0206911
SIOCSIFFLAGS = 0x80206910
SIOCGIFMTU = 0xC0206933
SIOCSIFMTU = 0x80206934
SIOCGIFADDR = 0xC0206921
SIOCAIFADDR_IN6 = 0x8080691A
SIOCGIFNETMASK = 0xC0206925
SIOCGIFINDEX = 0xC0206920
SIOCGIFMEDIA = 0xC02C6938

# NDRV protocol demux constants
NDRV_DEMUXTYPE_ETHERTYPE = 4
NDRV_SETDMXSPEC = 0x80107403
NDRV_GETDMXSPEC = 0x40107402
NDRV_ADDMULTICAST = 0x80087401
NDRV_DELMULTICAST = 0x80087402

# IPV6_BOUND_IF — force socket traffic through specific interface
IPV6_BOUND_IF = 125

# Routing Header types
IPV6_RTHDR_TYPE_0 = 0     # Deprecated, but kernel must still handle
IPV6_RTHDR_TYPE_2 = 2     # Mobile IPv6
IPV6_RTHDR_TYPE_3 = 3     # Segment Routing (SRv6)

# AWDL Action Frame constants (IEEE 802.11)
# Apple's OUI for AWDL frames
APPLE_OUI = b"\x00\x17\xf2"
# Ethertype for AWDL (802.11 Action frames are typically in the 0x88XX range
# but on BPF with DLT_EN10MB, AWDL frames use standard Ethernet encapsulation)
ETHERTYPE_IPV6 = 0x86DD
ETHERTYPE_ARP = 0x0806
ETHERTYPE_LOOPBACK = 0x9000
ETHERTYPE_AWDL = 0x88B7   # AWDL uses this for vendor-specific frames

# AWDL TLV Types (from reverse engineering)
AWDL_TLV_SYNC_PARAMS = 0x04
AWDL_TLV_CHANNEL_SEQ = 0x12
AWDL_TLV_ELECTION_PARAMS = 0x03
AWDL_TLV_SERVICE_PARAMS = 0x05
AWDL_TLV_HT_CAPABILITIES = 0x07
AWDL_TLV_DATA_PATH_STATE = 0x0C
AWDL_TLV_VERSION = 0x14
AWDL_TLV_SYNC_TREE = 0x11
AWDL_TLV_ARPA = 0x06
AWDL_TLV_UNKNOWN_2 = 0x02

# Interesting boundary values for fuzzing
INTERESTING_8 = [0, 1, 0x7e, 0x7f, 0x80, 0x81, 0xfe, 0xff]
INTERESTING_16 = [0, 1, 0x7f, 0x80, 0xff, 0x100, 0x7ffe, 0x7fff, 0x8000, 0xfffe, 0xffff]
INTERESTING_32 = [0, 1, 0x7f, 0x80, 0xff, 0x100, 0xffff, 0x10000,
                  0x7fffffff, 0x80000000, 0xffffffff]


# ═══════════════════════════════════════════════════════════════════════════════
#  Crash Monitoring & State Persistence
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class KernelFuzzStats:
    start_time: float = 0.0
    total_packets: int = 0
    total_tests: int = 0
    panics_detected: int = 0
    errors: int = 0
    by_category: Dict[str, int] = field(default_factory=dict)
    last_test: str = ""
    interesting_results: List[dict] = field(default_factory=list)
    bpf_frames_injected: int = 0
    socket_races_run: int = 0
    cmsg_tests: int = 0


class KernelCrashMonitor:
    """Enhanced monitor for kernel panics, memory corruption, and system stability."""

    def __init__(self, output_dir: str):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        for subdir in ("crashes", "logs", "bpf_captures", "interesting"):
            (self.output_dir / subdir).mkdir(exist_ok=True)

        self.stats = KernelFuzzStats(start_time=time.time())
        self.test_log: List[dict] = []
        self._last_save = time.time()
        self._panic_dir = Path("/Library/Logs/DiagnosticReports")
        self._initial_panics = self._count_panic_files()
        self._initial_msgbufs = self._snapshot_msgbuf_count()
        self._snapshot_sysctl()
        self._lock = threading.Lock()
        self._seen_kernel_logs: set = set()  # Dedup kernel log entries
        self._last_log_check: float = 0.0    # Rate-limit log checks

    def _count_panic_files(self) -> int:
        try:
            return (len(list(self._panic_dir.glob("*.panic")))
                    + len(list(self._panic_dir.glob("*.ips"))))
        except Exception:
            return 0

    def _snapshot_msgbuf_count(self) -> int:
        """Count kernel log messages to detect crash-related bursts."""
        try:
            r = subprocess.run(["sysctl", "kern.msgbuf"], capture_output=True,
                               text=True, timeout=3)
            return int(r.stdout.strip().split(":")[-1].strip())
        except Exception:
            return 0

    def _snapshot_sysctl(self):
        try:
            result = subprocess.run(
                ["sysctl", "-a"], capture_output=True, text=True, timeout=5
            )
            self._initial_sysctl = [
                l for l in result.stdout.split("\n")
                if any(k in l.lower() for k in [
                    "awdl", "frag", "skywalk", "flowswitch",
                    "ip6.forwarding", "ip6.accept_rtadv",
                    "net.inet6.ip6.maxfragpackets",
                    "net.inet6.ip6.maxfrags",
                ])
            ]
            with open(self.output_dir / "sysctl_baseline.txt", "w") as f:
                f.write("\n".join(self._initial_sysctl))
        except Exception:
            self._initial_sysctl = []

    def log_test(self, category: str, name: str, data_hex: str, result: str):
        with self._lock:
            entry = {
                "time": round(time.time() - self.stats.start_time, 2),
                "category": category,
                "name": name,
                "data_hex": data_hex[:200],
                "result": result,
            }
            self.test_log.append(entry)
            self.stats.total_tests += 1
            self.stats.by_category[category] = \
                self.stats.by_category.get(category, 0) + 1
            self.stats.last_test = f"{category}:{name}"

            if time.time() - self._last_save > 30:
                self._save_state_unlocked()
                self._last_save = time.time()

    def log_interesting(self, category: str, name: str, detail: str):
        with self._lock:
            entry = {
                "time": round(time.time() - self.stats.start_time, 2),
                "category": category,
                "name": name,
                "detail": detail,
            }
            self.stats.interesting_results.append(entry)
        print(f"  [*] INTERESTING: {category}/{name}: {detail}")

    def log_crash(self, category: str, name: str, data: bytes, error: str):
        with self._lock:
            crash_id = f"crash_{int(time.time())}_{self.stats.panics_detected}"
            crash_dir = self.output_dir / "crashes" / crash_id
            crash_dir.mkdir(exist_ok=True)

            with open(crash_dir / "input.bin", "wb") as f:
                f.write(data)
            with open(crash_dir / "info.json", "w") as f:
                json.dump({
                    "category": category, "name": name, "error": error,
                    "timestamp": datetime.now().isoformat(),
                    "data_hex": data.hex()[:2000], "data_len": len(data),
                }, f, indent=2)

            self.stats.panics_detected += 1
        print(f"\n  [!] CRASH SAVED: {crash_dir}")

    def save_state(self):
        with self._lock:
            self._save_state_unlocked()

    def _save_state_unlocked(self):
        with open(self.output_dir / "stats.json", "w") as f:
            json.dump({
                "elapsed": round(time.time() - self.stats.start_time, 1),
                "total_tests": self.stats.total_tests,
                "total_packets": self.stats.total_packets,
                "panics": self.stats.panics_detected,
                "errors": self.stats.errors,
                "by_category": self.stats.by_category,
                "last_test": self.stats.last_test,
                "interesting_count": len(self.stats.interesting_results),
                "bpf_frames": self.stats.bpf_frames_injected,
                "socket_races": self.stats.socket_races_run,
                "cmsg_tests": self.stats.cmsg_tests,
            }, f, indent=2)

        with open(self.output_dir / "logs" / "test_log.jsonl", "w") as f:
            for entry in self.test_log[-3000:]:
                f.write(json.dumps(entry) + "\n")

        if self.stats.interesting_results:
            with open(self.output_dir / "logs" / "interesting.jsonl", "w") as f:
                for entry in self.stats.interesting_results:
                    f.write(json.dumps(entry) + "\n")

    def check_system_health(self) -> bool:
        """Check for kernel crashes, interface down, memory pressure."""
        try:
            r = subprocess.run(
                ["ifconfig", "awdl0"], capture_output=True, text=True, timeout=5
            )
            if "RUNNING" not in r.stdout:
                print("[!] awdl0 is DOWN — attempting recovery...")
                # Try to bring interface back up
                subprocess.run(
                    ["ifconfig", "awdl0", "up"],
                    capture_output=True, timeout=5
                )
                time.sleep(3)
                # Also restore MTU if it got corrupted
                subprocess.run(
                    ["ifconfig", "awdl0", "mtu", "1500"],
                    capture_output=True, timeout=5
                )
                r2 = subprocess.run(
                    ["ifconfig", "awdl0"], capture_output=True, text=True, timeout=5
                )
                if "RUNNING" in r2.stdout:
                    print("[+] awdl0 recovered successfully")
                else:
                    print("[!] awdl0 recovery FAILED — stopping")
                    return False

            new_panics = self._count_panic_files()
            if new_panics > self._initial_panics:
                diff = new_panics - self._initial_panics
                print(f"[!] NEW KERNEL PANIC/CRASH DETECTED ({diff} new)")
                # Try to capture the new panic reports
                self._capture_new_panics(diff)
                return False

            # Check for excessive memory pressure
            r = subprocess.run(
                ["sysctl", "vm.page_free_count"],
                capture_output=True, text=True, timeout=3
            )
            try:
                free_pages = int(r.stdout.strip().split(":")[-1].strip())
                if free_pages < 5000:
                    print(f"[!] Low free memory: {free_pages} pages")
                    return False
            except Exception:
                pass

            # Check vm.compressor stats for memory pressure
            r = subprocess.run(
                ["sysctl", "vm.compressor_mode"],
                capture_output=True, text=True, timeout=3
            )

            # Check for kernel log warnings via log(1)
            self._check_kernel_logs()

            return True
        except subprocess.TimeoutExpired:
            print("[!] System commands timing out — possible kernel hang")
            return False
        except Exception:
            return True

    def _capture_new_panics(self, count: int):
        """Copy new panic/ips files to output directory."""
        try:
            existing = sorted(
                list(self._panic_dir.glob("*.panic"))
                + list(self._panic_dir.glob("*.ips")),
                key=lambda p: p.stat().st_mtime, reverse=True
            )
            for p in existing[:count]:
                import shutil
                dst = self.output_dir / "crashes" / p.name
                shutil.copy2(str(p), str(dst))
                print(f"  [!] Captured panic report: {p.name}")
        except Exception:
            pass

    def _check_kernel_logs(self):
        """Check recent kernel log messages for suspicious entries.

        Rate-limited to once per 10 seconds. De-duplicates entries
        to avoid re-reporting the same log lines every check.
        """
        now = time.time()
        if now - self._last_log_check < 10:
            return
        self._last_log_check = now

        try:
            r = subprocess.run(
                ["log", "show", "--predicate",
                 "senderImagePath CONTAINS 'kernel' AND "
                 "(messageType == error OR messageType == fault)",
                 "--last", "15s", "--style", "compact"],
                capture_output=True, text=True, timeout=5
            )
            if not r.stdout:
                return

            # High-value keywords only (not generic bpf/nd6 noise)
            high_value_kw = [
                "panic", "assertion", "corruption", "double free",
                "use after free", "use-after-free", "heap overflow",
                "buffer overflow", "null pointer", "null deref",
                "oob", "out of bounds", "kasan",
            ]
            # Medium-value: awdl/skywalk specific, but filter bpfattach noise
            medium_kw = [
                "awdl", "io80211", "skywalk", "flowswitch",
            ]
            # Noise patterns to exclude
            noise_patterns = [
                "bpfattach", "already attached",
                "nd6_ns_input: invalid hlim",
                "nd6_na_input",
            ]

            new_entries = []
            for line in r.stdout.split("\n"):
                if not line.strip():
                    continue
                ll = line.lower()
                # Skip known noise
                if any(noise in ll for noise in noise_patterns):
                    continue
                # Check for high/medium value keywords
                is_high = any(kw in ll for kw in high_value_kw)
                is_medium = any(kw in ll for kw in medium_kw)
                if not (is_high or is_medium):
                    continue
                # De-duplicate: hash the core message content
                # Strip timestamp prefix for dedup (first ~30 chars)
                msg_key = line[30:].strip()[:150]
                if msg_key in self._seen_kernel_logs:
                    continue
                self._seen_kernel_logs.add(msg_key)
                new_entries.append(("HIGH" if is_high else "medium", line))

            if new_entries:
                with self._lock:
                    for severity, line in new_entries[:10]:
                        self.stats.interesting_results.append({
                            "time": round(
                                time.time() - self.stats.start_time, 2),
                            "category": "kernel_log",
                            "name": f"kernel_{severity}",
                            "detail": line[:200],
                        })
                high_count = sum(1 for s, _ in new_entries if s == "HIGH")
                if high_count > 0:
                    print(f"  [!!!] {high_count} HIGH-VALUE kernel log "
                          f"entries detected!")
                else:
                    print(f"  [!] {len(new_entries)} new kernel log entries")
        except Exception:
            pass

    def detect_sysctl_changes(self) -> List[str]:
        """Compare current kernel state with baseline."""
        try:
            r = subprocess.run(
                ["sysctl", "-a"], capture_output=True, text=True, timeout=5
            )
            current = [
                l for l in r.stdout.split("\n")
                if any(k in l.lower() for k in [
                    "awdl", "frag", "skywalk", "flowswitch"
                ])
            ]
            return list(set(current) - set(self._initial_sysctl))
        except Exception:
            return []


# ═══════════════════════════════════════════════════════════════════════════════
#  Packet Construction Helpers
# ═══════════════════════════════════════════════════════════════════════════════

def icmpv6_checksum(src: bytes, dst: bytes, icmpv6_data: bytes) -> bytes:
    """Calculate ICMPv6 checksum using pseudo-header."""
    pseudo = src + dst + struct.pack("!I3xB", len(icmpv6_data), IPPROTO_ICMPV6)
    data = pseudo + icmpv6_data
    if len(data) % 2:
        data += b"\x00"
    cksum = 0
    for i in range(0, len(data), 2):
        cksum += (data[i] << 8) + data[i + 1]
    while cksum >> 16:
        cksum = (cksum & 0xFFFF) + (cksum >> 16)
    cksum = ~cksum & 0xFFFF
    result = bytearray(icmpv6_data)
    struct.pack_into("!H", result, 2, cksum)
    return bytes(result)


def build_icmpv6(icmp_type: int, code: int, body: bytes,
                 src: bytes = None, dst: bytes = None) -> bytes:
    """Build ICMPv6 message with optional checksum."""
    msg = struct.pack("!BBH", icmp_type, code, 0) + body
    if src and dst:
        msg = icmpv6_checksum(src, dst, msg)
    return msg


def build_hbh_options(option_list: list) -> bytes:
    """Build Hop-by-Hop Options header for sendmsg cmsg.

    option_list: [(type, data_bytes), ...]
    """
    opts = b""
    for opt_type, opt_data in option_list:
        if opt_type == 0:
            opts += b"\x00"  # Pad1
        else:
            opts += struct.pack("BB", opt_type, len(opt_data)) + opt_data
    total = 2 + len(opts)
    pad_needed = (8 - (total % 8)) % 8
    if pad_needed == 1:
        opts += b"\x00"
    elif pad_needed > 1:
        opts += struct.pack("BB", 1, pad_needed - 2) + b"\x00" * (pad_needed - 2)
    hdr_ext_len = (2 + len(opts)) // 8 - 1
    return struct.pack("BB", 0, hdr_ext_len) + opts


def build_dstopts(option_list: list) -> bytes:
    """Same format as HBH options."""
    return build_hbh_options(option_list)


def build_fragment_header(next_header: int, frag_offset: int,
                          more_frags: bool, identification: int) -> bytes:
    """Build IPv6 Fragment extension header (8 bytes)."""
    offset_flags = (frag_offset << 3) | (1 if more_frags else 0)
    return struct.pack("!BBH I", next_header, 0, offset_flags, identification)


def build_ethernet_frame(dst_mac: bytes, src_mac: bytes,
                         ethertype: int, payload: bytes) -> bytes:
    """Build raw Ethernet frame."""
    return dst_mac + src_mac + struct.pack("!H", ethertype) + payload


def build_ipv6_header(src: bytes, dst: bytes, next_header: int,
                      payload_len: int, hop_limit: int = 64,
                      traffic_class: int = 0, flow_label: int = 0) -> bytes:
    """Build raw IPv6 header (40 bytes)."""
    ver_tc_fl = (6 << 28) | (traffic_class << 20) | (flow_label & 0xFFFFF)
    return struct.pack("!IHBB16s16s",
                       ver_tc_fl, payload_len,
                       next_header, hop_limit, src, dst)


def build_awdl_tlv(tlv_type: int, data: bytes) -> bytes:
    """Build an AWDL TLV (Type-Length-Value) element."""
    return struct.pack("<BH", tlv_type, len(data)) + data


def build_awdl_action_frame(subtype: int, tlvs: bytes,
                            src_mac: bytes = None,
                            dst_mac: bytes = None) -> bytes:
    """Build an AWDL Action Frame encapsulated in Ethernet.

    AWDL Action Frames use Vendor-Specific Action Frame format:
      Category: 0x7F (Vendor-Specific)
      OUI: 00:17:F2 (Apple)
      Subtype: varies
      + TLV chain
    """
    if src_mac is None:
        src_mac = bytes([0x02, random.randint(0, 255), random.randint(0, 255),
                         random.randint(0, 255), random.randint(0, 255),
                         random.randint(0, 255)])
    if dst_mac is None:
        dst_mac = b"\xff\xff\xff\xff\xff\xff"  # Broadcast

    # 802.11 Action Frame body (as seen by BPF on DLT_EN10MB)
    # Category(1) + OUI(3) + OUI Type(1) + Subtype(1) + Version(1) + TLVs
    action_body = (
        struct.pack("B", 0x7F)    # Category: Vendor-Specific
        + APPLE_OUI               # OUI: Apple
        + struct.pack("B", 0x0A)  # OUI Type: AWDL
        + struct.pack("B", subtype)
        + struct.pack("B", 1)     # Version
        + tlvs
    )

    return build_ethernet_frame(dst_mac, src_mac, ETHERTYPE_AWDL, action_body)


# ═══════════════════════════════════════════════════════════════════════════════
#  BPF Frame Injection Engine
# ═══════════════════════════════════════════════════════════════════════════════

class BPFInjector:
    """Raw Ethernet frame injection via BPF on awdl0.

    This bypasses the IPv6 stack entirely and injects frames directly
    into the AWDL driver's receive path. Targets L2 parsing code in
    IO80211Family / Skywalk.
    """

    def __init__(self, interface: str = "awdl0"):
        self.interface = interface
        self.bpf_fd: Optional[int] = None
        self.dlt: int = 0
        self._opened = False

    def open(self) -> bool:
        """Open and bind a BPF device to awdl0."""
        for i in range(256):
            try:
                self.bpf_fd = os.open(f"/dev/bpf{i}", os.O_RDWR)
                break
            except OSError:
                continue
        else:
            print("[!] BPF: Could not open any /dev/bpfN device")
            return False

        try:
            # Bind to interface
            ifreq = struct.pack("16s", self.interface.encode())
            fcntl.ioctl(self.bpf_fd, BIOCSETIF, ifreq)

            # Set header-complete mode (we provide full Ethernet header)
            fcntl.ioctl(self.bpf_fd, BIOCSHDRCMPLT, struct.pack("I", 1))

            # Get DLT
            buf = fcntl.ioctl(self.bpf_fd, BIOCGDLT, struct.pack("I", 0))
            self.dlt = struct.unpack("I", buf)[0]

            self._opened = True
            return True
        except OSError as e:
            print(f"[!] BPF bind to {self.interface}: {e}")
            if self.bpf_fd is not None:
                os.close(self.bpf_fd)
                self.bpf_fd = None
            return False

    def inject(self, frame: bytes) -> bool:
        """Inject a raw Ethernet frame."""
        if not self._opened or self.bpf_fd is None:
            return False
        try:
            os.write(self.bpf_fd, frame)
            return True
        except OSError:
            return False

    def close(self):
        if self.bpf_fd is not None:
            try:
                os.close(self.bpf_fd)
            except OSError:
                pass
            self.bpf_fd = None
            self._opened = False


class NDRVInjector:
    """Raw Ethernet frame injection via AF_NDRV socket.

    AF_NDRV (27) is a macOS-specific raw socket family that provides
    direct access to network driver output path. Unlike BPF, which
    uses the bpf_tap path, NDRV goes through ndrv_output() →
    ifnet_output() → driver. This exercises different kernel code.

    Additionally, NDRV sockets support protocol demux registration
    via NDRV_SETDMXSPEC, which registers a protocol handler in the
    kernel's dlil (Data Link Interface Layer). Malformed demux specs
    can target dlil_attach_protocol / dlil_detach_protocol.
    """

    def __init__(self, interface: str = "awdl0"):
        self.interface = interface
        self.sock: Optional[int] = None
        self._opened = False

    def open(self) -> bool:
        """Open and bind an AF_NDRV socket to the interface."""
        try:
            import ctypes
            import ctypes.util
            # AF_NDRV requires raw sockaddr_ndrv via libc bind()
            # Python's socket.bind() doesn't handle AF_NDRV correctly
            libc_path = ctypes.util.find_library("c")
            libc = ctypes.CDLL(libc_path, use_errno=True)

            # Create raw socket fd
            fd = libc.socket(AF_NDRV, socket.SOCK_RAW, 0)
            if fd < 0:
                err = ctypes.get_errno()
                print(f"[!] NDRV socket() failed: errno {err}")
                return False

            # Build sockaddr_ndrv: { uint8_t len, uint8_t family, char name[16] }
            name_bytes = self.interface.encode()[:16].ljust(16, b"\x00")
            sockaddr = struct.pack("BB16s", 18, AF_NDRV, name_bytes)

            ret = libc.bind(fd, sockaddr, len(sockaddr))
            if ret < 0:
                err = ctypes.get_errno()
                libc.close(fd)
                print(f"[!] NDRV bind to {self.interface}: errno {err}")
                return False

            # Wrap the raw fd in a Python socket object
            self.sock = socket.socket(fileno=fd)
            self._opened = True
            return True
        except Exception as e:
            print(f"[!] NDRV setup for {self.interface}: {e}")
            if self.sock is not None:
                try:
                    self.sock.close()
                except Exception:
                    pass
                self.sock = None
            return False

    def inject(self, frame: bytes) -> bool:
        """Send raw frame via NDRV socket."""
        if not self._opened or self.sock is None:
            return False
        try:
            self.sock.send(frame)
            return True
        except OSError:
            return False

    def set_demux_spec(self, ethertype: int) -> bool:
        """Register a protocol demux specification (attack dlil).

        This calls NDRV_SETDMXSPEC which registers a protocol handler
        in the kernel. The kernel must validate the demux spec and
        allocate protocol structures.
        """
        if not self._opened or self.sock is None:
            return False
        try:
            # ndrv_demux_desc: uint16_t type, uint16_t length, data
            # For ETHERTYPE: type=4, length=2, data=ethertype
            desc = struct.pack("!HH H", NDRV_DEMUXTYPE_ETHERTYPE, 2,
                               ethertype)
            # ndrv_protocol_desc: version(4) + protocol_family(4) +
            #   demux_count(4) + demux_list(ptr→embedded)
            # We use raw ioctl since Python doesn't support this directly
            spec = struct.pack("!III", 1, ethertype, 1) + desc
            self.sock.setsockopt(0, NDRV_SETDMXSPEC, spec)
            return True
        except OSError:
            return False

    def close(self):
        if self.sock is not None:
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None
            self._opened = False


def build_routing_header(rh_type: int, segments: List[bytes],
                         seg_left: int = None) -> bytes:
    """Build IPv6 Routing Header for sendmsg IPV6_RTHDR cmsg.

    rh_type: 0 (deprecated), 2 (MIPv6), 3 (SRv6 SRH)
    segments: list of 16-byte IPv6 addresses
    seg_left: segments left (default = len(segments))

    Returns the routing header bytes suitable for sendmsg cmsg.
    """
    if seg_left is None:
        seg_left = len(segments)
    num_addrs = len(segments)
    # Routing Header: NextHdr(1) + HdrExtLen(1) + Type(1) + SegLeft(1) + data
    hdr_ext_len = num_addrs * 2  # each addr = 16 bytes = 2 units of 8
    hdr = struct.pack("BBBB",
                      0,           # Next Header (filled by kernel)
                      hdr_ext_len,
                      rh_type,
                      seg_left & 0xFF)

    if rh_type == 3:  # SRv6 SRH
        # SRH has: LastEntry(1) + Flags(1) + Tag(2) after common header
        hdr += struct.pack("!BBH",
                           max(0, num_addrs - 1),  # Last Entry
                           0,                       # Flags
                           0)                        # Tag
    else:
        # Type 0 and 2: Reserved(4 bytes)
        hdr += b"\x00\x00\x00\x00"

    for seg in segments:
        hdr += seg[:16].ljust(16, b"\x00")

    return hdr


# ═══════════════════════════════════════════════════════════════════════════════
#  Main Kernel Fuzzer
# ═══════════════════════════════════════════════════════════════════════════════

class AWDLKernelFuzzer:
    """Comprehensive AWDL kernel network stack fuzzer v3.

    Improvement over v2:
      - BPF frame injection for L2-level fuzzing (AWDL Action Frames, TLV parsing)
      - NDRV socket injection (alternative L2 path via ndrv_output)
      - Skywalk/Flowswitch-targeted tests (flow label, channel operations)
      - Socket race conditions via concurrent threads
      - sendmsg() cmsg corruption (malformed control messages)
      - Routing header fuzzing (type 0/2/3 SRv6)
      - ioctl fuzzing (network interface ioctls on awdl-bound sockets)
      - Socket buffer manipulation (SO_SNDBUF/SO_RCVBUF extremes)
      - Neighbor cache poisoning stress (rapid ND updates)
      - IPv6 flow label attacks (20-bit field for Skywalk flow classification)
      - Gratuitous NDP storm (nd6 cache stress)
      - NDRV protocol demux attacks (dlil_attach/detach_protocol)
      - BPF ioctl fuzzing (buffer resizing, DLT switching)
      - Integration with airfuzz module (--mode kernel)
    """

    def __init__(self, target_ip: str, scope_id: int, output_dir: str,
                 use_bpf: bool = True, use_ndrv: bool = True,
                 interface: str = "awdl0"):
        self.target_ip = target_ip
        self.scope_id = scope_id
        self.output_dir = output_dir
        self.interface = interface
        self.monitor = KernelCrashMonitor(output_dir)

        self.target_bytes = socket.inet_pton(socket.AF_INET6, target_ip)
        self.source_bytes = self.target_bytes  # loopback for safe testing
        self.multicast_bytes = socket.inet_pton(socket.AF_INET6, "ff02::1")

        # Solicited-node multicast
        last3 = self.target_bytes[-3:]
        try:
            self.solicited_node_bytes = socket.inet_pton(
                socket.AF_INET6,
                f"ff02::1:ff{last3[0]:02x}:{last3[1]:02x}{last3[2]:02x}"
            )
        except Exception:
            self.solicited_node_bytes = self.multicast_bytes

        # BPF injector (L2)
        self.bpf: Optional[BPFInjector] = None
        self._use_bpf = use_bpf

        # NDRV injector (L2 alternative path)
        self.ndrv: Optional[NDRVInjector] = None
        self._use_ndrv = use_ndrv

        # Get local MAC for frame building
        self._local_mac = self._get_mac(interface)

        self._running = True
        self._seq = 0
        self._wal = None  # Write-ahead log (set by harness)
        self._wal_category = ""  # Current category for WAL
        signal.signal(signal.SIGINT, self._handle_signal)

    def _get_mac(self, iface: str) -> bytes:
        """Get MAC address of interface."""
        try:
            r = subprocess.run(
                ["ifconfig", iface], capture_output=True, text=True, timeout=3
            )
            for line in r.stdout.split("\n"):
                if "ether" in line:
                    mac_str = line.strip().split()[1]
                    return bytes(int(x, 16) for x in mac_str.split(":"))
        except Exception:
            pass
        return b"\x02\x00\x00\x00\x00\x01"  # Fallback fake MAC

    def _handle_signal(self, sig, frame):
        print("\n[*] Interrupt received, saving state...")
        self._running = False

    def _next_seq(self) -> int:
        self._seq += 1
        return self._seq & 0xFFFF

    # ──────────────────────────────────────────────────────────────────────
    #  Network I/O Primitives
    # ──────────────────────────────────────────────────────────────────────

    def _wal_log(self, category: str, name: str, data: bytes):
        """Write-ahead log: persist test case before sending."""
        if self._wal is not None:
            try:
                self._wal.begin(category or self._wal_category, name, data)
            except Exception:
                pass

    def _wal_commit(self, result: str = "ok"):
        """Mark current WAL entry as committed (survived)."""
        if self._wal is not None:
            try:
                self._wal.commit(0, result)
            except Exception:
                pass

    def _send_icmpv6(self, icmpv6_data: bytes, dst: str = None,
                     hbh: bytes = None, dstopts: bytes = None,
                     tclass: int = None, use_min_mtu: bool = False,
                     dontfrag: bool = False,
                     flow_label: int = None) -> str:
        """Send ICMPv6 with optional extension headers via sendmsg()."""
        if dst is None:
            dst = self.target_ip
        self._wal_log("icmpv6", "send_icmpv6", icmpv6_data)
        try:
            sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW,
                                 IPPROTO_ICMPV6)
            sock.setsockopt(socket.SOL_SOCKET, SO_RECV_ANYIF, 1)
            sock.settimeout(0.5)

            if tclass is not None:
                try:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_TCLASS,
                                    tclass & 0xFF)
                except OSError:
                    pass
            if use_min_mtu:
                sock.setsockopt(socket.IPPROTO_IPV6,
                                socket.IPV6_USE_MIN_MTU, 1)
            if dontfrag:
                sock.setsockopt(socket.IPPROTO_IPV6,
                                socket.IPV6_DONTFRAG, 1)
            if flow_label is not None:
                try:
                    # IPV6_FLOWINFO on macOS: set via IPV6_FLOWINFO_SEND
                    sock.setsockopt(socket.IPPROTO_IPV6, 36, 1)  # IPV6_FLOWINFO_SEND
                except OSError:
                    pass

            cmsg = []
            if hbh is not None:
                cmsg.append((socket.IPPROTO_IPV6, socket.IPV6_HOPOPTS, hbh))
            if dstopts is not None:
                cmsg.append((socket.IPPROTO_IPV6, socket.IPV6_DSTOPTS,
                             dstopts))

            dest = (dst, 0, flow_label or 0, self.scope_id)
            if cmsg:
                sock.sendmsg([icmpv6_data], cmsg, 0, dest)
            else:
                sock.sendto(icmpv6_data, dest)
            sock.close()
            self.monitor.stats.total_packets += 1
            self._wal_commit("sent")
            return "sent"
        except OSError as e:
            self._wal_commit(f"error:{e.errno}")
            return f"error:{e.errno}:{e.strerror}"
        except Exception as e:
            self._wal_commit(f"exception:{e}")
            return f"exception:{e}"

    def _send_raw(self, protocol: int, payload: bytes, dst: str = None,
                  hbh: bytes = None, dstopts: bytes = None) -> str:
        """Send raw IPv6 packet with arbitrary protocol number."""
        if dst is None:
            dst = self.target_ip
        self._wal_log("raw", f"send_raw_proto{protocol}", payload)
        try:
            sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, protocol)
            sock.setsockopt(socket.SOL_SOCKET, SO_RECV_ANYIF, 1)
            sock.settimeout(0.5)
            cmsg = []
            if hbh is not None:
                cmsg.append((socket.IPPROTO_IPV6, socket.IPV6_HOPOPTS, hbh))
            if dstopts is not None:
                cmsg.append((socket.IPPROTO_IPV6, socket.IPV6_DSTOPTS,
                             dstopts))
            dest = (dst, 0, 0, self.scope_id)
            if cmsg:
                sock.sendmsg([payload], cmsg, 0, dest)
            else:
                sock.sendto(payload, dest)
            sock.close()
            self.monitor.stats.total_packets += 1
            self._wal_commit("sent")
            return "sent"
        except OSError as e:
            self._wal_commit(f"error:{e.errno}")
            return f"error:{e.errno}:{e.strerror}"
        except Exception as e:
            self._wal_commit(f"exception:{e}")
            return f"exception:{e}"

    def _make_echo(self, ident: int = 0x1337, seq: int = None) -> bytes:
        """Build a valid ICMPv6 Echo Request with correct checksum."""
        if seq is None:
            seq = self._next_seq()
        body = b"AWDLFUZZ"
        msg = struct.pack("!BBHHH", ICMPV6_ECHO_REQUEST, 0, 0,
                          ident, seq) + body
        return icmpv6_checksum(self.source_bytes, self.target_bytes, msg)

    def _inject_bpf(self, frame: bytes) -> str:
        """Inject raw Ethernet frame via BPF."""
        if self.bpf is None:
            return "bpf_disabled"
        self._wal_log("bpf", "inject_bpf", frame)
        if self.bpf.inject(frame):
            self.monitor.stats.bpf_frames_injected += 1
            self.monitor.stats.total_packets += 1
            self._wal_commit("injected")
            return "injected"
        self._wal_commit("bpf_error")
        return "bpf_error"

    def _inject_ndrv(self, frame: bytes) -> str:
        """Inject raw Ethernet frame via NDRV socket."""
        if self.ndrv is None:
            return "ndrv_disabled"
        self._wal_log("ndrv", "inject_ndrv", frame)
        if self.ndrv.inject(frame):
            self.monitor.stats.total_packets += 1
            self._wal_commit("ndrv_injected")
            return "ndrv_injected"
        self._wal_commit("ndrv_error")
        return "ndrv_error"

    def _inject_l2(self, frame: bytes) -> str:
        """Inject frame via best available L2 path (BPF or NDRV)."""
        if self.bpf is not None:
            return self._inject_bpf(frame)
        if self.ndrv is not None:
            return self._inject_ndrv(frame)
        return "l2_disabled"

    def _send_icmpv6_with_rthdr(self, icmpv6_data: bytes, rthdr: bytes,
                                dst: str = None, hbh: bytes = None) -> str:
        """Send ICMPv6 with Routing Header via sendmsg cmsg."""
        if dst is None:
            dst = self.target_ip
        self._wal_log("rthdr", "send_icmpv6_rthdr", icmpv6_data + rthdr)
        try:
            sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW,
                                 IPPROTO_ICMPV6)
            sock.setsockopt(socket.SOL_SOCKET, SO_RECV_ANYIF, 1)
            sock.settimeout(0.5)

            cmsg = [(socket.IPPROTO_IPV6, socket.IPV6_RTHDR, rthdr)]
            if hbh is not None:
                cmsg.append((socket.IPPROTO_IPV6, socket.IPV6_HOPOPTS, hbh))

            dest = (dst, 0, 0, self.scope_id)
            sock.sendmsg([icmpv6_data], cmsg, 0, dest)
            sock.close()
            self.monitor.stats.total_packets += 1
            self._wal_commit("sent")
            return "sent"
        except OSError as e:
            self._wal_commit(f"error:{e.errno}")
            return f"error:{e.errno}:{e.strerror}"
        except Exception as e:
            self._wal_commit(f"exception:{e}")
            return f"exception:{e}"

    def _send_bound(self, data: bytes, dst: str = None, proto: int = None,
                    sock_type: int = None, bound_if: int = None) -> str:
        """Send via socket bound to specific interface with IPV6_BOUND_IF."""
        if dst is None:
            dst = self.target_ip
        if sock_type is None:
            sock_type = socket.SOCK_RAW
        if proto is None:
            proto = IPPROTO_ICMPV6
        self._wal_log("bound", f"send_bound_proto{proto}", data)
        try:
            sock = socket.socket(socket.AF_INET6, sock_type, proto)
            sock.setsockopt(socket.SOL_SOCKET, SO_RECV_ANYIF, 1)
            sock.settimeout(0.5)
            if bound_if is not None:
                try:
                    sock.setsockopt(socket.IPPROTO_IPV6, IPV6_BOUND_IF,
                                    bound_if)
                except OSError:
                    pass
            dest = (dst, 0, 0, self.scope_id)
            sock.sendto(data, dest)
            sock.close()
            self.monitor.stats.total_packets += 1
            self._wal_commit("sent")
            return "sent"
        except OSError as e:
            self._wal_commit(f"error:{e.errno}")
            return f"error:{e.errno}:{e.strerror}"
        except Exception as e:
            self._wal_commit(f"exception:{e}")
            return f"exception:{e}"

    # ═════════════════════════════════════════════════════════════════════
    #  Category 1: Extension Headers (sendmsg cmsg)
    # ═════════════════════════════════════════════════════════════════════

    def fuzz_extension_headers(self) -> int:
        """Fuzz IPv6 extension header parsing via sendmsg cmsg."""
        count = 0
        cat = "ext_header"
        icmp = self._make_echo()

        # 1.1 HBH option type sweep
        print("    [1.1] HBH option type sweep (254 types x 4 sizes)")
        for opt_type in range(2, 256):
            if not self._running:
                return count
            for opt_len in [0, 4, 64, 253]:
                opt_data = os.urandom(opt_len)
                try:
                    hbh = build_hbh_options([(opt_type, opt_data)])
                    result = self._send_icmpv6(icmp, hbh=hbh)
                    if "error" in result and ":22:" not in result:
                        self.monitor.log_interesting(
                            cat, f"hbh_type_{opt_type:#x}_len{opt_len}",
                            result)
                    self.monitor.log_test(
                        cat, f"hbh_t{opt_type:#x}_l{opt_len}",
                        hbh.hex()[:60], result)
                except Exception:
                    pass
                count += 1

        # 1.2 Known option types with boundary data
        print("    [1.2] Known options with boundary data")
        known_opts = [0x05, 0xC2, 0x63, 0x04, 0x8B, 0x26, 0xC3]
        for opt_type in known_opts:
            for data in [b"", b"\x00", b"\xff", b"\x00" * 4, b"\xff" * 4,
                         struct.pack("!I", 0), struct.pack("!I", 0xFFFFFFFF),
                         os.urandom(8), os.urandom(32), os.urandom(200)]:
                try:
                    hbh = build_hbh_options([(opt_type, data)])
                    result = self._send_icmpv6(icmp, hbh=hbh)
                    self.monitor.log_test(
                        cat, f"known_{opt_type:#x}_{len(data)}B",
                        hbh.hex()[:60], result)
                except Exception:
                    pass
                count += 1

        # 1.3 Multiple options in single HBH
        print("    [1.3] Multiple options in single HBH")
        for num_opts in [2, 3, 5, 10, 20, 50]:
            opts = [(random.randint(2, 255),
                     os.urandom(random.randint(0, 8)))
                    for _ in range(num_opts)]
            try:
                hbh = build_hbh_options(opts)
                result = self._send_icmpv6(icmp, hbh=hbh)
                self.monitor.log_test(
                    cat, f"multi_{num_opts}_opts",
                    hbh.hex()[:60], result)
            except Exception:
                pass
            count += 1

        # 1.4 Destination Options
        print("    [1.4] Destination Options sweep")
        for opt_type in [0x05, 0xC2, 0x63, 0xC9, 0x8B, 0x11, 0x04,
                         0x00, 0x40, 0x80, 0xC0, 0xFF]:
            for opt_len in [0, 2, 8, 64, 200]:
                try:
                    do = build_dstopts(
                        [(opt_type, os.urandom(opt_len))])
                    result = self._send_icmpv6(icmp, dstopts=do)
                    self.monitor.log_test(
                        cat, f"dstopt_t{opt_type:#x}_l{opt_len}",
                        do.hex()[:60], result)
                except Exception:
                    pass
                count += 1

        # 1.5 Combined HBH + DstOpts
        print("    [1.5] Combined HBH + DstOpts")
        for _ in range(50):
            try:
                hbh = build_hbh_options(
                    [(random.randint(2, 255),
                      os.urandom(random.randint(0, 30)))])
                do = build_dstopts(
                    [(random.randint(2, 255),
                      os.urandom(random.randint(0, 30)))])
                result = self._send_icmpv6(icmp, hbh=hbh, dstopts=do)
                self.monitor.log_test(
                    cat, f"combined_{_}",
                    (hbh + do).hex()[:60], result)
            except Exception:
                pass
            count += 1

        # 1.6 Maximum-size extension headers
        print("    [1.6] Maximum-size extension headers")
        for size in [64, 128, 256, 512, 1024, 2048]:
            try:
                hbh = build_hbh_options([(1, os.urandom(size))])
                result = self._send_icmpv6(icmp, hbh=hbh)
                self.monitor.log_test(cat, f"bigHbh_{size}", "", result)
                if "sent" in result:
                    self.monitor.log_interesting(
                        cat, f"big_hbh_{size}",
                        f"kernel accepted {size}-byte HBH")
            except Exception:
                pass
            count += 1

        # 1.7 Router Alert option variants
        print("    [1.7] Router Alert option variants")
        for alert_val in [0, 1, 2, 35, 65535, 0x8000]:
            try:
                data = struct.pack("!H", alert_val & 0xFFFF)
                hbh = build_hbh_options([(0x05, data)])
                result = self._send_icmpv6(icmp, hbh=hbh)
                self.monitor.log_test(
                    cat, f"rtrAlert_{alert_val}",
                    hbh.hex(), result)
            except Exception:
                pass
            count += 1

        return count

    # ═════════════════════════════════════════════════════════════════════
    #  Category 2: Fragmentation
    # ═════════════════════════════════════════════════════════════════════

    def fuzz_fragmentation(self) -> int:
        """Fuzz kernel fragmentation (Skywalk ipfm, frag_limit=5120)."""
        count = 0
        cat = "fragmentation"

        # 2.1 Various payload sizes
        print("    [2.1] Payload sizes forcing fragmentation")
        for size in [1400, 1450, 1480, 1500, 1600, 2000, 4000, 5000,
                     5120, 5121, 8000, 10000, 20000, 50000, 65000]:
            icmp_data = struct.pack("!BBHHH", ICMPV6_ECHO_REQUEST, 0, 0,
                                    0xAAAA, self._next_seq()) + os.urandom(size)
            result = self._send_icmpv6(icmp_data)
            self.monitor.log_test(cat, f"size_{size}", "", result)
            count += 1
            if not self._running:
                return count

        # 2.2 Fragmentation + extension headers
        print("    [2.2] Large packet + extension headers")
        for size in [2000, 5000, 10000]:
            for hbh_size in [8, 64, 256]:
                try:
                    hbh = build_hbh_options(
                        [(1, os.urandom(hbh_size))])
                    icmp_data = struct.pack(
                        "!BBHHH", ICMPV6_ECHO_REQUEST, 0, 0,
                        0xBBBB, self._next_seq()) + os.urandom(size)
                    result = self._send_icmpv6(icmp_data, hbh=hbh)
                    self.monitor.log_test(
                        cat, f"ext_{size}+hbh{hbh_size}", "", result)
                except Exception:
                    pass
                count += 1

        # 2.3 USE_MIN_MTU
        print("    [2.3] USE_MIN_MTU fragmentation")
        for size in [1200, 1279, 1280, 1281, 1500, 5000]:
            icmp_data = struct.pack("!BBHHH", ICMPV6_ECHO_REQUEST, 0, 0,
                                    0xCCCC, self._next_seq()) + os.urandom(size)
            result = self._send_icmpv6(icmp_data, use_min_mtu=True)
            self.monitor.log_test(cat, f"minmtu_{size}", "", result)
            count += 1

        # 2.4 DONTFRAG + oversized
        print("    [2.4] DONTFRAG + oversized")
        for size in [1400, 1500, 2000, 5000]:
            icmp_data = struct.pack("!BBHHH", ICMPV6_ECHO_REQUEST, 0, 0,
                                    0xDDDD, self._next_seq()) + os.urandom(size)
            result = self._send_icmpv6(icmp_data, dontfrag=True)
            self.monitor.log_test(cat, f"dontfrag_{size}", "", result)
            count += 1

        # 2.5 Fragment storm
        print("    [2.5] Fragment storm (200 large packets)")
        for i in range(200):
            size = random.choice([2000, 4000, 5120, 8000, 16000])
            icmp_data = struct.pack("!BBHHH", ICMPV6_ECHO_REQUEST, 0, 0,
                                    0xEEEE, self._next_seq()) + os.urandom(size)
            self._send_icmpv6(icmp_data)
            count += 1
            if not self._running:
                return count
        self.monitor.log_test(cat, "frag_storm_200", "", "sent")

        # 2.6 Traffic class + fragmentation
        print("    [2.6] Traffic class + fragmentation")
        for tc in [0, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0xB8, 0xFC, 0xFF]:
            icmp_data = struct.pack("!BBHHH", ICMPV6_ECHO_REQUEST, 0, 0,
                                    0xFFFF, self._next_seq()) + os.urandom(3000)
            result = self._send_icmpv6(icmp_data, tclass=tc)
            self.monitor.log_test(cat, f"tc_{tc:#x}_frag", "", result)
            count += 1

        return count

    # ═════════════════════════════════════════════════════════════════════
    #  Category 3: ICMPv6/NDP
    # ═════════════════════════════════════════════════════════════════════

    def fuzz_icmpv6_ndp(self) -> int:
        """Fuzz ICMPv6 and Neighbor Discovery Protocol."""
        count = 0
        cat = "icmpv6_ndp"

        # 3.1 Neighbor Solicitation with malformed NDP options
        print("    [3.1] Neighbor Solicitation with evil options")
        for opt_type in [0, 1, 2, 3, 5, 14, 25, 31, 128, 255]:
            for opt_len_octets in [0, 1, 2, 3, 4, 31, 255]:
                ns_body = b"\x00\x00\x00\x00" + self.target_bytes
                opt_data_len = (max(0, opt_len_octets * 8 - 2)
                                if opt_len_octets > 0 else 0)
                opt_data_len = min(opt_data_len, 200)
                ndp_option = (struct.pack("BB", opt_type, opt_len_octets)
                              + os.urandom(opt_data_len))
                msg = build_icmpv6(ICMPV6_NEIGHBOR_SOLICIT, 0,
                                   ns_body + ndp_option,
                                   self.source_bytes, self.target_bytes)
                result = self._send_icmpv6(msg)
                if ("error" in result and ":22:" not in result
                        and ":65:" not in result):
                    self.monitor.log_interesting(
                        cat, f"ns_opt{opt_type}_len{opt_len_octets}",
                        result)
                self.monitor.log_test(
                    cat, f"ns_o{opt_type}_l{opt_len_octets}",
                    msg[:40].hex(), result)
                count += 1
                if not self._running:
                    return count

        # 3.2 Neighbor Advertisement flags
        print("    [3.2] NA flags")
        for flags in [0x00, 0x20, 0x40, 0x60, 0x80, 0xA0, 0xC0, 0xE0]:
            na_body = struct.pack("!I", flags << 24) + self.target_bytes
            tlla = struct.pack("BB", 2, 1) + os.urandom(6)
            msg = build_icmpv6(ICMPV6_NEIGHBOR_ADVERT, 0,
                               na_body + tlla,
                               self.source_bytes, self.target_bytes)
            result = self._send_icmpv6(msg)
            self.monitor.log_test(
                cat, f"na_f{flags:#x}", msg[:30].hex(), result)
            count += 1

        # 3.3 Router Advertisement with evil options
        print("    [3.3] Router Advertisement with evil options")
        for hop in [0, 1, 64, 255]:
            for mtu in [0, 1, 68, 1280, 1500, 9000, 65535]:
                ra_body = struct.pack(
                    "!BBHII", hop, 0xC0,
                    random.randint(0, 65535), 0, 0)
                mtu_opt = struct.pack("!BBH I", 5, 1, 0, mtu)
                prefix_info = struct.pack(
                    "!BBBBII II 16s",
                    3, 4, 64, 0xC0, 0xFFFFFFFF, 0xFFFFFFFF, 0, 0,
                    socket.inet_pton(socket.AF_INET6, "fd00::1"))
                msg = build_icmpv6(
                    ICMPV6_ROUTER_ADVERT, 0,
                    ra_body + mtu_opt + prefix_info,
                    self.source_bytes, self.multicast_bytes)
                result = self._send_icmpv6(msg, dst="ff02::1")
                self.monitor.log_test(cat, f"ra_h{hop}_m{mtu}", "", result)
                count += 1
                if not self._running:
                    return count

        # 3.4 Redirect
        print("    [3.4] ICMPv6 Redirect")
        for _ in range(30):
            target_addr = os.urandom(16)
            redirect_body = (b"\x00\x00\x00\x00"
                             + target_addr + self.target_bytes)
            rh_len = random.choice([1, 2, 4, 8])
            rh_opt = (struct.pack("BB", 4, rh_len)
                      + os.urandom(rh_len * 8 - 2))
            msg = build_icmpv6(ICMPV6_REDIRECT, 0,
                               redirect_body + rh_opt,
                               self.source_bytes, self.target_bytes)
            result = self._send_icmpv6(msg)
            self.monitor.log_test(cat, f"redirect_{_}", "", result)
            count += 1

        # 3.5 MLD
        print("    [3.5] MLD messages")
        for mld_type in [ICMPV6_MLD_QUERY, ICMPV6_MLD_REPORT,
                         ICMPV6_MLD_DONE, ICMPV6_MLD2_REPORT]:
            for _ in range(10):
                if mld_type == ICMPV6_MLD2_REPORT:
                    num_rec = random.choice([0, 1, 10, 100, 65535])
                    body = struct.pack("!HH", 0, num_rec)
                    for _ in range(min(num_rec, 5)):
                        num_src = random.choice([0, 1, 3])
                        record = struct.pack(
                            "!BBH16s", random.randint(1, 6),
                            0, num_src, os.urandom(16))
                        for _ in range(num_src):
                            record += os.urandom(16)
                        body += record
                else:
                    body = struct.pack(
                        "!HH16s", random.randint(0, 65535),
                        0, os.urandom(16))
                msg = build_icmpv6(mld_type, 0, body,
                                   self.source_bytes, self.multicast_bytes)
                result = self._send_icmpv6(msg, dst="ff02::1")
                self.monitor.log_test(cat, f"mld_{mld_type}", "", result)
                count += 1

        # 3.6 Unusual ICMPv6 type/code
        print("    [3.6] Unusual ICMPv6 type/code sweep")
        for icmp_type in range(0, 256, 4):
            for code in [0, 1, 127, 255]:
                body = os.urandom(random.choice([0, 4, 8, 32, 100]))
                msg = build_icmpv6(icmp_type, code, body,
                                   self.source_bytes, self.target_bytes)
                result = self._send_icmpv6(msg)
                count += 1
                if not self._running:
                    return count
        self.monitor.log_test(cat, "type_code_sweep", "", f"sent {count}")

        # 3.7 Packet Too Big
        print("    [3.7] Packet Too Big")
        for mtu_val in [0, 1, 68, 576, 1279, 1280, 1281, 1500, 9000,
                        65535, 0xFFFFFFFF]:
            fake_pkt = b"\x60" + os.urandom(39)
            body = struct.pack("!I", mtu_val) + fake_pkt
            msg = build_icmpv6(ICMPV6_PACKET_TOO_BIG, 0, body,
                               self.source_bytes, self.target_bytes)
            result = self._send_icmpv6(msg)
            self.monitor.log_test(cat, f"ptb_mtu{mtu_val}", "", result)
            count += 1

        # 3.8 NDP + extension headers
        print("    [3.8] NDP + extension headers")
        for _ in range(20):
            ns_body = b"\x00\x00\x00\x00" + self.target_bytes
            slla = struct.pack("BB", 1, 1) + os.urandom(6)
            msg = build_icmpv6(ICMPV6_NEIGHBOR_SOLICIT, 0,
                               ns_body + slla,
                               self.source_bytes, self.target_bytes)
            hbh = build_hbh_options([(0x05, struct.pack("!H", 0))])
            result = self._send_icmpv6(msg, hbh=hbh)
            self.monitor.log_test(cat, f"ndp_hbh_{_}", "", result)
            count += 1

        return count

    # ═════════════════════════════════════════════════════════════════════
    #  Category 4: Socket Options Torture
    # ═════════════════════════════════════════════════════════════════════

    def fuzz_socket_options(self) -> int:
        """Fuzz socket option handling for AWDL-bound sockets."""
        count = 0
        cat = "socket_opts"

        # 4.1 SOL_SOCKET sweep
        # Known/expected socket options in 0x1000-0x1200 range
        _known_sol_opts = {
            socket.SO_SNDBUF,      # 0x1001
            socket.SO_RCVBUF,      # 0x1002
            socket.SO_SNDLOWAT,    # 0x1003
            socket.SO_RCVLOWAT,    # 0x1004
            socket.SO_SNDTIMEO,    # 0x1005
            socket.SO_RCVTIMEO,    # 0x1006
            socket.SO_ERROR,       # 0x1007
            socket.SO_TYPE,        # 0x1008
            SO_RECV_ANYIF,         # 0x1104
            SO_INTCOPROC_ALLOW,    # 0x1105
            SO_STATISTICS_EVENT,   # 0x1107
            socket.SO_REUSEADDR, socket.SO_REUSEPORT,
            socket.SO_KEEPALIVE, socket.SO_BROADCAST,
            0x1010,  # SO_NKE
            0x1022, 0x1023, 0x1025, 0x1026, 0x1027,  # macOS private opts
            0x1081, 0x1082, 0x1083, 0x1084,  # macOS private opts
            0x1100, 0x1101, 0x1102, 0x1103,  # macOS NECP/entitlement opts
            0x1106, 0x1108, 0x1109, 0x110A,
        }
        # Known/expected errnos: EINVAL(22), ENOPROTOOPT(42),
        # EOPNOTSUPP(45), EPERM(1), EACCES(13), ENOBUFS(55)
        _known_sol_errnos = {1, 13, 22, 42, 45, 55}
        print("    [4.1] SOL_SOCKET option sweep 0x1000-0x1200")
        for opt in range(0x1000, 0x1200):
            for val in [0, 1, -1, 0x7FFFFFFF]:
                try:
                    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                    s.setsockopt(socket.SOL_SOCKET, opt, val)
                    s.close()
                    if opt not in _known_sol_opts:
                        self.monitor.log_interesting(
                            cat, f"sol_{opt:#x}={val}",
                            f"unknown opt {opt:#x} accepted")
                except OSError as e:
                    if e.errno not in _known_sol_errnos:
                        self.monitor.log_interesting(
                            cat, f"sol_{opt:#x}={val}",
                            f"unusual_err:{e.errno}:{e.strerror}")
                except Exception:
                    pass
                count += 1
            if not self._running:
                return count

        # 4.2 IPV6 socket options
        print("    [4.2] IPV6 socket option sweep")
        ipv6_opts = [
            (socket.IPV6_UNICAST_HOPS, "UNICAST_HOPS"),
            (socket.IPV6_MULTICAST_HOPS, "MCAST_HOPS"),
            (socket.IPV6_MULTICAST_IF, "MCAST_IF"),
            (socket.IPV6_MULTICAST_LOOP, "MCAST_LOOP"),
            (socket.IPV6_V6ONLY, "V6ONLY"),
            (socket.IPV6_RECVHOPLIMIT, "RECVHOPLIM"),
            (socket.IPV6_RECVTCLASS, "RECVTCLASS"),
            (socket.IPV6_TCLASS, "TCLASS"),
            (socket.IPV6_DONTFRAG, "DONTFRAG"),
            (socket.IPV6_USE_MIN_MTU, "MINMTU"),
            (socket.IPV6_CHECKSUM, "CHECKSUM"),
            (socket.IPV6_RECVPKTINFO, "RECVPKTINFO"),
            (socket.IPV6_RECVRTHDR, "RECVRTHDR"),
            (socket.IPV6_RECVHOPOPTS, "RECVHOPOPTS"),
            (socket.IPV6_RECVDSTOPTS, "RECVDSTOPTS"),
            (socket.IPV6_RECVPATHMTU, "RECVPATHMTU"),
        ]
        for opt_val, opt_name in ipv6_opts:
            for val in INTERESTING_32[:6]:
                try:
                    s = socket.socket(socket.AF_INET6, socket.SOCK_RAW,
                                      IPPROTO_ICMPV6)
                    s.setsockopt(socket.SOL_SOCKET, SO_RECV_ANYIF, 1)
                    s.setsockopt(socket.IPPROTO_IPV6, opt_val,
                                val & 0x7FFFFFFF)
                    s.close()
                    self.monitor.log_test(
                        cat, f"ipv6_{opt_name}={val}", "", "OK")
                except Exception as e:
                    self.monitor.log_test(
                        cat, f"ipv6_{opt_name}={val}", "",
                        str(e)[:40])
                count += 1

        # 4.3 Rapid socket lifecycle
        print("    [4.3] Socket lifecycle stress (1000 cycles)")
        for cycle in range(1000):
            try:
                st = random.choice([socket.SOCK_STREAM,
                                    socket.SOCK_DGRAM,
                                    socket.SOCK_RAW])
                proto = 0
                if st == socket.SOCK_RAW:
                    proto = random.choice(
                        [0, IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP, 255])
                s = socket.socket(socket.AF_INET6, st, proto)
                s.setsockopt(socket.SOL_SOCKET, SO_RECV_ANYIF, 1)
                s.setblocking(False)
                op = random.choice(
                    ["bind", "connect", "listen", "send", "close"])
                if op == "bind":
                    try:
                        s.bind(("", random.randint(10000, 65535),
                                0, self.scope_id))
                    except Exception:
                        pass
                elif op == "connect" and st != socket.SOCK_RAW:
                    try:
                        s.connect_ex(
                            (self.target_ip,
                             random.choice([80, 443, 8770, 0, 65535]),
                             0, self.scope_id))
                    except Exception:
                        pass
                elif op == "listen" and st == socket.SOCK_STREAM:
                    try:
                        s.listen(random.choice([0, 1, 128, 4096]))
                    except Exception:
                        pass
                elif op == "send":
                    try:
                        if st == socket.SOCK_DGRAM:
                            s.sendto(
                                os.urandom(random.randint(1, 1000)),
                                (self.target_ip, 9999, 0, self.scope_id))
                        elif st == socket.SOCK_RAW:
                            s.sendto(
                                os.urandom(random.randint(1, 100)),
                                (self.target_ip, 0, 0, self.scope_id))
                    except Exception:
                        pass
                s.close()
            except Exception:
                pass
            count += 1
            if not self._running:
                return count
        self.monitor.log_test(cat, "lifecycle_1000", "", "done")

        # 4.4 Double-close / use-after-close
        print("    [4.4] Double-close / use-after-close")
        for _ in range(50):
            try:
                s = socket.socket(socket.AF_INET6, socket.SOCK_RAW,
                                  IPPROTO_ICMPV6)
                s.setsockopt(socket.SOL_SOCKET, SO_RECV_ANYIF, 1)
                fd = s.fileno()
                s.close()
                try:
                    os.write(fd, b"test")
                except Exception:
                    pass
                try:
                    os.close(fd)
                except Exception:
                    pass
            except Exception:
                pass
            count += 1
        self.monitor.log_test(cat, "double_close_50", "", "done")

        # 4.5 Binary socket option data
        print("    [4.5] Binary socket option data")
        for opt in [SO_RECV_ANYIF, SO_INTCOPROC_ALLOW, SO_STATISTICS_EVENT]:
            for size in [0, 1, 4, 8, 100, 1000, 4096]:
                try:
                    s = socket.socket(socket.AF_INET6, socket.SOCK_RAW,
                                      IPPROTO_ICMPV6)
                    s.setsockopt(socket.SOL_SOCKET, opt, os.urandom(size))
                    s.close()
                    self.monitor.log_interesting(
                        cat, f"bin_opt_{opt:#x}_{size}B", "accepted")
                except OSError as e:
                    if e.errno not in (22, 42, 45):
                        self.monitor.log_interesting(
                            cat, f"bin_opt_{opt:#x}_{size}B",
                            f"err:{e.errno}")
                except Exception:
                    pass
                count += 1

        return count

    # ═════════════════════════════════════════════════════════════════════
    #  Category 5: TCP/UDP on AWDL
    # ═════════════════════════════════════════════════════════════════════

    def fuzz_tcp_awdl(self) -> int:
        """TCP/UDP behavior on AWDL connections."""
        count = 0
        cat = "tcp_awdl"

        # 5.1 TCP connections
        print("    [5.1] TCP connections via awdl0")
        for port in [0, 1, 22, 80, 443, 5353, 8770, 49152, 65535]:
            try:
                s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                s.setsockopt(socket.SOL_SOCKET, SO_RECV_ANYIF, 1)
                s.settimeout(0.5)
                err = s.connect_ex(
                    (self.target_ip, port, 0, self.scope_id))
                if err == 0:
                    try:
                        s.send(os.urandom(
                            random.choice([1, 100, 1000, 4096])))
                    except Exception:
                        pass
                s.close()
                self.monitor.log_test(
                    cat, f"connect_port{port}", "", f"err={err}")
            except Exception as e:
                self.monitor.log_test(
                    cat, f"connect_port{port}", "", str(e)[:40])
            count += 1

        # 5.2 Half-open flood
        print("    [5.2] Half-open flood (500)")
        sockets = []
        for i in range(500):
            try:
                s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                s.setsockopt(socket.SOL_SOCKET, SO_RECV_ANYIF, 1)
                s.setblocking(False)
                s.connect_ex(
                    (self.target_ip, 8770, 0, self.scope_id))
                sockets.append(s)
            except Exception:
                pass
            count += 1
            if not self._running:
                break
        for s in sockets:
            try:
                s.close()
            except Exception:
                pass
        self.monitor.log_test(
            cat, "halfopen_500", "", f"created {len(sockets)}")

        # 5.3 UDP stress
        print("    [5.3] UDP stress on AWDL")
        for _ in range(200):
            try:
                s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                s.setsockopt(socket.SOL_SOCKET, SO_RECV_ANYIF, 1)
                port = random.choice(
                    [5353, 8770, 0, 65535, random.randint(1, 65535)])
                data = os.urandom(
                    random.choice([0, 1, 100, 1000, 8000, 60000]))
                s.sendto(data, (self.target_ip, port, 0, self.scope_id))
                s.close()
                self.monitor.stats.total_packets += 1
            except Exception:
                pass
            count += 1
        self.monitor.log_test(cat, "udp_200", "", "done")

        return count

    # ═════════════════════════════════════════════════════════════════════
    #  Category 6: Raw Protocol Fuzzing
    # ═════════════════════════════════════════════════════════════════════

    def fuzz_raw_protocols(self) -> int:
        """Send packets with unusual protocol numbers."""
        count = 0
        cat = "raw_proto"

        # Track which protos succeed — only log truly unusual ones
        # Standard protos that are expected to send successfully
        _expected_send_protos = {
            IPPROTO_HOPOPTS, IPPROTO_ROUTING, IPPROTO_FRAGMENT,
            IPPROTO_DSTOPTS, IPPROTO_NONE, IPPROTO_MH, IPPROTO_RAW,
            4, 41, 43, 44, 50, 51, 59, 60, 135,  # Common protocol numbers
        }
        print("    [6.1] Raw protocol number sweep")
        for proto in range(256):
            if not self._running:
                return count
            if proto in (IPPROTO_TCP, IPPROTO_UDP, IPPROTO_ICMPV6):
                continue
            payload = os.urandom(random.choice([4, 8, 32, 100]))
            result = self._send_raw(proto, payload)
            if "sent" in result and proto not in _expected_send_protos:
                self.monitor.log_interesting(
                    cat, f"proto_{proto}",
                    f"unusual proto {proto} accepted")
            self.monitor.log_test(
                cat, f"proto_{proto}", payload[:20].hex(), result)
            count += 1

        # 6.2 Raw protocol + extension headers
        print("    [6.2] Raw protocols + extension headers")
        for proto in [0, 4, 41, 43, 44, 50, 51, 59, 60, 135, 253, 254, 255]:
            for ext in ["hbh", "dstopt", "both"]:
                try:
                    hbh = (build_hbh_options([(1, os.urandom(4))])
                           if ext in ("hbh", "both") else None)
                    do = (build_dstopts([(1, os.urandom(4))])
                          if ext in ("dstopt", "both") else None)
                    result = self._send_raw(
                        proto, os.urandom(32), hbh=hbh, dstopts=do)
                    self.monitor.log_test(
                        cat, f"proto{proto}_{ext}", "", result)
                except Exception:
                    pass
                count += 1

        return count

    # ═════════════════════════════════════════════════════════════════════
    #  Category 7: Multicast
    # ═════════════════════════════════════════════════════════════════════

    def fuzz_multicast(self) -> int:
        """Fuzz multicast handling on awdl0."""
        count = 0
        cat = "multicast"

        # 7.1 Join/leave stress
        print("    [7.1] Multicast group join/leave stress")
        for _ in range(100):
            try:
                s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                s.setsockopt(socket.SOL_SOCKET, SO_RECV_ANYIF, 1)
                group = ("ff02::"
                         + format(random.randint(1, 0xFFFF), 'x'))
                mreq = (socket.inet_pton(socket.AF_INET6, group)
                        + struct.pack("!I", self.scope_id))
                s.setsockopt(socket.IPPROTO_IPV6,
                             socket.IPV6_JOIN_GROUP, mreq)
                s.setsockopt(socket.IPPROTO_IPV6,
                             socket.IPV6_LEAVE_GROUP, mreq)
                s.close()
            except Exception:
                pass
            count += 1
            if not self._running:
                return count
        self.monitor.log_test(cat, "join_leave_100", "", "done")

        # 7.2 Send to multicast
        print("    [7.2] Send to multicast addresses")
        mcast_addrs = [
            "ff02::1", "ff02::2", "ff02::16", "ff02::fb",
            "ff02::1:3", "ff05::1", "ff0e::1", "ff02::1:ff00:0"]
        for addr in mcast_addrs:
            msg = self._make_echo()
            result = self._send_icmpv6(msg, dst=addr)
            self.monitor.log_test(cat, f"mcast_{addr}", "", result)
            count += 1

        # 7.3 Multicast + extension headers
        print("    [7.3] Multicast + extension headers")
        for addr in ["ff02::1", "ff02::fb"]:
            hbh = build_hbh_options([(0x05, struct.pack("!H", 0))])
            msg = self._make_echo()
            result = self._send_icmpv6(msg, dst=addr, hbh=hbh)
            self.monitor.log_test(cat, f"mcast_hbh_{addr}", "", result)
            count += 1

        return count

    # ═════════════════════════════════════════════════════════════════════
    #  NEW Category 8: BPF Frame Injection (L2 Fuzzing)
    #  Target: IO80211Family driver, AWDL TLV parser, Skywalk channel
    # ═════════════════════════════════════════════════════════════════════

    def fuzz_bpf_frames(self) -> int:
        """Inject raw Ethernet frames via BPF to target L2 processing.

        This tests the deepest kernel attack surface — the network driver's
        frame receive path. On AWDL, this includes:
          - Ethernet frame validation
          - EtherType dispatch
          - IPv6 reassembly from raw frames
          - AWDL Action Frame TLV parsing (CVE-2020-9906 class)
        """
        if self.bpf is None:
            print("    [BPF disabled — skipping L2 fuzzing]")
            return 0

        count = 0
        cat = "bpf_l2"
        src_mac = self._local_mac
        bcast_mac = b"\xff\xff\xff\xff\xff\xff"

        # 8.1 Malformed Ethernet frames
        print("    [8.1] Malformed Ethernet frames")
        for frame_len in [0, 1, 13, 14, 15, 60, 64, 1500, 1514, 1515, 9000]:
            frame = os.urandom(max(frame_len, 14))
            # Ensure dst MAC is broadcast so driver processes it
            frame = bcast_mac + frame[6:]
            result = self._inject_bpf(frame)
            self.monitor.log_test(
                cat, f"raw_frame_{frame_len}B", frame[:28].hex(), result)
            count += 1

        # 8.2 Invalid EtherTypes
        print("    [8.2] Invalid EtherType sweep")
        for ethtype in [0x0000, 0x0001, 0x0042, 0x0800, 0x0806,
                        0x86DD, 0x8100, 0x88B7, 0x88CC, 0x88E5,
                        0x8847, 0x8848, 0x8863, 0x8864, 0x9000,
                        0xAAAA, 0xDEAD, 0xFFFE, 0xFFFF]:
            payload = os.urandom(random.choice([0, 4, 20, 100, 500]))
            frame = build_ethernet_frame(bcast_mac, src_mac,
                                         ethtype, payload)
            result = self._inject_bpf(frame)
            if "injected" in result and ethtype not in (0x0800, 0x86DD):
                self.monitor.log_interesting(
                    cat, f"ethtype_{ethtype:#06x}",
                    f"kernel accepted EtherType {ethtype:#06x}")
            self.monitor.log_test(
                cat, f"ethtype_{ethtype:#06x}",
                frame[:28].hex(), result)
            count += 1

        # 8.3 IPv6 header corruption via BPF
        print("    [8.3] Corrupted IPv6 via BPF injection")
        for _ in range(100):
            # Build a semi-valid IPv6 packet and corrupt it
            ipv6_payload = os.urandom(random.randint(8, 200))
            ipv6_hdr = build_ipv6_header(
                self.source_bytes, self.target_bytes,
                random.choice([0, 6, 17, 43, 44, 58, 59, 60,
                               135, 255]),
                len(ipv6_payload),
                hop_limit=random.choice([0, 1, 64, 128, 255]),
                traffic_class=random.randint(0, 255),
                flow_label=random.randint(0, 0xFFFFF)
            )

            # Randomly corrupt some bytes
            data = bytearray(ipv6_hdr + ipv6_payload)
            num_corruptions = random.randint(1, 5)
            for _ in range(num_corruptions):
                pos = random.randint(0, len(data) - 1)
                data[pos] = random.randint(0, 255)

            frame = build_ethernet_frame(
                bcast_mac, src_mac, ETHERTYPE_IPV6, bytes(data))
            result = self._inject_bpf(frame)
            count += 1
        self.monitor.log_test(cat, "corrupt_ipv6_100", "", "done")

        # 8.4 BPF frame storm (throughput stress)
        print("    [8.4] BPF frame storm (500 rapid frames)")
        for _ in range(500):
            size = random.choice([64, 128, 512, 1024, 1500])
            frame = bcast_mac + src_mac + os.urandom(max(size - 12, 2))
            self._inject_bpf(frame)
            count += 1
            if not self._running:
                return count
        self.monitor.log_test(cat, "frame_storm_500", "", "done")

        # 8.5 VLAN-tagged frames on AWDL (unexpected)
        print("    [8.5] VLAN-tagged frames on AWDL")
        for vlan_id in [0, 1, 100, 4094, 4095]:
            vlan_hdr = struct.pack("!HH",
                                   0x8100,  # TPID
                                   vlan_id & 0x0FFF)
            payload = build_ipv6_header(
                self.source_bytes, self.target_bytes,
                IPPROTO_ICMPV6, 8) + self._make_echo()
            frame = (bcast_mac + src_mac
                     + vlan_hdr
                     + struct.pack("!H", ETHERTYPE_IPV6)
                     + payload)
            result = self._inject_bpf(frame)
            self.monitor.log_test(
                cat, f"vlan_{vlan_id}", frame[:30].hex(), result)
            count += 1

        return count

    # ═════════════════════════════════════════════════════════════════════
    #  NEW Category 9: AWDL Action Frame TLV Fuzzing
    #  Target: IO80211 AWDL TLV parser (CVE-2020-9906 class)
    # ═════════════════════════════════════════════════════════════════════

    def fuzz_awdl_action_frames(self) -> int:
        """Fuzz AWDL Action Frame TLV parsing via BPF injection.

        The AWDL TLV parser in IO80211Family has been the source of
        critical kernel vulnerabilities. Each TLV has:
          Type (1 byte) + Length (2 bytes LE) + Data (Length bytes)

        Attack targets:
          - TLV length overflow/underflow
          - Nested TLV chains
          - Unknown TLV types
          - Field corruption within known TLV types
          - Zero-length TLVs
          - Maximum-length TLVs
        """
        if self.bpf is None:
            print("    [AWDL TLV fuzzing requires BPF — skipping]")
            return 0

        count = 0
        cat = "awdl_tlv"

        # Valid AWDL TLV types we know about
        known_types = [
            AWDL_TLV_SYNC_PARAMS,      # 0x04
            AWDL_TLV_CHANNEL_SEQ,       # 0x12
            AWDL_TLV_ELECTION_PARAMS,   # 0x03
            AWDL_TLV_SERVICE_PARAMS,    # 0x05
            AWDL_TLV_HT_CAPABILITIES,  # 0x07
            AWDL_TLV_DATA_PATH_STATE,  # 0x0C
            AWDL_TLV_VERSION,          # 0x14
            AWDL_TLV_SYNC_TREE,        # 0x11
            AWDL_TLV_ARPA,             # 0x06
            AWDL_TLV_UNKNOWN_2,        # 0x02
        ]

        # 9.1 TLV type sweep with various lengths
        print("    [9.1] AWDL TLV type sweep (256 types)")
        for tlv_type in range(256):
            if not self._running:
                return count
            for data_len in [0, 1, 4, 16, 64, 255, 1000]:
                data = os.urandom(data_len) if data_len > 0 else b""
                tlv = build_awdl_tlv(tlv_type, data)
                frame = build_awdl_action_frame(0x08, tlv)  # MIF=0x08
                result = self._inject_bpf(frame)
                self.monitor.log_test(
                    cat, f"type_{tlv_type:#04x}_len{data_len}",
                    frame[:40].hex(), result)
                count += 1

        # 9.2 TLV length corruption (length > actual data)
        # Note: BPF injection always succeeds if BPF is open — the
        # interesting part is whether the kernel crashes or logs errors
        # after processing the frame, not whether injection worked.
        print("    [9.2] TLV length overflow")
        for tlv_type in known_types:
            for stated_len in [0x100, 0x200, 0x400, 0x800,
                               0xFFF, 0x1000, 0x7FFF, 0xFFFF]:
                # Create TLV with length field larger than actual data
                actual_data = os.urandom(min(stated_len // 4, 100))
                corrupted_tlv = (struct.pack("<BH", tlv_type, stated_len)
                                 + actual_data)
                frame = build_awdl_action_frame(0x08, corrupted_tlv)
                result = self._inject_bpf(frame)
                self.monitor.log_test(
                    cat, f"overflow_t{tlv_type:#x}_l{stated_len}",
                    corrupted_tlv[:30].hex(), result)
                count += 1
                if not self._running:
                    return count

        # 9.3 TLV length = 0 (zero-length data)
        print("    [9.3] Zero-length TLVs")
        for tlv_type in known_types + [0x00, 0xFF, 0x80, 0x1F]:
            tlv = build_awdl_tlv(tlv_type, b"")
            frame = build_awdl_action_frame(0x08, tlv)
            result = self._inject_bpf(frame)
            self.monitor.log_test(
                cat, f"zerolen_t{tlv_type:#x}", "", result)
            count += 1

        # 9.4 Multiple TLVs chained
        print("    [9.4] Chained TLVs (multiple in one frame)")
        for num_tlvs in [2, 3, 5, 10, 20, 50]:
            tlvs = b""
            for _ in range(num_tlvs):
                t = random.choice(known_types + [random.randint(0, 255)])
                d = os.urandom(random.randint(0, 64))
                tlvs += build_awdl_tlv(t, d)
            frame = build_awdl_action_frame(0x08, tlvs)
            result = self._inject_bpf(frame)
            self.monitor.log_test(
                cat, f"chain_{num_tlvs}", "", result)
            count += 1

        # 9.5 Known TLV types with boundary-value data
        print("    [9.5] Known TLV types with boundary data")

        # Sync Params (type 0x04): timing fields
        for _ in range(20):
            # Sync params structure: various uint16/uint32 fields
            data = struct.pack("<HHIIHH",
                               random.choice(INTERESTING_16),  # next_aw_seq
                               random.choice(INTERESTING_16),  # ap_count
                               random.choice(INTERESTING_32),  # aw_period
                               random.choice(INTERESTING_32),  # flags
                               random.choice(INTERESTING_16),  # aw_ext_len
                               random.choice(INTERESTING_16))  # aw_common_len
            data += os.urandom(random.randint(0, 32))
            tlv = build_awdl_tlv(AWDL_TLV_SYNC_PARAMS, data)
            frame = build_awdl_action_frame(0x08, tlv)
            self._inject_bpf(frame)
            count += 1

        # Election Params (type 0x03)
        for _ in range(20):
            # Election: flags, id, distance_from_master, master_addr(6)
            data = struct.pack("<BBI",
                               random.choice(INTERESTING_8),    # flags
                               random.choice(INTERESTING_8),    # id
                               random.choice(INTERESTING_32))   # metric
            data += os.urandom(6)  # master address
            data += os.urandom(random.randint(0, 16))
            tlv = build_awdl_tlv(AWDL_TLV_ELECTION_PARAMS, data)
            frame = build_awdl_action_frame(0x08, tlv)
            self._inject_bpf(frame)
            count += 1

        # Data Path State (type 0x0C)
        for _ in range(20):
            data = struct.pack("<HHI",
                               random.choice(INTERESTING_16),  # flags
                               random.choice(INTERESTING_16),  # country_code
                               random.choice(INTERESTING_32))  # social_channels
            data += os.urandom(random.randint(0, 48))
            tlv = build_awdl_tlv(AWDL_TLV_DATA_PATH_STATE, data)
            frame = build_awdl_action_frame(0x08, tlv)
            self._inject_bpf(frame)
            count += 1

        # Channel Sequence (type 0x12)
        for _ in range(20):
            num_channels = random.choice([0, 1, 3, 5, 16, 255])
            data = struct.pack("<BHB",
                               num_channels,             # count
                               random.randint(0, 65535),  # encoding
                               random.randint(0, 255))    # duplicate count
            for _ in range(min(num_channels, 20)):
                # channel: struct with channel number, flags, etc.
                data += struct.pack("<HBB",
                                    random.choice(INTERESTING_16),
                                    random.randint(0, 255),
                                    random.randint(0, 255))
            tlv = build_awdl_tlv(AWDL_TLV_CHANNEL_SEQ, data)
            frame = build_awdl_action_frame(0x08, tlv)
            self._inject_bpf(frame)
            count += 1

        self.monitor.log_test(cat, "known_tlvs_boundary", "", f"sent")

        # 9.6 AWDL subtype sweep
        print("    [9.6] AWDL Action Frame subtype sweep")
        for subtype in range(256):
            tlv = build_awdl_tlv(AWDL_TLV_VERSION,
                                 struct.pack("<BB", 1, 0))
            frame = build_awdl_action_frame(subtype, tlv)
            result = self._inject_bpf(frame)
            count += 1
            if not self._running:
                return count
        self.monitor.log_test(cat, "subtype_sweep", "", "done")

        # 9.7 Truncated AWDL frames
        print("    [9.7] Truncated AWDL action frames")
        full_tlvs = b""
        for t in known_types[:5]:
            full_tlvs += build_awdl_tlv(t, os.urandom(16))
        full_frame = build_awdl_action_frame(0x08, full_tlvs)
        for truncate_at in range(14, len(full_frame), 3):
            result = self._inject_bpf(full_frame[:truncate_at])
            count += 1
            if not self._running:
                return count
        self.monitor.log_test(cat, "truncated_frames", "", "done")

        return count

    # ═════════════════════════════════════════════════════════════════════
    #  NEW Category 10: sendmsg() cmsg Corruption
    #  Target: ip6_output, ip6_ctloutput cmsg parsing
    # ═════════════════════════════════════════════════════════════════════

    def fuzz_sendmsg_cmsg(self) -> int:
        """Fuzz sendmsg() with malformed control messages (cmsg).

        The kernel parses cmsg_hdr structures from userspace which contain:
          cmsg_len, cmsg_level, cmsg_type, and cmsg_data.

        Malformed cmsg can trigger:
          - Buffer overreads in ip6_output
          - Integer overflows in cmsg length validation
          - Type confusion in cmsg dispatch
        """
        count = 0
        cat = "sendmsg_cmsg"
        icmp = self._make_echo()
        dest = (self.target_ip, 0, 0, self.scope_id)

        # 10.1 Various cmsg levels
        # Known-normal levels: SOL_SOCKET(0xFFFF), IPPROTO_IPV6(41),
        # SOL_LOCAL/SOL_UNIX(0/1), IPPROTO_TCP(6), IPPROTO_UDP(17),
        # IPPROTO_ICMPV6(58)
        _known_cmsg_levels = {
            0, 1, 6, 17, 41, 58, 0xFFFF,
            socket.IPPROTO_IPV6,
        }
        # Known-normal errnos: EINVAL(22), EPROTOTYPE(42),
        # EOPNOTSUPP(45), EAFNOSUPPORT(47), ENOPROTOOPT(42),
        # ENOBUFS(55), EPERM(1), EACCES(13)
        _known_cmsg_errnos = {1, 13, 22, 42, 45, 47, 55}
        print("    [10.1] cmsg level sweep")
        for level in [0, 1, 6, 17, 41, 58, 255, 0x7FFF, 0xFFFF]:
            for cmsg_type in [0, 1, 6, 26, 27, 28, 29, 30, 36, 50, 51,
                              52, 53, 54, 55, 56, 57, 255]:
                for data_size in [0, 4, 8, 64, 256]:
                    try:
                        sock = socket.socket(
                            socket.AF_INET6, socket.SOCK_RAW,
                            IPPROTO_ICMPV6)
                        sock.setsockopt(
                            socket.SOL_SOCKET, SO_RECV_ANYIF, 1)
                        sock.settimeout(0.3)
                        cmsg_data = os.urandom(data_size)
                        sock.sendmsg(
                            [icmp], [(level, cmsg_type, cmsg_data)],
                            0, dest)
                        sock.close()
                        self.monitor.stats.total_packets += 1
                        self.monitor.stats.cmsg_tests += 1
                        # Only flag as interesting if truly unexpected
                        if level not in _known_cmsg_levels:
                            self.monitor.log_interesting(
                                cat,
                                f"cmsg_l{level}_t{cmsg_type}_d{data_size}",
                                f"accepted unknown cmsg level {level}")
                    except OSError as e:
                        if e.errno not in _known_cmsg_errnos:
                            self.monitor.log_interesting(
                                cat,
                                f"cmsg_l{level}_t{cmsg_type}",
                                f"unusual err:{e.errno}:{e.strerror}")
                    except Exception:
                        pass
                    count += 1
                    if not self._running:
                        return count



        # 10.2 Multiple cmsg in single sendmsg
        print("    [10.2] Multiple cmsg headers")
        for num_cmsg in [2, 3, 5, 10, 20]:
            try:
                sock = socket.socket(
                    socket.AF_INET6, socket.SOCK_RAW, IPPROTO_ICMPV6)
                sock.setsockopt(socket.SOL_SOCKET, SO_RECV_ANYIF, 1)
                sock.settimeout(0.3)
                cmsgs = []
                for _ in range(num_cmsg):
                    cmsgs.append((
                        socket.IPPROTO_IPV6,
                        random.choice([
                            socket.IPV6_HOPOPTS,
                            socket.IPV6_DSTOPTS,
                            socket.IPV6_TCLASS,
                            socket.IPV6_HOPLIMIT,
                        ]),
                        os.urandom(random.choice([4, 8, 16]))
                    ))
                sock.sendmsg([icmp], cmsgs, 0, dest)
                sock.close()
                self.monitor.stats.total_packets += 1
                self.monitor.stats.cmsg_tests += 1
            except Exception:
                pass
            count += 1
        self.monitor.log_test(cat, "multi_cmsg", "", "done")

        # 10.3 IPV6_PKTINFO with crafted interface index
        print("    [10.3] IPV6_PKTINFO with crafted ifindex")
        IPV6_PKTINFO = 46
        for ifidx in [0, 1, self.scope_id, 999, 0xFFFF, 0x7FFFFFFF]:
            try:
                sock = socket.socket(
                    socket.AF_INET6, socket.SOCK_RAW, IPPROTO_ICMPV6)
                sock.setsockopt(socket.SOL_SOCKET, SO_RECV_ANYIF, 1)
                sock.settimeout(0.3)
                # in6_pktinfo: addr(16) + ifindex(4)
                pktinfo = self.source_bytes + struct.pack("!I", ifidx)
                sock.sendmsg(
                    [icmp],
                    [(socket.IPPROTO_IPV6, IPV6_PKTINFO, pktinfo)],
                    0, dest)
                sock.close()
                self.monitor.stats.total_packets += 1
            except Exception:
                pass
            count += 1
        self.monitor.log_test(cat, "pktinfo_ifidx", "", "done")

        # 10.4 IPV6_HOPLIMIT cmsg with boundary values
        print("    [10.4] IPV6_HOPLIMIT cmsg boundary values")
        for hlim in [-1, 0, 1, 127, 128, 254, 255, 256,
                     0x7FFFFFFF, -0x7FFFFFFF]:
            try:
                sock = socket.socket(
                    socket.AF_INET6, socket.SOCK_RAW, IPPROTO_ICMPV6)
                sock.setsockopt(socket.SOL_SOCKET, SO_RECV_ANYIF, 1)
                sock.settimeout(0.3)
                hoplim_data = struct.pack("!i", hlim)
                sock.sendmsg(
                    [icmp],
                    [(socket.IPPROTO_IPV6, socket.IPV6_HOPLIMIT,
                      hoplim_data)],
                    0, dest)
                sock.close()
            except Exception:
                pass
            count += 1
        self.monitor.log_test(cat, "hoplimit_cmsg", "", "done")

        return count

    # ═════════════════════════════════════════════════════════════════════
    #  NEW Category 11: Socket Race Conditions
    #  Target: socket lifecycle race windows in xnu
    # ═════════════════════════════════════════════════════════════════════

    def fuzz_socket_races(self) -> int:
        """Test socket race conditions via concurrent operations.

        Races in socket lifecycle (especially close vs send/recv) have
        been a source of UAF/double-free bugs in XNU:
          - CVE-2023-40404: Networking kernel UAF via raw sockets
          - Close + send race → use-after-free
          - Concurrent setsockopt → data race in option processing
          - Bind + connect race → address confusion
        """
        count = 0
        cat = "socket_race"

        # 11.1 Close-during-send race
        print("    [11.1] Close-during-send race (200 iterations)")
        for _ in range(200):
            try:
                s = socket.socket(socket.AF_INET6, socket.SOCK_RAW,
                                  IPPROTO_ICMPV6)
                s.setsockopt(socket.SOL_SOCKET, SO_RECV_ANYIF, 1)
                s.setblocking(False)

                def close_later(sock, delay):
                    time.sleep(delay)
                    try:
                        sock.close()
                    except Exception:
                        pass

                # Start close in another thread with tiny delay
                t = threading.Thread(
                    target=close_later,
                    args=(s, random.uniform(0.0001, 0.001)))
                t.start()

                # Try to send while close is racing
                for _ in range(10):
                    try:
                        s.sendto(
                            self._make_echo(),
                            (self.target_ip, 0, 0, self.scope_id))
                    except (OSError, Exception):
                        break

                t.join(timeout=1)
                self.monitor.stats.socket_races_run += 1
            except Exception:
                pass
            count += 1
            if not self._running:
                return count
        self.monitor.log_test(cat, "close_send_race_200", "", "done")

        # 11.2 Concurrent setsockopt race
        print("    [11.2] Concurrent setsockopt race (100 iterations)")
        for _ in range(100):
            try:
                s = socket.socket(socket.AF_INET6, socket.SOCK_RAW,
                                  IPPROTO_ICMPV6)
                s.setsockopt(socket.SOL_SOCKET, SO_RECV_ANYIF, 1)

                barrier = threading.Barrier(3, timeout=2)

                def set_opt_thread(sock, opt, val):
                    try:
                        barrier.wait()
                        for _ in range(50):
                            try:
                                sock.setsockopt(
                                    socket.IPPROTO_IPV6, opt, val)
                            except Exception:
                                pass
                    except threading.BrokenBarrierError:
                        pass

                t1 = threading.Thread(
                    target=set_opt_thread,
                    args=(s, socket.IPV6_TCLASS,
                          random.randint(0, 255)))
                t2 = threading.Thread(
                    target=set_opt_thread,
                    args=(s, socket.IPV6_UNICAST_HOPS,
                          random.randint(0, 255)))

                t1.start()
                t2.start()
                try:
                    barrier.wait()
                except threading.BrokenBarrierError:
                    pass

                t1.join(timeout=2)
                t2.join(timeout=2)
                s.close()
                self.monitor.stats.socket_races_run += 1
            except Exception:
                pass
            count += 1
            if not self._running:
                return count
        self.monitor.log_test(cat, "setsockopt_race_100", "", "done")

        # 11.3 Bind + connect + close race
        print("    [11.3] Bind/connect/close race (100 iterations)")
        for _ in range(100):
            try:
                s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                s.setsockopt(socket.SOL_SOCKET, SO_RECV_ANYIF, 1)
                s.setblocking(False)

                def bind_thread(sock):
                    try:
                        sock.bind(("", random.randint(10000, 65535),
                                   0, self.scope_id))
                    except Exception:
                        pass

                def connect_thread(sock):
                    try:
                        sock.connect_ex(
                            (self.target_ip, 8770, 0, self.scope_id))
                    except Exception:
                        pass

                t1 = threading.Thread(target=bind_thread, args=(s,))
                t2 = threading.Thread(target=connect_thread, args=(s,))
                t1.start()
                t2.start()
                # Race: close while operations in progress
                time.sleep(random.uniform(0, 0.0005))
                try:
                    s.close()
                except Exception:
                    pass
                t1.join(timeout=1)
                t2.join(timeout=1)
                self.monitor.stats.socket_races_run += 1
            except Exception:
                pass
            count += 1
            if not self._running:
                return count
        self.monitor.log_test(cat, "bind_connect_close_race", "", "done")

        # 11.4 Multicast join/leave race
        print("    [11.4] Multicast join/leave race (50 iterations)")
        for _ in range(50):
            try:
                s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                s.setsockopt(socket.SOL_SOCKET, SO_RECV_ANYIF, 1)
                group_addr = socket.inet_pton(
                    socket.AF_INET6,
                    f"ff02::{random.randint(1, 0xFFFF):x}")
                mreq = group_addr + struct.pack("!I", self.scope_id)

                def join_leave_loop(sock, req, n):
                    for _ in range(n):
                        try:
                            sock.setsockopt(
                                socket.IPPROTO_IPV6,
                                socket.IPV6_JOIN_GROUP, req)
                        except Exception:
                            pass
                        try:
                            sock.setsockopt(
                                socket.IPPROTO_IPV6,
                                socket.IPV6_LEAVE_GROUP, req)
                        except Exception:
                            pass

                threads = [
                    threading.Thread(
                        target=join_leave_loop,
                        args=(s, mreq, 20))
                    for _ in range(3)
                ]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=3)
                s.close()
            except Exception:
                pass
            count += 1
        self.monitor.log_test(cat, "mcast_race_50", "", "done")

        return count

    # ═════════════════════════════════════════════════════════════════════
    #  NEW Category 12: Skywalk / Flow Label Attacks
    #  Target: Skywalk flowswitch, flow classification, nexus channels
    # ═════════════════════════════════════════════════════════════════════

    def fuzz_skywalk_flow(self) -> int:
        """Fuzz Skywalk flow classification and flowswitch code.

        macOS 26 (Tahoe) uses Skywalk as its networking stack. The
        flowswitch uses the IPv6 flow label (20 bits) + addresses +
        ports for flow identification and packet steering.

        Attack goals:
          - Flow label collisions → hash table corruption
          - Rapid flow creation/destruction → UAF in flow entries
          - Flow label boundary values → integer bugs
          - Combined with fragmentation → fragment-to-flow confusion
        """
        count = 0
        cat = "skywalk_flow"
        icmp = self._make_echo()

        # 12.1 Flow label boundary values
        print("    [12.1] Flow label boundary values")
        flow_labels = [
            0, 1, 2, 0x7FF, 0x800, 0xFFF, 0x1000,
            0x7FFF, 0x8000, 0xFFFE, 0xFFFF,
            0x10000, 0x7FFFF, 0x80000, 0xFFFFF,  # 20-bit max
        ]
        for fl in flow_labels:
            result = self._send_icmpv6(icmp, flow_label=fl & 0xFFFFF)
            self.monitor.log_test(
                cat, f"flowlabel_{fl:#x}", "", result)
            count += 1

        # 12.2 Rapid flow label changes (flow table stress)
        print("    [12.2] Rapid flow label changes (1000)")
        for _ in range(1000):
            fl = random.randint(0, 0xFFFFF)
            self._send_icmpv6(icmp, flow_label=fl)
            count += 1
            if not self._running:
                return count
        self.monitor.log_test(cat, "flow_rapid_1000", "", "done")

        # 12.3 Same flow label, different packet types
        print("    [12.3] Same flow label, different protocols")
        fixed_fl = 0xABCDE
        for proto in [IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP, 255]:
            try:
                self._send_raw(proto, os.urandom(32))
            except Exception:
                pass
            count += 1
        #  Also with extension headers
        for _ in range(20):
            try:
                hbh = build_hbh_options(
                    [(random.randint(2, 255),
                      os.urandom(random.randint(0, 16)))])
                self._send_icmpv6(
                    icmp, hbh=hbh, flow_label=fixed_fl)
            except Exception:
                pass
            count += 1
        self.monitor.log_test(cat, "same_fl_diff_proto", "", "done")

        # 12.4 Flow label + fragmentation (fragment-to-flow mapping)
        print("    [12.4] Flow label + fragmentation stress")
        for fl in [0, 1, 0xFFFFF]:
            for size in [2000, 5000, 10000]:
                icmp_data = struct.pack(
                    "!BBHHH", ICMPV6_ECHO_REQUEST, 0, 0,
                    0xF100, self._next_seq()) + os.urandom(size)
                result = self._send_icmpv6(
                    icmp_data, flow_label=fl)
                self.monitor.log_test(
                    cat, f"frag_fl{fl:#x}_sz{size}", "", result)
                count += 1

        # 12.5 Traffic class sweep (DSCP + ECN)
        print("    [12.5] Traffic class sweep (DSCP/ECN)")
        for tc in range(0, 256, 4):
            result = self._send_icmpv6(icmp, tclass=tc)
            count += 1
        # ECN bits specifically
        for ecn in [0, 1, 2, 3]:
            for dscp in [0, 8, 16, 24, 32, 40, 46, 48, 56]:
                tc = (dscp << 2) | ecn
                result = self._send_icmpv6(icmp, tclass=tc)
                count += 1
        self.monitor.log_test(cat, "tclass_sweep", "", f"sent {count}")

        return count

    # ═════════════════════════════════════════════════════════════════════
    #  NEW Category 13: Neighbor Cache Poisoning Stress
    #  Target: nd6_cache, nd6_lookup, nd6_update in XNU
    # ═════════════════════════════════════════════════════════════════════

    def fuzz_nd_cache_stress(self) -> int:
        """Stress the kernel's Neighbor Discovery cache.

        The ND cache (nd6 neighbor cache) maps IPv6 addresses to link-layer
        addresses. Rapidly creating/updating/invalidating entries can expose
        race conditions and memory management bugs.

        Attack vectors:
          - Rapid NS/NA for many different addresses → cache table overflow
          - Conflicting NA for same address → cache entry confusion
          - NA with different MACs → state machine stress
          - Unsolicited NA storm → gratuitous update processing
        """
        count = 0
        cat = "nd_cache"

        # 13.1 Unsolicited NA storm (different addresses)
        print("    [13.1] Unsolicited NA storm (200 unique addresses)")
        for i in range(200):
            if not self._running:
                return count
            fake_addr = socket.inet_pton(
                socket.AF_INET6,
                f"fe80::{random.randint(1, 0xFFFF):x}:"
                f"{random.randint(1, 0xFFFF):x}")
            na_body = struct.pack("!I", 0x60000000) + fake_addr  # R+S flags
            tlla = struct.pack("BB", 2, 1) + os.urandom(6)
            msg = build_icmpv6(
                ICMPV6_NEIGHBOR_ADVERT, 0,
                na_body + tlla, fake_addr, self.target_bytes)
            self._send_icmpv6(msg)
            count += 1
        self.monitor.log_test(cat, "na_storm_200", "", "done")

        # 13.2 Conflicting NA for same address (MAC flapping)
        print("    [13.2] MAC flapping for single address")
        conflict_addr = socket.inet_pton(
            socket.AF_INET6, "fe80::dead:beef:cafe:1337")
        for _ in range(100):
            na_body = struct.pack("!I", 0xE0000000) + conflict_addr
            tlla = struct.pack("BB", 2, 1) + os.urandom(6)  # Random MAC
            msg = build_icmpv6(
                ICMPV6_NEIGHBOR_ADVERT, 0,
                na_body + tlla, conflict_addr, self.target_bytes)
            self._send_icmpv6(msg)
            count += 1
        self.monitor.log_test(cat, "mac_flap_100", "", "done")

        # 13.3 NS flood to trigger ND resolution for many addresses
        print("    [13.3] NS flood (trigger ND resolution)")
        for i in range(200):
            target_addr = socket.inet_pton(
                socket.AF_INET6,
                f"fe80::abcd:{random.randint(1, 0xFFFF):x}")
            ns_body = b"\x00\x00\x00\x00" + target_addr
            slla = struct.pack("BB", 1, 1) + self._local_mac
            msg = build_icmpv6(
                ICMPV6_NEIGHBOR_SOLICIT, 0,
                ns_body + slla, self.source_bytes, target_addr)
            self._send_icmpv6(msg)
            count += 1
            if not self._running:
                return count
        self.monitor.log_test(cat, "ns_flood_200", "", "done")

        # 13.4 Router Advertisement flood (ND routing table stress)
        print("    [13.4] RA flood with many prefixes")
        for i in range(50):
            ra_body = struct.pack(
                "!BBHII", 64, 0xC0,
                random.randint(1, 9000), 0, 0)
            # Different prefix each time
            prefix = socket.inet_pton(
                socket.AF_INET6,
                f"fd{random.randint(0, 255):02x}::"
                f"{random.randint(1, 0xFFFF):x}")
            prefix_info = struct.pack(
                "!BBBBII II 16s",
                3, 4, 64, 0xC0,
                random.randint(1, 0xFFFFFFFF),
                random.randint(1, 0xFFFFFFFF),
                0, 0, prefix)
            msg = build_icmpv6(
                ICMPV6_ROUTER_ADVERT, 0,
                ra_body + prefix_info,
                self.source_bytes, self.multicast_bytes)
            self._send_icmpv6(msg, dst="ff02::1")
            count += 1
        self.monitor.log_test(cat, "ra_prefix_flood_50", "", "done")

        # 13.5 RA with zero/max lifetime (rapid add/remove)
        print("    [13.5] RA rapid add/remove (lifetime 0/max)")
        for lifetime in [0, 1, 0xFFFF]:
            ra_body = struct.pack(
                "!BBHII", 64, 0xC0, lifetime, 0, 0)
            prefix_info = struct.pack(
                "!BBBBII II 16s",
                3, 4, 64, 0xC0,
                lifetime, lifetime, 0, 0,
                socket.inet_pton(socket.AF_INET6, "fd42::1"))
            msg = build_icmpv6(
                ICMPV6_ROUTER_ADVERT, 0,
                ra_body + prefix_info,
                self.source_bytes, self.multicast_bytes)
            for _ in range(20):
                self._send_icmpv6(msg, dst="ff02::1")
                count += 1
        self.monitor.log_test(cat, "ra_lifetime_stress", "", "done")

        return count

    # ═════════════════════════════════════════════════════════════════════
    #  NEW Category 15: Routing Header Fuzzing
    #  Target: ip6_rthdr0(), ip6_forward(), Segment Routing
    # ═════════════════════════════════════════════════════════════════════

    def fuzz_routing_headers(self) -> int:
        """Fuzz IPv6 Routing Header handling via sendmsg IPV6_RTHDR cmsg.

        IPv6 Routing Headers have been a historic source of amplification
        and memory corruption bugs. While Type 0 is deprecated (RFC 5095),
        the kernel must still parse and reject it safely. Type 2 (MIPv6)
        and Type 3 (SRv6 SRH) are also targets.

        Attack vectors:
          - Type 0 with many segments (deprecated, should be rejected)
          - Type 2 with invalid home address
          - Type 3 SRH with invalid segment list
          - Segments Left > actual segments → buffer overread
          - Zero-length routing header
          - Routing header + other extension headers
          - Unknown routing header types (4-255)
        """
        count = 0
        cat = "routing_hdr"
        icmp = self._make_echo()

        # 15.1 Type 0 Routing Header (deprecated — kernel must reject safely)
        print("    [15.1] Type 0 Routing Header (deprecated)")
        for num_segs in [0, 1, 2, 3, 5, 10, 23]:
            segments = [os.urandom(16) for _ in range(num_segs)]
            for seg_left in [0, 1, num_segs, num_segs + 1, 255]:
                try:
                    rthdr = build_routing_header(
                        IPV6_RTHDR_TYPE_0, segments, seg_left)
                    result = self._send_icmpv6_with_rthdr(icmp, rthdr)
                    if "sent" in result:
                        self.monitor.log_interesting(
                            cat, f"type0_{num_segs}seg_sl{seg_left}",
                            "kernel accepted deprecated Type 0 RH")
                    self.monitor.log_test(
                        cat, f"type0_s{num_segs}_sl{seg_left}",
                        rthdr[:30].hex(), result)
                except Exception:
                    pass
                count += 1
                if not self._running:
                    return count

        # 15.2 Type 2 Routing Header (Mobile IPv6)
        print("    [15.2] Type 2 Routing Header (MIPv6)")
        for _ in range(30):
            home_addr = os.urandom(16)
            for seg_left in [0, 1, 2, 255]:
                try:
                    rthdr = build_routing_header(
                        IPV6_RTHDR_TYPE_2, [home_addr], seg_left)
                    result = self._send_icmpv6_with_rthdr(icmp, rthdr)
                    self.monitor.log_test(
                        cat, f"type2_sl{seg_left}",
                        rthdr[:30].hex(), result)
                except Exception:
                    pass
                count += 1

        # 15.3 Type 3 Segment Routing Header (SRv6)
        print("    [15.3] Type 3 SRH (Segment Routing)")
        for num_segs in [0, 1, 2, 3, 5, 10]:
            segments = [socket.inet_pton(
                socket.AF_INET6,
                f"fd{random.randint(0, 255):02x}::"
                f"{random.randint(1, 0xFFFF):x}")
                for _ in range(num_segs)]
            for seg_left in [0, num_segs, num_segs + 1, 255]:
                try:
                    rthdr = build_routing_header(
                        IPV6_RTHDR_TYPE_3, segments, seg_left)
                    result = self._send_icmpv6_with_rthdr(icmp, rthdr)
                    self.monitor.log_test(
                        cat, f"srh_s{num_segs}_sl{seg_left}",
                        rthdr[:30].hex(), result)
                except Exception:
                    pass
                count += 1
                if not self._running:
                    return count

        # 15.4 Unknown routing header types (4-255)
        print("    [15.4] Unknown routing header types")
        for rh_type in [4, 5, 10, 50, 100, 127, 128, 200, 253, 254, 255]:
            segments = [os.urandom(16) for _ in range(2)]
            try:
                rthdr = build_routing_header(rh_type, segments)
                result = self._send_icmpv6_with_rthdr(icmp, rthdr)
                if "sent" in result:
                    self.monitor.log_interesting(
                        cat, f"unknown_type{rh_type}",
                        f"kernel accepted unknown RH type {rh_type}")
                self.monitor.log_test(
                    cat, f"unknown_t{rh_type}", "", result)
            except Exception:
                pass
            count += 1

        # 15.5 Corrupted routing headers (raw bytes)
        print("    [15.5] Corrupted routing headers")
        for _ in range(50):
            # Build semi-valid then corrupt
            rthdr_len = random.choice([0, 4, 8, 16, 24, 40, 64, 128])
            rthdr = os.urandom(max(rthdr_len, 4))
            # Ensure minimum structure: next_hdr, hdr_ext_len, type, seg_left
            rthdr = bytearray(rthdr)
            if len(rthdr) >= 2:
                rthdr[1] = (len(rthdr) - 4) // 8 if len(rthdr) > 4 else 0
            try:
                result = self._send_icmpv6_with_rthdr(icmp, bytes(rthdr))
                self.monitor.log_test(
                    cat, f"corrupt_{len(rthdr)}B",
                    rthdr[:20].hex(), result)
            except Exception:
                pass
            count += 1

        # 15.6 Routing header + HBH options + extension headers
        print("    [15.6] Routing header + other extension headers")
        for _ in range(20):
            segments = [os.urandom(16)
                        for _ in range(random.randint(1, 3))]
            rh_type = random.choice([0, 2, 3, random.randint(4, 255)])
            try:
                rthdr = build_routing_header(rh_type, segments)
                hbh = build_hbh_options(
                    [(random.randint(2, 255),
                      os.urandom(random.randint(0, 16)))])
                result = self._send_icmpv6_with_rthdr(
                    icmp, rthdr, hbh=hbh)
                self.monitor.log_test(
                    cat, f"rthdr_hbh_t{rh_type}", "", result)
            except Exception:
                pass
            count += 1

        return count

    # ═════════════════════════════════════════════════════════════════════
    #  NEW Category 16: ioctl Fuzzing
    #  Target: if_ioctl, in6_control, dlil_ioctl
    # ═════════════════════════════════════════════════════════════════════

    def fuzz_ioctls(self) -> int:
        """Fuzz network interface ioctls on AWDL-bound sockets.

        Socket-level ioctls go through a different kernel path than
        setsockopt. On macOS, network ioctls hit:
          - if_ioctl() → driver ioctl handler
          - in6_control() → IPv6 address management
          - dlil_ioctl() → data link interface layer

        Attack vectors:
          - Interface flag manipulation (SIOCGIFFLAGS/SIOCSIFFLAGS)
          - MTU manipulation (SIOCSIFMTU with extreme values)
          - IPv6 address operations with malformed structures
          - Unknown ioctl commands → kernel error paths
        """
        count = 0
        cat = "ioctl"

        # 16.1 SIOCGIFFLAGS / SIOCSIFFLAGS on awdl0
        print("    [16.1] Interface flag ioctls")
        for ioctl_cmd in [SIOCGIFFLAGS, SIOCGIFMTU, SIOCGIFADDR,
                          SIOCGIFNETMASK, SIOCGIFINDEX, SIOCGIFMEDIA]:
            try:
                s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                ifreq = struct.pack("16sI", self.interface.encode(), 0)
                try:
                    result_buf = fcntl.ioctl(s, ioctl_cmd, ifreq)
                    self.monitor.log_test(
                        cat, f"get_{ioctl_cmd:#x}",
                        result_buf[:20].hex(), "OK")
                except OSError as e:
                    self.monitor.log_test(
                        cat, f"get_{ioctl_cmd:#x}", "",
                        f"err:{e.errno}")
                s.close()
            except Exception:
                pass
            count += 1

        # 16.2 SIOCSIFMTU with extreme values
        print("    [16.2] MTU manipulation")
        for mtu_val in [0, 1, 68, 576, 1280, 1500, 9000, 16384,
                        65535, 0x7FFFFFFF]:
            try:
                s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                ifreq = struct.pack("16sI", self.interface.encode(), mtu_val)
                try:
                    fcntl.ioctl(s, SIOCSIFMTU, ifreq)
                    self.monitor.log_interesting(
                        cat, f"setmtu_{mtu_val}",
                        f"MTU change to {mtu_val} accepted")
                    # Restore original MTU
                    ifreq_restore = struct.pack(
                        "16sI", self.interface.encode(), 1500)
                    fcntl.ioctl(s, SIOCSIFMTU, ifreq_restore)
                except OSError as e:
                    self.monitor.log_test(
                        cat, f"setmtu_{mtu_val}", "",
                        f"err:{e.errno}")
                s.close()
            except Exception:
                pass
            count += 1

        # 16.3 Unknown ioctl commands on various socket types
        print("    [16.3] Unknown ioctl commands")
        for sock_type in [socket.SOCK_STREAM, socket.SOCK_DGRAM,
                          socket.SOCK_RAW]:
            proto = IPPROTO_ICMPV6 if sock_type == socket.SOCK_RAW else 0
            try:
                s = socket.socket(socket.AF_INET6, sock_type, proto)
                s.setsockopt(socket.SOL_SOCKET, SO_RECV_ANYIF, 1)
                # Sweep ioctl space near known network ioctls
                for ioctl_base in [0x8020, 0x8040, 0xC020, 0xC040]:
                    for ioctl_sub in range(0x6900, 0x6980, 4):
                        ioctl_cmd = (ioctl_base << 16) | ioctl_sub
                        try:
                            data = struct.pack(
                                "16s16s", self.interface.encode(),
                                os.urandom(16))
                            fcntl.ioctl(s, ioctl_cmd, data)
                            self.monitor.log_interesting(
                                cat, f"ioctl_{ioctl_cmd:#x}",
                                f"accepted on {sock_type}")
                        except OSError:
                            pass
                        count += 1
                        if not self._running:
                            s.close()
                            return count
                s.close()
            except Exception:
                pass

        # 16.4 ioctl with various data sizes
        print("    [16.4] ioctls with various data buffer sizes")
        known_ioctls = [SIOCGIFFLAGS, SIOCGIFMTU, SIOCGIFADDR]
        for ioctl_cmd in known_ioctls:
            for buf_size in [0, 4, 16, 32, 64, 128, 256, 1024, 4096]:
                try:
                    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                    data = os.urandom(max(buf_size, 16))
                    # Put interface name in first 16 bytes
                    data = (self.interface.encode().ljust(16, b"\x00")
                            + data[16:])
                    try:
                        fcntl.ioctl(s, ioctl_cmd, data)
                    except OSError:
                        pass
                    s.close()
                except Exception:
                    pass
                count += 1

        # 16.5 BPF device ioctls (if BPF is available)
        print("    [16.5] BPF device ioctl fuzzing")
        if self.bpf is not None and self.bpf.bpf_fd is not None:
            bpf_ioctls = [
                (BIOCGBLEN, "GETLEN", 4, False),
                (BIOCGDLT, "GETDLT", 4, False),
                (BIOCSDLT, "SETDLT", 4, True),
                (BIOCIMMEDIATE, "IMMEDIATE", 4, True),
                (BIOCFLUSH, "FLUSH", 0, True),
                (BIOCPROMISC, "PROMISC", 0, True),
            ]
            for ioctl_cmd, name, data_len, is_set in bpf_ioctls:
                if is_set:
                    for val in [0, 1, -1, 0x7FFFFFFF, 0]:
                        try:
                            data = struct.pack("i", val) if data_len else b""
                            fcntl.ioctl(self.bpf.bpf_fd, ioctl_cmd, data)
                            self.monitor.log_test(
                                cat, f"bpf_{name}={val}", "", "OK")
                        except OSError as e:
                            self.monitor.log_test(
                                cat, f"bpf_{name}={val}", "",
                                f"err:{e.errno}")
                        count += 1
                else:
                    try:
                        data = b"\x00" * max(data_len, 4)
                        result = fcntl.ioctl(
                            self.bpf.bpf_fd, ioctl_cmd, data)
                        self.monitor.log_test(
                            cat, f"bpf_{name}", result.hex()[:20], "OK")
                    except OSError as e:
                        self.monitor.log_test(
                            cat, f"bpf_{name}", "", f"err:{e.errno}")
                    count += 1

            # 16.5b BPF buffer size manipulation
            print("    [16.5b] BPF buffer size manipulation")
            for buf_size in [1, 64, 4096, 32768, 65536, 0x100000,
                             0x7FFFFFFF]:
                try:
                    data = struct.pack("I", buf_size)
                    fcntl.ioctl(self.bpf.bpf_fd, BIOCSBLEN, data)
                    self.monitor.log_interesting(
                        cat, f"bpf_bufsize_{buf_size}",
                        f"BPF accepted buffer size {buf_size}")
                except OSError:
                    pass
                count += 1

        return count

    # ═════════════════════════════════════════════════════════════════════
    #  NEW Category 17: Socket Buffer & Binding Attacks
    #  Target: soreserve(), so_send/rcv, IPV6_BOUND_IF
    # ═════════════════════════════════════════════════════════════════════

    def fuzz_socket_buffers(self) -> int:
        """Fuzz socket buffer management and interface binding.

        Socket buffer sizes (SO_SNDBUF/SO_RCVBUF) affect kernel memory
        allocation in soreserve(). Extreme values, combined with rapid
        socket creation, can expose allocation failures and edge cases.

        IPV6_BOUND_IF forces packets through a specific interface index,
        which targets the interface lookup and binding code paths.

        Attack vectors:
          - Extreme SO_SNDBUF/SO_RCVBUF values
          - Rapid buffer resize while sending
          - IPV6_BOUND_IF with invalid/extreme interface indices
          - Connect/disconnect cycling on SOCK_DGRAM
          - SO_LINGER with zero timeout (RST generation)
        """
        count = 0
        cat = "sock_buf"

        # 17.1 SO_SNDBUF / SO_RCVBUF extremes
        print("    [17.1] Socket buffer size extremes")
        for buf_opt in [socket.SO_SNDBUF, socket.SO_RCVBUF]:
            opt_name = ("SNDBUF" if buf_opt == socket.SO_SNDBUF
                        else "RCVBUF")
            for buf_size in [0, 1, 256, 4096, 65536, 131072, 262144,
                             1048576, 4194304, 0x7FFFFFFF]:
                for sock_type in [socket.SOCK_STREAM, socket.SOCK_DGRAM,
                                  socket.SOCK_RAW]:
                    proto = (IPPROTO_ICMPV6
                             if sock_type == socket.SOCK_RAW else 0)
                    try:
                        s = socket.socket(socket.AF_INET6, sock_type, proto)
                        s.setsockopt(socket.SOL_SOCKET, SO_RECV_ANYIF, 1)
                        s.setsockopt(socket.SOL_SOCKET, buf_opt, buf_size)
                        actual = s.getsockopt(socket.SOL_SOCKET, buf_opt)
                        if actual != buf_size and buf_size > 0:
                            self.monitor.log_test(
                                cat,
                                f"{opt_name}_{buf_size}_{sock_type}",
                                "", f"clamped:{actual}")
                        s.close()
                    except OSError as e:
                        self.monitor.log_test(
                            cat,
                            f"{opt_name}_{buf_size}_{sock_type}",
                            "", f"err:{e.errno}")
                    count += 1
            if not self._running:
                return count

        # 17.2 Buffer resize while data pending
        print("    [17.2] Buffer resize while sending")
        for _ in range(50):
            try:
                s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                s.setsockopt(socket.SOL_SOCKET, SO_RECV_ANYIF, 1)
                s.setblocking(False)

                # Send some data first
                for _ in range(5):
                    try:
                        s.sendto(
                            os.urandom(1000),
                            (self.target_ip, 9999, 0, self.scope_id))
                    except Exception:
                        pass

                # Now resize buffers
                for new_size in [1, 256, 65536, 1]:
                    try:
                        s.setsockopt(
                            socket.SOL_SOCKET, socket.SO_SNDBUF, new_size)
                    except Exception:
                        pass

                s.close()
            except Exception:
                pass
            count += 1

        # 17.3 IPV6_BOUND_IF with various interface indices
        print("    [17.3] IPV6_BOUND_IF with various indices")
        for ifidx in [0, 1, self.scope_id, self.scope_id + 1,
                      999, 0xFFFF, 0x7FFFFFFF]:
            try:
                icmp = self._make_echo()
                result = self._send_bound(
                    icmp, bound_if=ifidx)
                self.monitor.log_test(
                    cat, f"bound_if_{ifidx}", "", result)
                if ("sent" in result and ifidx != self.scope_id
                        and ifidx != 0):
                    self.monitor.log_interesting(
                        cat, f"bound_if_{ifidx}",
                        f"sent on invalid ifindex {ifidx}")
            except Exception:
                pass
            count += 1

        # 17.4 SOCK_DGRAM connect/disconnect cycling
        print("    [17.4] UDP connect/disconnect cycling (200)")
        for _ in range(200):
            try:
                s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                s.setsockopt(socket.SOL_SOCKET, SO_RECV_ANYIF, 1)
                s.setblocking(False)

                # Connect to different addresses rapidly
                addrs = [
                    (self.target_ip, random.randint(1, 65535),
                     0, self.scope_id)
                    for _ in range(5)
                ]
                for addr in addrs:
                    try:
                        s.connect(addr)
                    except Exception:
                        pass
                    try:
                        s.send(os.urandom(100))
                    except Exception:
                        pass

                # "Disconnect" by connecting to unspecified
                try:
                    s.connect(("::0", 0, 0, 0))
                except Exception:
                    pass

                s.close()
            except Exception:
                pass
            count += 1
            if not self._running:
                return count
        self.monitor.log_test(cat, "udp_cycle_200", "", "done")

        # 17.5 SO_LINGER with zero timeout (force RST)
        print("    [17.5] SO_LINGER stress")
        for _ in range(100):
            try:
                s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                s.setsockopt(socket.SOL_SOCKET, SO_RECV_ANYIF, 1)
                s.setblocking(False)
                # Set linger with zero timeout → close sends RST
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                             struct.pack("ii", 1, 0))
                try:
                    s.connect_ex(
                        (self.target_ip, 8770, 0, self.scope_id))
                except Exception:
                    pass
                # Immediate close → should send RST
                s.close()
            except Exception:
                pass
            count += 1
        self.monitor.log_test(cat, "linger_rst_100", "", "done")

        return count

    # ═════════════════════════════════════════════════════════════════════
    #  NEW Category 18: NDRV Protocol Demux & L2 Attacks
    #  Target: dlil_attach_protocol, ndrv_output, ifnet_output
    # ═════════════════════════════════════════════════════════════════════

    def fuzz_ndrv_attacks(self) -> int:
        """Fuzz NDRV socket operations and protocol demux registration.

        AF_NDRV sockets provide raw access to network driver output.
        Protocol demux registration via NDRV_SETDMXSPEC targets the
        DLIL (Data Link Interface Layer) protocol attachment code.

        Attack vectors:
          - NDRV frame injection (different path from BPF)
          - Protocol demux registration with various ethertypes
          - Rapid NDRV socket creation/destruction
          - NDRV multicast address manipulation
          - Concurrent NDRV operations
        """
        count = 0
        cat = "ndrv"

        # 18.1 NDRV frame injection (if available)
        if self.ndrv is not None:
            print("    [18.1] NDRV frame injection")
            src_mac = self._local_mac
            bcast_mac = b"\xff\xff\xff\xff\xff\xff"

            # Various EtherTypes through NDRV path
            for ethtype in [ETHERTYPE_IPV6, ETHERTYPE_ARP, ETHERTYPE_AWDL,
                            0x0800, 0x8100, 0xDEAD, 0xFFFF]:
                payload = os.urandom(random.choice([0, 4, 20, 100, 500]))
                frame = build_ethernet_frame(
                    bcast_mac, src_mac, ethtype, payload)
                result = self._inject_ndrv(frame)
                self.monitor.log_test(
                    cat, f"ndrv_ethtype_{ethtype:#06x}", "", result)
                count += 1

            # NDRV frame storm
            print("    [18.1b] NDRV frame storm (200)")
            for _ in range(200):
                size = random.choice([64, 128, 512, 1024, 1500])
                frame = (bcast_mac + src_mac
                         + os.urandom(max(size - 12, 2)))
                self._inject_ndrv(frame)
                count += 1
                if not self._running:
                    return count
        else:
            print("    [18.1] NDRV disabled — skipping injection")

        # 18.2 NDRV protocol demux registration
        print("    [18.2] NDRV protocol demux registration")
        for ethtype in [0x0001, 0x0042, 0x0800, 0x86DD, 0x88B7,
                        0xAAAA, 0xDEAD, 0xFFFF]:
            try:
                ndrv = NDRVInjector(self.interface)
                if ndrv.open():
                    success = ndrv.set_demux_spec(ethtype)
                    if success:
                        self.monitor.log_interesting(
                            cat, f"demux_{ethtype:#06x}",
                            f"registered demux for {ethtype:#06x}")
                    self.monitor.log_test(
                        cat, f"demux_{ethtype:#06x}", "",
                        "registered" if success else "failed")
                    ndrv.close()
            except Exception:
                pass
            count += 1

        # 18.3 Rapid NDRV socket creation/destruction
        print("    [18.3] Rapid NDRV socket lifecycle (200)")
        for _ in range(200):
            try:
                s = socket.socket(AF_NDRV, socket.SOCK_RAW, 0)
                try:
                    s.bind((self.interface,))
                except Exception:
                    pass
                s.close()
            except Exception:
                pass
            count += 1
            if not self._running:
                return count
        self.monitor.log_test(cat, "ndrv_lifecycle_200", "", "done")

        # 18.4 NDRV with multicast address manipulation
        print("    [18.4] NDRV multicast address manipulation")
        for _ in range(30):
            try:
                s = socket.socket(AF_NDRV, socket.SOCK_RAW, 0)
                try:
                    s.bind((self.interface,))
                    # Try NDRV_ADDMULTICAST with various MAC addresses
                    mcast_mac = os.urandom(6)
                    # Set multicast bit
                    mcast_mac = bytes([mcast_mac[0] | 0x01]) + mcast_mac[1:]
                    try:
                        s.setsockopt(0, NDRV_ADDMULTICAST, mcast_mac)
                        self.monitor.log_interesting(
                            cat, f"ndrv_addmcast",
                            f"registered multicast {mcast_mac.hex()}")
                        # Remove it
                        try:
                            s.setsockopt(0, NDRV_DELMULTICAST, mcast_mac)
                        except Exception:
                            pass
                    except OSError:
                        pass
                except Exception:
                    pass
                s.close()
            except Exception:
                pass
            count += 1

        # 18.5 Concurrent NDRV operations (race conditions)
        print("    [18.5] Concurrent NDRV operations")
        for _ in range(30):
            try:
                sockets = []
                for _ in range(5):
                    try:
                        s = socket.socket(AF_NDRV, socket.SOCK_RAW, 0)
                        s.bind((self.interface,))
                        sockets.append(s)
                    except Exception:
                        pass

                def ndrv_send_loop(sock, n):
                    for _ in range(n):
                        try:
                            sock.send(os.urandom(64))
                        except Exception:
                            break

                threads = [
                    threading.Thread(target=ndrv_send_loop, args=(s, 20))
                    for s in sockets
                ]
                for t in threads:
                    t.start()
                # Race: close sockets while sends are in progress
                time.sleep(random.uniform(0, 0.001))
                for s in sockets:
                    try:
                        s.close()
                    except Exception:
                        pass
                for t in threads:
                    t.join(timeout=2)
            except Exception:
                pass
            count += 1
            if not self._running:
                return count
        self.monitor.log_test(cat, "ndrv_race_30", "", "done")

        return count

    # ═════════════════════════════════════════════════════════════════════
    #  Random Mutations (improved)
    # ═════════════════════════════════════════════════════════════════════

    def fuzz_random_mutations(self, count_target: int = 5000) -> int:
        """Generate random mutated packets for broad coverage."""
        cat = "random"
        sent = 0

        print(f"    [14] Random mutations ({count_target} packets)")

        variants = [
            "icmpv6_random", "icmpv6_hbh", "icmpv6_dstopts",
            "large_with_ext", "ndp_random", "mld_random",
            "raw_proto", "multi_ext", "combined_chaos",
            "flow_label_random", "tclass_random",
            "routing_hdr_random", "bound_if_random",
            "ioctl_random", "ndrv_random",
        ]
        if self.bpf is not None:
            variants.extend([
                "bpf_random_frame", "bpf_awdl_random",
                "bpf_corrupt_ipv6",
            ])
        if self.ndrv is not None:
            variants.append("ndrv_random_frame")

        for i in range(count_target):
            if not self._running:
                return sent

            variant = random.choice(variants)

            try:
                if variant == "icmpv6_random":
                    msg = build_icmpv6(
                        random.randint(0, 255),
                        random.randint(0, 255),
                        os.urandom(random.randint(0, 200)),
                        self.source_bytes, self.target_bytes)
                    self._send_icmpv6(msg)

                elif variant == "icmpv6_hbh":
                    msg = self._make_echo()
                    try:
                        hbh = build_hbh_options(
                            [(random.randint(2, 255),
                              os.urandom(random.randint(0, 50)))])
                        self._send_icmpv6(msg, hbh=hbh)
                    except Exception:
                        pass

                elif variant == "icmpv6_dstopts":
                    msg = self._make_echo()
                    try:
                        do = build_dstopts(
                            [(random.randint(2, 255),
                              os.urandom(random.randint(0, 50)))])
                        self._send_icmpv6(msg, dstopts=do)
                    except Exception:
                        pass

                elif variant == "large_with_ext":
                    size = random.choice([1500, 2000, 4000, 8000, 16000])
                    payload = struct.pack(
                        "!BBHHH", ICMPV6_ECHO_REQUEST, 0, 0,
                        0xBEEF, self._next_seq()) + os.urandom(size)
                    try:
                        hbh = build_hbh_options(
                            [(1, os.urandom(random.randint(0, 100)))])
                        self._send_icmpv6(payload, hbh=hbh)
                    except Exception:
                        self._send_icmpv6(payload)

                elif variant == "ndp_random":
                    ndp_type = random.choice([133, 134, 135, 136, 137])
                    body = os.urandom(random.randint(20, 100))
                    msg = build_icmpv6(
                        ndp_type, 0, body,
                        self.source_bytes, self.target_bytes)
                    self._send_icmpv6(msg)

                elif variant == "mld_random":
                    mld_type = random.choice([130, 131, 132, 143])
                    body = os.urandom(random.randint(20, 80))
                    msg = build_icmpv6(
                        mld_type, 0, body,
                        self.source_bytes, self.multicast_bytes)
                    self._send_icmpv6(msg, dst="ff02::1")

                elif variant == "raw_proto":
                    self._send_raw(
                        random.randint(0, 255),
                        os.urandom(random.randint(1, 200)))

                elif variant == "multi_ext":
                    msg = self._make_echo()
                    try:
                        hbh = build_hbh_options([
                            (random.randint(2, 255),
                             os.urandom(random.randint(0, 20)))
                            for _ in range(random.randint(1, 5))
                        ])
                        do = build_dstopts([
                            (random.randint(2, 255),
                             os.urandom(random.randint(0, 20)))
                            for _ in range(random.randint(1, 5))
                        ])
                        self._send_icmpv6(
                            msg, hbh=hbh, dstopts=do,
                            tclass=random.randint(0, 255))
                    except Exception:
                        pass

                elif variant == "combined_chaos":
                    size = random.choice([100, 1000, 5000])
                    icmp_type = random.choice(
                        [128, 133, 134, 135, 136,
                         random.randint(0, 255)])
                    body = os.urandom(size)
                    msg = build_icmpv6(
                        icmp_type, random.randint(0, 255), body,
                        self.source_bytes, self.target_bytes)
                    try:
                        hbh = build_hbh_options(
                            [(random.randint(2, 255),
                              os.urandom(random.randint(0, 50)))])
                        self._send_icmpv6(
                            msg, hbh=hbh,
                            tclass=random.randint(0, 255),
                            flow_label=random.randint(0, 0xFFFFF),
                            use_min_mtu=random.random() < 0.3)
                    except Exception:
                        self._send_icmpv6(msg)

                elif variant == "flow_label_random":
                    msg = self._make_echo()
                    self._send_icmpv6(
                        msg, flow_label=random.randint(0, 0xFFFFF))

                elif variant == "tclass_random":
                    msg = self._make_echo()
                    self._send_icmpv6(
                        msg, tclass=random.randint(0, 255))

                elif variant == "bpf_random_frame":
                    size = random.choice([64, 128, 256, 512, 1024, 1500])
                    frame = (b"\xff\xff\xff\xff\xff\xff"
                             + self._local_mac
                             + os.urandom(max(size - 12, 2)))
                    self._inject_bpf(frame)

                elif variant == "bpf_awdl_random":
                    num_tlvs = random.randint(1, 5)
                    tlvs = b""
                    for _ in range(num_tlvs):
                        t = random.randint(0, 255)
                        d = os.urandom(random.randint(0, 64))
                        tlvs += build_awdl_tlv(t, d)
                    frame = build_awdl_action_frame(
                        random.randint(0, 255), tlvs)
                    self._inject_bpf(frame)

                elif variant == "bpf_corrupt_ipv6":
                    data = bytearray(os.urandom(
                        random.randint(40, 200)))
                    # Set version to 6
                    data[0] = (data[0] & 0x0F) | 0x60
                    frame = build_ethernet_frame(
                        b"\xff\xff\xff\xff\xff\xff",
                        self._local_mac,
                        ETHERTYPE_IPV6, bytes(data))
                    self._inject_bpf(frame)

                elif variant == "ndrv_random_frame":
                    size = random.choice([64, 128, 256, 512, 1024, 1500])
                    frame = (b"\xff\xff\xff\xff\xff\xff"
                             + self._local_mac
                             + os.urandom(max(size - 12, 2)))
                    self._inject_ndrv(frame)

                elif variant == "routing_hdr_random":
                    icmp = self._make_echo()
                    num_segs = random.randint(0, 5)
                    segments = [os.urandom(16) for _ in range(num_segs)]
                    rh_type = random.choice([0, 2, 3,
                                             random.randint(4, 255)])
                    try:
                        rthdr = build_routing_header(
                            rh_type, segments,
                            random.randint(0, 255))
                        self._send_icmpv6_with_rthdr(icmp, rthdr)
                    except Exception:
                        pass

                elif variant == "bound_if_random":
                    icmp = self._make_echo()
                    ifidx = random.choice(
                        [0, self.scope_id,
                         random.randint(1, 999)])
                    self._send_bound(icmp, bound_if=ifidx)

                elif variant == "ioctl_random":
                    try:
                        s = socket.socket(
                            socket.AF_INET6, socket.SOCK_DGRAM)
                        ioctl_cmd = random.choice([
                            SIOCGIFFLAGS, SIOCGIFMTU,
                            SIOCGIFADDR, SIOCGIFMEDIA])
                        data = struct.pack(
                            "16sI", self.interface.encode(),
                            random.randint(0, 0xFFFFFFFF))
                        try:
                            fcntl.ioctl(s, ioctl_cmd, data)
                        except OSError:
                            pass
                        s.close()
                    except Exception:
                        pass

                elif variant == "ndrv_random":
                    try:
                        s = socket.socket(AF_NDRV, socket.SOCK_RAW, 0)
                        try:
                            s.bind((self.interface,))
                            s.send(os.urandom(
                                random.randint(14, 200)))
                        except Exception:
                            pass
                        s.close()
                    except Exception:
                        pass

                sent += 1

                if i % 500 == 0 and i > 0:
                    if not self.monitor.check_system_health():
                        print("[!] System health check failed")
                        return sent

            except Exception:
                sent += 1

        self.monitor.log_test(
            cat, f"random_batch_{count_target}", "", f"sent {sent}")
        return sent

    # ═════════════════════════════════════════════════════════════════════
    #  Campaign Runner
    # ═════════════════════════════════════════════════════════════════════

    def run(self, duration: int = 3600, cycles: int = 0):
        """Run the full kernel fuzzing campaign."""
        print(f"""
======================================================================
  AWDL Kernel Fuzzer v3.0 — Enhanced
  Target:    {self.target_ip}
  Interface: {self.interface} (scope {self.scope_id})
  Output:    {self.output_dir}
  Duration:  {duration}s
  BPF:       {"enabled" if self._use_bpf else "disabled"}
  NDRV:      {"enabled" if self._use_ndrv else "disabled"}
  Categories: 18 attack surfaces
======================================================================
""")

        # Initialize BPF
        if self._use_bpf:
            self.bpf = BPFInjector(self.interface)
            if self.bpf.open():
                print(f"  [+] BPF opened on {self.interface} "
                      f"(DLT={self.bpf.dlt})")
            else:
                print(f"  [-] BPF unavailable — L2 fuzzing via BPF disabled")
                self.bpf = None

        # Initialize NDRV
        if self._use_ndrv:
            self.ndrv = NDRVInjector(self.interface)
            if self.ndrv.open():
                print(f"  [+] NDRV opened on {self.interface}")
            else:
                print(f"  [-] NDRV unavailable — NDRV injection disabled")
                self.ndrv = None

        cycle = 0
        start = time.time()

        try:
            while self._running:
                elapsed = time.time() - start
                if duration > 0 and elapsed >= duration:
                    print(f"\n[*] Duration limit reached ({duration}s)")
                    break
                if cycles > 0 and cycle >= cycles:
                    print(f"\n[*] Cycle limit reached ({cycles})")
                    break

                cycle += 1
                s = self.monitor.stats
                print(f"\n{'=' * 70}")
                print(
                    f"  Cycle {cycle} | {elapsed:.0f}s | "
                    f"{s.total_packets} pkts | "
                    f"{s.total_tests} tests | "
                    f"{len(s.interesting_results)} interesting | "
                    f"{s.bpf_frames_injected} bpf")
                print(f"{'=' * 70}")

                categories = [
                    ("Extension Headers",
                     self.fuzz_extension_headers),
                    ("Fragmentation",
                     self.fuzz_fragmentation),
                    ("ICMPv6/NDP",
                     self.fuzz_icmpv6_ndp),
                    ("Socket Options",
                     self.fuzz_socket_options),
                    ("TCP/UDP",
                     self.fuzz_tcp_awdl),
                    ("Raw Protocols",
                     self.fuzz_raw_protocols),
                    ("Multicast",
                     self.fuzz_multicast),
                    ("BPF L2 Fuzzing",
                     self.fuzz_bpf_frames),
                    ("AWDL TLV Parsing",
                     self.fuzz_awdl_action_frames),
                    ("sendmsg cmsg",
                     self.fuzz_sendmsg_cmsg),
                    ("Socket Races",
                     self.fuzz_socket_races),
                    ("Skywalk/Flow Label",
                     self.fuzz_skywalk_flow),
                    ("ND Cache Stress",
                     self.fuzz_nd_cache_stress),
                    ("Routing Headers",
                     self.fuzz_routing_headers),
                    ("ioctl Fuzzing",
                     self.fuzz_ioctls),
                    ("Socket Buffers",
                     self.fuzz_socket_buffers),
                    ("NDRV Attacks",
                     self.fuzz_ndrv_attacks),
                    ("Random Mutations",
                     lambda: self.fuzz_random_mutations(5000)),
                ]

                for name, func in categories:
                    if not self._running:
                        break
                    print(f"\n  [{name}]")
                    try:
                        n = func()
                        print(f"    -> {n} tests")
                    except Exception as e:
                        print(f"    -> ERROR: {e}")
                        traceback.print_exc()
                        self.monitor.stats.errors += 1

                    # Check kernel logs for suspicious entries after each category
                    self.monitor._check_kernel_logs()

                # End-of-cycle health check (with auto-recovery)
                if not self.monitor.check_system_health():
                    print("[!] SYSTEM UNSTABLE — unrecoverable")
                    self._running = False
                    break

                elapsed = time.time() - start
                pps = s.total_packets / max(elapsed, 1)
                print(
                    f"\n  {pps:.1f} pkt/s | "
                    f"{s.total_packets} pkts | "
                    f"{s.total_tests} tests | "
                    f"{s.bpf_frames_injected} bpf | "
                    f"{s.socket_races_run} races | "
                    f"{len(s.interesting_results)} interesting")

                self.monitor.save_state()
                gc.collect()

        except KeyboardInterrupt:
            print("\n[*] Interrupted")
        except Exception as e:
            print(f"\n[!] FATAL: {e}")
            traceback.print_exc()
        finally:
            if self.bpf:
                self.bpf.close()
            if self.ndrv:
                self.ndrv.close()
            self.monitor.save_state()
            self._print_summary()

    def _print_summary(self):
        elapsed = time.time() - self.monitor.stats.start_time
        s = self.monitor.stats

        print(f"""
======================================================================
  KERNEL FUZZING COMPLETE
  Duration:      {elapsed:.1f}s
  Packets:       {s.total_packets}
  Tests:         {s.total_tests}
  BPF Frames:    {s.bpf_frames_injected}
  Socket Races:  {s.socket_races_run}
  cmsg Tests:    {s.cmsg_tests}
  Errors:        {s.errors}
  Panics:        {s.panics_detected}
  Interesting:   {len(s.interesting_results)}
======================================================================
""")
        print("  Tests by category:")
        for cat_name, cnt in sorted(s.by_category.items(),
                                    key=lambda x: -x[1]):
            print(f"    {cat_name:<30}: {cnt}")

        if s.interesting_results:
            print(f"\n  {len(s.interesting_results)} interesting results:")
            for entry in s.interesting_results[:30]:
                print(
                    f"    [{entry['category']}] {entry['name']}: "
                    f"{entry['detail']}")
            if len(s.interesting_results) > 30:
                print(
                    f"    ... and {len(s.interesting_results) - 30} more")

        print(f"\n  Output: {self.output_dir}/")

        # Check for kernel state changes
        changes = self.monitor.detect_sysctl_changes()
        if changes:
            print("\n  [!] Kernel state CHANGED:")
            for line in changes:
                print(f"    {line}")


# ═══════════════════════════════════════════════════════════════════════════════
#  airfuzz Integration: KernelExecutor
#  Used when running:  sudo python3 -m airfuzz fuzz --mode kernel
# ═══════════════════════════════════════════════════════════════════════════════

class KernelExecutor:
    """Executor wrapper for integration with airfuzz module.

    Unlike protocol-level executors that fuzz sharingd, this targets
    the macOS XNU kernel directly through raw sockets, BPF, and NDRV.
    """

    def __init__(self, target: str = None, port: int = 0,
                 interface: str = "awdl0", timeout: float = 10,
                 use_bpf: bool = True, use_ndrv: bool = True,
                 duration: int = 3600,
                 cycles: int = 0, output_dir: str = None):
        self.target_ip = target
        self.interface = interface
        self.timeout = timeout
        self.use_bpf = use_bpf
        self.use_ndrv = use_ndrv
        self.duration = duration
        self.cycles = cycles
        self.output_dir = output_dir or "./kernel_fuzz_output"
        self.fuzzer: Optional[AWDLKernelFuzzer] = None

    def setup(self) -> dict:
        """Initialize the kernel fuzzer."""
        import subprocess

        scope_id = socket.if_nametoindex(self.interface)

        if not self.target_ip:
            r = subprocess.run(
                ["ifconfig", self.interface],
                capture_output=True, text=True)
            for line in r.stdout.split("\n"):
                if "inet6 fe80::" in line:
                    self.target_ip = (
                        line.strip().split()[1].split("%")[0])
                    break
            else:
                raise RuntimeError(
                    f"Cannot find link-local address on {self.interface}")

        self.fuzzer = AWDLKernelFuzzer(
            target_ip=self.target_ip,
            scope_id=scope_id,
            output_dir=self.output_dir,
            use_bpf=self.use_bpf,
            use_ndrv=self.use_ndrv,
            interface=self.interface,
        )

        return {
            "target": self.target_ip,
            "interface": self.interface,
            "scope_id": scope_id,
            "bpf": self.use_bpf,
            "ndrv": self.use_ndrv,
            "mode": "kernel",
        }

    def run(self):
        """Run the kernel fuzzer standalone."""
        if self.fuzzer is None:
            self.setup()
        self.fuzzer.run(
            duration=self.duration,
            cycles=self.cycles,
        )


# ═══════════════════════════════════════════════════════════════════════════════
#  Standalone Entry Point
# ═══════════════════════════════════════════════════════════════════════════════

def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="AWDL Kernel Fuzzer v3.0 — "
                    "Comprehensive kernel network stack fuzzer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Attack surfaces covered (18 categories):
  L2:      BPF frame injection, NDRV injection, AWDL Action Frame TLV
  L3:      IPv6 ext headers, fragmentation, flow label, routing headers
  L3:      ICMPv6/NDP, neighbor cache stress, MLD
  L4:      TCP/UDP on AWDL, raw protocol numbers
  Syscall: socket options, sendmsg cmsg, socket races, ioctls
  Kernel:  socket buffers, NDRV demux, BPF device ioctls

Examples:
  sudo python3 -m airfuzz fuzz --mode kernel --output kernel_out
  sudo python3 awdl_kernel_fuzz_v3.py --duration 7200
  sudo python3 awdl_kernel_fuzz_v3.py --no-bpf --no-ndrv --cycles 1
        """,
    )
    parser.add_argument(
        "--target", "-t", default="self",
        help="Target IPv6 (default: own awdl0 link-local)")
    parser.add_argument(
        "--duration", "-d", type=int, default=3600,
        help="Max duration in seconds (default: 3600)")
    parser.add_argument(
        "--cycles", "-c", type=int, default=0,
        help="Max fuzzing cycles (0=unlimited)")
    parser.add_argument(
        "--output", "-o", default="awdl_kernel_fuzz_output",
        help="Output directory")
    parser.add_argument(
        "--interface", "-i", default="awdl0",
        help="Network interface (default: awdl0)")
    parser.add_argument(
        "--no-bpf", action="store_true", default=False,
        help="Disable BPF frame injection (L3+ only)")
    parser.add_argument(
        "--no-ndrv", action="store_true", default=False,
        help="Disable NDRV socket injection")

    args = parser.parse_args()

    if os.geteuid() != 0:
        print("[!] Requires root. Run with sudo.")
        sys.exit(1)

    scope_id = socket.if_nametoindex(args.interface)

    if args.target == "self":
        result = subprocess.run(
            ["ifconfig", args.interface],
            capture_output=True, text=True)
        for line in result.stdout.split("\n"):
            if "inet6 fe80::" in line:
                args.target = line.strip().split()[1].split("%")[0]
                break
        else:
            print(f"[!] Could not determine {args.interface} "
                  "link-local address")
            sys.exit(1)

    print(f"[*] Target: {args.target}")
    print(f"[*] Scope ID: {scope_id} ({args.interface})")
    print(f"[*] BPF:  {'disabled' if args.no_bpf else 'enabled'}")
    print(f"[*] NDRV: {'disabled' if args.no_ndrv else 'enabled'}")
    print(f"[*] Output: {args.output}")

    fuzzer = AWDLKernelFuzzer(
        args.target, scope_id, args.output,
        use_bpf=not args.no_bpf,
        use_ndrv=not args.no_ndrv,
        interface=args.interface,
    )
    fuzzer.run(duration=args.duration, cycles=args.cycles)


if __name__ == "__main__":
    main()
