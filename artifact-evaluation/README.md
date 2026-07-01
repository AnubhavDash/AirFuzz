# Artifact Evaluation — Protocol Prying

**Paper**: *Protocol Prying: Systematic Vulnerability Research in the Apple AirDrop and Android Quick Share Proximity Transfer Protocols*  
**Venue**: WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)  
**Artifact version**: 1.0 (2026-05-01)

---

## Overview

This artifact package contains the full research materials for the paper, including:

- **AirFuzz** — the coverage-guided proximity-protocol fuzzer we built
- **Six vulnerability reproducers** (V1–V6) with crash logs and disclosure reports  
- **Frida instrumentation scripts** used for dynamic analysis and reverse engineering
- **Seed corpus** produced by 21 fuzzing campaigns
- **Protocol documentation** reverse-engineered from `sharingd` and Quick Share
- **Experiment scripts** for reproducing crash evidence and impact measurements

The artifact supports the following WOOT'26 Artifact Evaluation badges:
- **Artifacts Available** — All code and data are present in this package
- **Artifacts Functional** — Reproducers for V1, V2, V3 are runnable against a live macOS target
- **Results Reproduced** — Crash logs in `vulnerabilities/*/crash-logs/` are the exact logs cited in the paper

---

## Directory Structure

```
artifact-evaluation/
├── README.md                       ← This file
├── CLAIMS.md                       ← Per-claim verification guide
├── requirements.txt                ← Python dependencies
│
├── vulnerabilities/                ← One directory per vulnerability
│   ├── V1-airdrop-fatal-assertion/ ← §4.1 — Swift fatalError DoS (CWE-617)
│   ├── V2-airdrop-xml-plist-recursion/ ← §4.2 — Unbounded recursion (CWE-674)
│   ├── V3-airdrop-http-smuggling/  ← §4.3 — HTTP parser NULL deref (CWE-476)
│   ├── V4-quickshare-auth-bypass/  ← §5.1 — Pre-auth frame dispatch (CWE-287)
│   ├── V5-quickshare-enc-bypass/   ← §5.2 — Missing encryption (CWE-311)
│   └── V6-quickshare-use-after-free/ ← §5.3 — Concurrency UAF (CWE-416)
│
├── airfuzz/                        ← AirFuzz fuzzer (§3 — Fuzzing Methodology)
│   ├── main.py                     ← Main fuzzer entry point
│   ├── targets/                    ← Target harnesses
│   ├── mutators/                   ← Protocol-aware mutators
│   └── README.md                   ← AirFuzz usage guide
│
├── frida-scripts/                  ← Dynamic instrumentation (§3.1)
│   ├── frida_auto_accept.js        ← Auto-accept daemon (JS)
│   ├── frida_auto_accept_daemon.py ← Auto-accept daemon (Python)
│   ├── airdrop-tracing/            ← Protocol tracing scripts
│   ├── coverage/                   ← Coverage collection scripts
│   ├── RECEIVE_FUNCTION_ANALYSIS.md
│   └── SEND_FUNCTION_ANALYSIS.md
│
├── corpus/
│   └── seed-corpus/                ← 463 seed inputs (463 × ~6 KB)
│
├── protocol-docs/                  ← Reverse-engineered protocol specs
│   ├── AIRDROP_PROTOCOL.md         ← AirDrop 7-layer stack documentation
│   └── RESEARCH_DOCUMENT.md        ← Full protocol reverse engineering notes
│
├── experiments/                    ← Standalone experiment scripts
│   ├── fuzz_archive_parser.py      ← Main archive parser fuzzer
│   ├── analyze_corpus.py           ← Corpus analysis utility
│   ├── concurrent_replay.py        ← Parallel crash replay
│   └── analyze_crash.py            ← Crash analysis utility
│
└── paper/                          ← Paper source
    ├── airdrop-reverse.tex         ← Main LaTeX source
    ├── main.tex                    ← Alternate main file
    └── references.bib
```

---

## Prerequisites

### Hardware
- **Attacker machine**: macOS 13+ or Linux with Python 3.10+, AWDL capable (any Mac), or a machine reachable over the same network as the target
- **Victim machine** (for V1–V3 live reproduction): macOS 13–26.x with AirDrop available (`sharingd` running, port 8770 open)

### Software
```bash
pip install -r requirements.txt
```

Required system tools:
- `frida` + `frida-tools` (for Frida scripts and auto-accept daemon)
- Python 3.10+
- Swift toolchain (for V2 standalone Foundation reproducer only)

---

## Quick Start

### Reproducing V2 (Recommended — most impactful)

V2 is the easiest to reproduce and produces the most compelling evidence (consecutive crashes, persistent DoS, launchd throttle).

```bash
cd vulnerabilities/V2-airdrop-xml-plist-recursion

# Option A: Local mode (crashes sharingd on this machine)
python3 reproduce_crash_002.py --local --depth 200

# Option B: Remote mode over AWDL
python3 reproduce_crash_002.py --target fe80::TARGET_ADDR%awdl0 --depth 200

# Option C: Standalone Foundation proof (no network needed)
swiftc swift-standalone/foundation_crash_decoder.swift -o foundation_crash
./foundation_crash        # crashes with EXC_BAD_ACCESS (SIGBUS) at depth 200
```

After the crash, `sharingd` restarts automatically. After 4 consecutive crashes, launchd throttles it for ~60s — demonstrating persistent DoS.

### Running AirFuzz

```bash
cd airfuzz
pip install -r ../requirements.txt
python3 -m airfuzz --target fe80::TARGET_ADDR%awdl0 --duration 3600 --output /tmp/airfuzz_run
```

See `airfuzz/README.md` for full usage.

---

## Vulnerability Summary

| ID | Name | Signal | Target | CWE | CVSS | Paper Section |
|----|------|--------|--------|-----|------|---------------|
| V1 | AirDrop fatal assertion DoS | SIGTRAP | sharingd | 617 | 6.5 | §4.1 |
| V2 | AirDrop XML plist unbounded recursion | SIGBUS | Foundation/sharingd | 674 | 6.5 | §4.2 |
| V3 | AirDrop HTTP smuggling NULL deref | SIGSEGV | sharingd | 476 | 6.5 | §4.3 |
| V4 | Quick Share pre-auth frame dispatch | — | Samsung Quick Share | 287 | 7.5 | §5.1 |
| V5 | Quick Share missing encryption | — | Samsung Quick Share | 311 | 7.5 | §5.2 |
| V6 | Quick Share endpoint lifecycle UAF | — | Google Quick Share/Win | 416 | 8.1 | §5.3 |

---

## Crash Log Evidence

Pre-captured crash logs (`.ips` files from Apple Crash Reporter) are provided as evidence for each AirDrop vulnerability:

- **V1**: 5 crash logs (macOS 15.7.4 and macOS 26.3)
- **V2**: 8 crash logs (macOS 15.7.4 and macOS 26.3, ARM64e and x86_64, including 4 consecutive crashes showing launchd throttle)
- **V3**: 1 crash log (macOS 26.3)

These are the exact crash logs cited in the paper. They contain:
- Full stack traces (symbolicated where possible)
- `throttleTimeout` and `consecutiveCrashCount` fields (V2)
- AWDL `awdl0` interface in the crash metadata (confirming remote origin)

---

## Disclosure Status

| Bug | Vendor | Reported | Acknowledged | Status |
|-----|--------|----------|--------------|--------|
| V1 | Apple Product Security | 2026-02-20 | Yes | Patch in progress |
| V2 | Apple Product Security | 2026-02-20 | Yes (V2 follow-up) | Patch in progress |
| V3 | Apple Product Security | 2026-02-20 | Yes | Patch in progress |
| V4 | Samsung Mobile Security | 2026-02-25 | Pending | — |
| V5 | Samsung Mobile Security | 2026-02-25 | Pending | — |
| V6 | Google VRP | 2026-03-01 | Yes | Remediation in progress |

Full disclosure reports are in each `vulnerabilities/Vn-*/` directory.

---

## Ethical Considerations

All testing was performed on devices owned by the authors in an isolated network environment with no bystander devices within wireless range. PoC scripts reproduce only denial-of-service impact. Exploitation details beyond DoS have been withheld pending vendor patch deployment.
