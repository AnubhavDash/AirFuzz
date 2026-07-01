# CRASH-004: HTTP Request Smuggling in sharingd AirDrop Handler


> **Paper**: *Protocol Prying: Systematic Vulnerability Research in the Apple AirDrop and Android Quick Share Proximity Transfer Protocols*  
> **Venue**: WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)  
> **Authors**: Arash Ale Ebrahim, Nils Ole Tippenhauer

---

## Summary

| Field | Value |
|-------|-------|
| **Bug Class** | HTTP Request Smuggling (CWE-444) — **NOT CONFIRMED** |
| **Signal** | SIGTRAP (5) — from BUG-001 (`fatalError` on `/NotExist`), not smuggling |
| **Affected Binary** | `/usr/libexec/sharingd` via Network.framework HTTP parser |
| **Affected Daemon** | `/usr/libexec/sharingd` (AirDrop file transfer service) |
| **OS Version** | macOS 26.3 (Tahoe) build 25D125; iOS 26.3 |
| **sharingd Version** | 2094.40.71 |
| **Architecture** | ARM64e (Apple Silicon), x86_64 (Intel) |
| **Reproducibility** | N/A — smuggling not exploitable; server processes 1 request per connection |
| **Attack Vector** | Remote / Zero-Click over AWDL (Wi-Fi Direct) |
| **CVE-Worthy** | **NO** — sharingd correctly rejects pipelined HTTP requests |

## Status: CLOSED — NOT A VULNERABILITY

After extensive testing across three platforms (iPhone 26.3, macOS ARM64, macOS x86_64→ARM64 remote), **HTTP request smuggling is NOT possible** against sharingd's AirDrop HTTP server. The server processes exactly one HTTP request per TLS connection, then closes. The original fuzzer crash was actually BUG-001 (fatalError on unhandled `/NotExist` path), not a smuggling bug.

## Root Cause Analysis

### Original Hypothesis (from fuzzer)

The fuzzer (AirFuzz v18e) generated a payload containing two concatenated HTTP requests in a single TLS write. The second request was to `/Discover`, suggesting sharingd might process pipelined requests. The crash was categorized as "HTTP Request Smuggling."

### Actual Behavior (from reproduction testing)

**sharingd processes exactly ONE HTTP request per connection, then closes**:

1. The server reads the first HTTP request from the TLS stream
2. It processes that request and sends a chunked HTTP response
3. It **ignores any remaining data** in the stream (no pipelining)
4. The connection is closed after the single response

The original crash was **entirely caused by BUG-001**: the `/NotExist` path in the first request triggered a Swift `fatalError` (assertion failure), which killed sharingd before it could even look at the second request.

### The Original Payload

```http
POST /NotExist HTTP/1.1
Content-Length: 42
User-Agent: AirDrop/1.0
Connection: keep-alive

bplist00... (empty bplist)

POST /Discover HTTP/1.1
Content-Length: 42
User-Agent: AirDrop/1.0
Connection: keep-alive

bplist00... (empty bplist)
```

**Raw bytes**: 276 bytes total. Mutation log: `['http:path_fuzz', 'http:pipeline']`.

The `http:path_fuzz` mutation generated `/NotExist`, `http:pipeline` concatenated two requests. The crash was from `/NotExist` hitting the unhandled path fatalError — the second request was never processed.

## Reproduction Testing

### Test Setup

Tested with `reproduce_crash_004.py` — 8 smuggling strategies exercising different attack patterns:

| # | Strategy | Description |
|---|----------|-------------|
| S1 | Double /Discover | Two valid /Discover requests pipelined in one TLS write |
| S2 | /Discover + /Ask | Pipeline skip-ahead to Ask stage |
| S3 | /Discover + /Upload | Pipeline file upload without consent |
| S4 | Original fuzzer | /NotExist + /Discover (BUG-001 trigger) |
| S5 | Baseline | Single /Discover request (control) |
| S6 | Keep-alive sequential | Two separate sends with Connection: keep-alive |
| S7 | CL/TE desync | Content-Length + Transfer-Encoding conflict |
| S8 | Triple pipeline | /Discover + /Ask + /Upload three-stage bypass |

### Test Results

#### Test 1: iPhone 26.3 (iOS, ARM64)

Target: `fe80::f42b:c9ff:fe99:5e41` via AWDL

| Strategy | HTTP Responses | Crash | Notes |
|----------|---------------|-------|-------|
| S5 (baseline) | 1 | No | Normal /Discover response (chunked) |
| S1 (double /Discover) | 1 | No | Only first request processed |
| S2 (/Discover + /Ask) | 1 | No | /Ask ignored |
| S3 (/Discover + /Upload) | 1 | No | /Upload ignored |
| S4 (original fuzzer) | 0 | No | Connection dropped (BUG-001 on remote) |
| S6 (keep-alive sequential) | 1 | No | Second send ignored |
| S7 (CL/TE desync) | 1 | No | Chunked correctly parsed, smuggled /Ask ignored |
| S8 (triple pipeline) | 1 | No | Only /Discover processed |

#### Test 2: macOS 26.3 (ARM64) — remote Mac attacking this Mac

Attacker: `192.168.0.16` (Intel x86_64 Mac) → Target: `fe80::b4af:c5ff:fe62:7f43` (ARM64 Mac) via AWDL

| Strategy | HTTP Responses | Crash | Notes |
|----------|---------------|-------|-------|
| S5 (baseline) | 1 | No | Normal /Discover response (chunked) |
| S1 (double /Discover) | 1 | No | Only first request processed |
| S2 (/Discover + /Ask) | 1 | No | /Ask ignored |
| S3 (/Discover + /Upload) | 1 | No | /Upload ignored |
| S4 (original fuzzer) | 0 | **YES** | PID 98500→18288, new .ips report — **BUG-001** |
| S6 (keep-alive sequential) | 1 | No | Second request ignored even after first response |
| S7 (CL/TE desync) | 1 | No | Smuggled /Ask not processed |
| S8 (triple pipeline) | 1 | No | Only /Discover processed |

### Key Finding: S4 Crash is BUG-001, Not Smuggling

The S4 crash (confirmed on macOS with .ips report) shows:
- **Exception**: `EXC_BREAKPOINT` / `SIGTRAP`
- **Stack**: `_assertionFailure → sharingd+0x51c498 → ...`
- **Root cause**: Swift `fatalError` on unhandled `/NotExist` path
- **This is BUG-001** — already reported to Apple separately

The second request (`POST /Discover`) in S4 was **never processed** — sharingd crashed on the first request before reading further from the stream.

## Conclusion

### HTTP Request Smuggling: NOT EXPLOITABLE

sharingd's HTTP server (Network.framework) correctly handles request boundaries:

1. **No pipelining**: Server processes exactly one request per TLS connection
2. **No keep-alive reuse**: Despite `Connection: keep-alive`, server does not read additional requests
3. **No CL/TE desync**: Chunked encoding is parsed correctly with no request boundary confusion
4. **No sequential reuse**: Even when requests are sent sequentially (not pipelined), the server ignores the second request

### Why the Fuzzer Flagged This

The fuzzer's `http:pipeline` mutation concatenated two requests. The crash was caused by `http:path_fuzz` generating `/NotExist`, triggering BUG-001's `fatalError`. The pipeline mutation was a red herring — the vulnerability was in the unhandled path, not in request smuggling.

### CVE Assessment

**NOT CVE-worthy**. sharingd correctly implements single-request-per-connection semantics. No pipelining, no smuggling, no authentication bypass. The associated crash is BUG-001 (already reported).

## Files

- `reproduce_crash_004.py` — 8-strategy reproducer with automated testing
- `sharingd-crash-s4-bug001.ips` — crash report from S4 test (confirms BUG-001)
- Original crash input: `airfuzz_output_v18e/crashes/id_000202.pkl`
- Fuzzer: AirFuzz V18e, mutation: `http:path_fuzz` + `http:pipeline`
