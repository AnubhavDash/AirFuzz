# Root Cause Analysis — sharingd AirDrop DoS (BUG-001)


> **Paper**: *Protocol Prying: Systematic Vulnerability Research in the Apple AirDrop and Android Quick Share Proximity Transfer Protocols*  
> **Venue**: WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)  
> **Authors**: Arash Ale Ebrahim, Nils Ole Tippenhauer

---

**Binary**: `/usr/libexec/sharingd` (Mach-O universal: x86_64 + arm64e)  
**Version**: 2094.40.71 (macOS 26.3 / 25D125)  
**UUID (arm64e)**: `cf042588-89ed-32b0-b9d8-33c0ef8a398e`  
**Source file**: `sharingd/Network+SFAirDropMessage.swift` (line 139)  
**TEXT segment base**: `0x100000000` (arm64e)  
**Crash offset**: `imageOffset 0x51c498` → virtual address `0x10051c498`  
**Analyst**: Arash  
**Date**: February 23, 2026  

---

## 1. Executive Summary

The crash occurs in a Swift `switch` statement that routes incoming AirDrop HTTP
requests by URL path. The `default` case calls `fatalError("Unhandled Path " + path)`,
which invokes `Swift._assertionFailure()` — a `noreturn` function that emits a trap
instruction (`brk #1` on ARM64, `ud2` on x86_64) and terminates the process.

The path router recognizes exactly **7 valid paths**. Any HTTP POST with a path not in
this set — including trivial strings like `/x` — triggers the fatal error. No
authentication or AirDrop handshake is required; the path inspection occurs immediately
after TLS connection setup, before any certificate validation or plist parsing.

---

## 2. Binary Analysis — ARM64e (macOS 26.3)

### 2.1 Locating the Crash Site

The crash report identifies the faulting instruction via `imageOffset`:

```
Thread 3 Crashed:
  0  libswiftCore.dylib    _assertionFailure(_:_:file:line:flags:) + 176
  1  sharingd              imageOffset 0x51c498
```

With the TEXT segment base at `0x100000000`, the virtual address is:

```
0x100000000 + 0x51c498 = 0x10051c498
```

### 2.2 Reproduction Commands

All disassembly was performed with `otool` on the system binary. The following
commands reproduce the full analysis:

```bash
# 1. Identify the binary format
file /usr/libexec/sharingd
# → Mach-O universal binary with 2 architectures:
#   x86_64 and arm64e

# 2. Get TEXT segment base address
otool -arch arm64e -l /usr/libexec/sharingd | grep -A5 'segname __TEXT'
# → vmaddr 0x0000000100000000

# 3. Disassemble the crash site (fatalError call)
otool -arch arm64e -tv /usr/libexec/sharingd 2>&1 | \
  sed -n '/10051c420/,/10051c4a0/p'

# 4. Disassemble the full path router switch statement
otool -arch arm64e -tv /usr/libexec/sharingd 2>&1 | \
  sed -n '/10051b860/,/10051c4a0/p'

# 5. Find the source file reference
otool -arch arm64e -tv /usr/libexec/sharingd 2>&1 | \
  sed -n '/10051c470/,/10051c4a0/p'
# → Shows "Network+SFAirDropMessage.swift" and "Fatal error" string refs

# 6. Decode Swift small strings used in path comparisons
python3 -c "
lo = 0x6f6c6c65482f      # from movk sequence
hi = 0xe600000000000000   # tag byte 0xe6: length = 6
length = (hi >> 56) & 0x0F
data = lo.to_bytes(8, 'little') + (hi & 0x00FFFFFFFFFFFFFF).to_bytes(7, 'little')
print(data[:length].decode('ascii'))
"
# → /Hello
```

### 2.3 The Crash Instruction Sequence

At the crash site (`0x10051c430` – `0x10051c49c`):

```asm
; ─── Build "Unhandled Path " error string ───
0x10051c430:  mov  x8, #0x6e61_686e_55        ; "Unhan" (partial)
0x10051c434:  movk x8, #0x6e61, lsl #32       ;  (continued)
0x10051c438:  movk x8, #0x6568, lsl #48       ;  → x8 = "Unhandle" (8 LE bytes)
0x10051c43c:  mov  x9, #0x2064_6174_5020      ; "d Path " (partial)
0x10051c440:  movk x9, #0x6854, lsl #16       ;  (continued)
0x10051c444:  movk x9, #0x5020, lsl #32       ;  (continued)
0x10051c448:  movk x9, #0xef20, lsl #48       ;  → x9 = "d Path " + tag (0xef = len 15)
; → Small string: "Unhandled Path " (15 bytes, fits in 2 registers)

; ─── Append the offending path (attacker-controlled) ───
0x10051c44c:  stp  x8, x9, [sp]               ; store on stack
0x10051c450:  mov  x0, sp                      ; x0 → "Unhandled Path "
0x10051c454:  ...                              ; load path string
0x10051c45c:  bl   _$ss15ContiguousArrayV...   ; String.append(path)

; ─── Call fatalError (noreturn) ───
0x10051c478:  adrp x0, ...                     ; x0 → "Fatal error" string literal
0x10051c47c:  add  x0, x0, #0x5c0
0x10051c480:  adrp x5, ...                     ; x5 → source file path
0x10051c484:  add  x5, x5, #0xc60             ; "sharingd/Network+SFAirDropMessage.swift"
0x10051c488:  mov  w6, #0x8b                   ; line number 0x8b = 139
0x10051c48c:  mov  w3, #0x1                    ; flags
0x10051c490:  mov  w7, #0x2                    ; flags
0x10051c494:  bl   _$ss17_assertionFailure...  ; ← THE CRASH (bl to noreturn)

; ─── Unreachable trap (safety) ───
0x10051c498:  add  sp, sp, #0x10               ; ← imageOffset reported in crash
0x10051c49c:  brk  #0x1                        ; ARM64 trap instruction (SIGTRAP)
```

**Key observations:**
- `_assertionFailure` at `0x10051c494` is `noreturn` — it raises SIGTRAP internally
- The crash report shows `imageOffset 0x51c498` (the `add sp` after the `bl`),
  because the return address pushed by `bl` points to the next instruction
- `brk #0x1` at `0x10051c49c` is redundant safety — never actually reached
- Line number `0x8b` = 139 in decimal, matching `Network+SFAirDropMessage.swift:139`

### 2.4 Signal Differences by Architecture

| Architecture | Trap Instruction | Exception | Signal |
|-------------|-----------------|-----------|--------|
| ARM64e (Apple Silicon) | `brk #1` | EXC_BREAKPOINT | SIGTRAP (5) |
| x86_64 (Intel) | `ud2` | EXC_BAD_INSTRUCTION | SIGILL (4) |

Both are triggered by Swift's `fatalError()` → `_assertionFailure()` runtime path.

---

## 3. Path Router — Complete Switch Statement

The path router function spans approximately `0x10051b860` – `0x10051c49c`. It uses
Swift small string comparisons to match the incoming HTTP request path against 7
hardcoded values.

### 3.1 Swift Small String Encoding

Swift stores strings ≤ 15 bytes inline in two 64-bit registers (no heap allocation):
- **Low register**: First 8 bytes of the string (little-endian)
- **High register**: Remaining bytes (little-endian) + length/tag in the top byte

The tag byte format is `0xeN` where `N` is the string length.

### 3.2 All 7 Valid Paths (Decoded from Binary)

| # | Path | Length | Low Register (x0/x25) | High Register (x1/x23) | Disasm Address | Tag |
|---|------|--------|----------------------|----------------------|----------------|-----|
| 1 | `/Discover` | 9 | `0x65766f637369442f` | `0xe900000000000072`* | `0x10051b874` + `0x10051baec` | `0xe9` |
| 2 | `/Hello` | 6 | `0x0000006f6c6c65482f` | `0xe600000000000000` | `0x10051bb78` | `0xe6` |
| 3 | `/Ask` | 4 | `0x000000006b73412f` | `0xe400000000000000` | `0x10051bc68` | `0xe4` |
| 4 | `/Upload` | 7 | `0x0064616f6c70552f` | `0xe700000000000000` | `0x10051bd48` | `0xe7` |
| 5 | `/Exchange` | 9 | `0x676e61686378452f` | `0xe900000000000065` | `0x10051be28` | `0xe9` |
| 6 | `/IdentityShare` | 14 | `0x7469746e6564492f` | `0xee00657261685379` | `0x10051c290` | `0xee` |
| 7 | `/Error` | 6 | `0x0000726f7272452f` | `0xe600000000000000` | `0x10051c328` | `0xe6` |

*\* `/Discover` high register: `x23` is loaded as `0xe900000000000065` ('e'), then `add x1, x23, #0xd` computes `0xe900000000000072` ('r'). This is a compiler optimization — reusing a partial value.*

### 3.3 Comparison Flow (Pseudocode)

```swift
// Network+SFAirDropMessage.swift:139 (reconstructed)
func handleAirDropRequest(path: String, ...) {
    switch path {
    case "/Discover":   /* enum tag 0x2 — handle discovery */
    case "/Hello":      /* enum tag 0x0 — handle hello */
    case "/Ask":        /* enum tag 0x4 — handle ask */
    case "/Upload":     /* enum tag 0x8 — handle upload */
    case "/Exchange":   /* enum tag 0x6 — handle exchange */
    case "/IdentityShare": /* enum tag 0xa — handle identity share */
    case "/Error":      /* enum tag 0xc — handle error */
    default:
        fatalError("Unhandled Path \(path)")  // ← BUG: CRASHES THE PROCESS
    }
}
```

### 3.4 Comparison Chain — Disassembly Detail

Each path is compared using a two-step process:
1. Compare low words (`cmp x27, x0/x25`) — first 8 bytes of the string
2. If equal, compare high words (`cmp x26, x1`) — remaining bytes + tag
3. If both match, branch to handler; otherwise fall through to next comparison

```
Comparison 1: /Discover (at 0x10051baec)
──────────────────────────────────────────
  0x10051b874:  mov  x25, #0x442f           ; load "/Discover" low word
  0x10051b878:  movk x25, #0x7369, lsl #16  ;   into x25 incrementally
  0x10051b87c:  movk x25, #0x6f63, lsl #32
  0x10051b880:  movk x25, #0x6576, lsl #48  ; x25 = 0x65766f637369442f
  ...
  0x10051bae8:  add  x1, x23, #0xd          ; hi = 0xe9...65 + 0xd → 0xe9...72 ('r')
  0x10051baec:  cmp  x27, x25               ; compare lo
  0x10051baf0:  b.ne 0x10051bafc            ; ≠ → try next path
  0x10051baf4:  cmp  x26, x1                ; compare hi
  0x10051baf8:  b.eq 0x10051bb14            ; = → handle /Discover

Comparison 2: /Hello (at 0x10051bb78)
──────────────────────────────────────
  0x10051bb64:  mov  x0, #0x65482f          ; "/He"
  0x10051bb68:  movk x0, #0x6c6c, lsl #16   ; "ll"
  0x10051bb6c:  movk x0, #0x006f, lsl #32   ; "o\0"  → x0 = "/Hello"
  0x10051bb70:  mov  x1, #0x0               ; hi = 0 (overwritten by movk)
  0x10051bb74:  movk x1, #0xe600, lsl #48   ; tag 0xe6 = len 6
  0x10051bb78:  cmp  x27, x0                ; compare lo
  0x10051bb7c:  b.ne 0x10051bb88
  0x10051bb80:  cmp  x26, x1                ; compare hi
  0x10051bb84:  b.eq 0x10051bba0            ; → handle /Hello

Comparison 3: /Ask (at 0x10051bc68)
────────────────────────────────────
  0x10051bc58:  mov  x0, #0x412f             ; "/A"
  0x10051bc5c:  movk x0, #0x6b73, lsl #16   ; "sk"  → x0 = "/Ask"
  0x10051bc60:  mov  x1, #0x0
  0x10051bc64:  movk x1, #0xe400, lsl #48   ; tag 0xe4 = len 4
  0x10051bc68:  cmp  x27, x0
  0x10051bc6c:  b.ne 0x10051bc78
  0x10051bc70:  cmp  x26, x1
  0x10051bc74:  b.eq 0x10051bc90            ; → handle /Ask

Comparison 4: /Upload (at 0x10051bd48)
──────────────────────────────────────
  0x10051bd38:  mov  x0, #0x552f             ; "/U"
  0x10051bd3c:  movk x0, #0x6c70, lsl #16   ; "pl"
  0x10051bd40:  movk x0, #0x616f, lsl #32   ; "oa"
  0x10051bd44:  movk x0, #0x0064, lsl #48   ; "d\0"  → x0 = "/Upload"
  0x10051bd48:  cmp  x27, x0
  ...
  0x10051bd54:  b.eq 0x10051bd70            ; → handle /Upload

Comparison 5: /Exchange (at 0x10051be28)
────────────────────────────────────────
  0x10051be18:  mov  x0, #0x452f             ; "/E"
  0x10051be1c:  movk x0, #0x6378, lsl #16   ; "xc"
  0x10051be20:  movk x0, #0x6168, lsl #32   ; "ha"
  0x10051be24:  movk x0, #0x676e, lsl #48   ; "ng"  → x0 = "/Exchange" (lo 8)
  0x10051be28:  cmp  x27, x0
  ...
  ; hi = x23 = 0xe900000000000065 ("e", tag 0xe9=9)
  0x10051be34:  b.eq 0x10051be50            ; → handle /Exchange

Comparison 6: /IdentityShare (at 0x10051c2a0)
──────────────────────────────────────────────
  0x10051c290:  mov  x0, #0x492f             ; "/I"
  0x10051c294:  movk x0, #0x6564, lsl #16   ; "de"
  0x10051c298:  movk x0, #0x746e, lsl #32   ; "nt"
  0x10051c29c:  movk x0, #0x7469, lsl #48   ; "it"  → x0 = "/Identity" (lo 8)
  0x10051c280:  mov  x1, #0x5379             ; "yS" (hi)
  0x10051c284:  movk x1, #0x6168, lsl #16   ; "ha"
  0x10051c288:  movk x1, #0x6572, lsl #32   ; "re"
  0x10051c28c:  movk x1, #0xee00, lsl #48   ; tag 0xee = len 14
  0x10051c2a0:  cmp  x27, x0
  0x10051c2a4:  b.ne 0x10051c2b0
  0x10051c2a8:  cmp  x26, x1
  0x10051c2ac:  b.eq 0x10051c2c4            ; → handle /IdentityShare

Comparison 7: /Error (at 0x10051c328)
────────────────────────────────────
  ; Similar pattern, tag 0xe6 = len 6
  ; → falls through to fatalError if no match

DEFAULT (no match) → fatalError at 0x10051c430:
────────────────────────────────────────────────
  0x10051c430:  ... construct "Unhandled Path " ...
  0x10051c45c:  ... append(path) ...
  0x10051c494:  bl  _assertionFailure       ; ← CRASH
  0x10051c498:  add sp, sp, #0x10           ; (unreachable — imageOffset in report)
  0x10051c49c:  brk #0x1                    ; (unreachable trap)
```

---

## 4. Why the Bug Exists

### 4.1 Swift `fatalError()` is Intentional Abort

In Swift, `fatalError()` is a `Never`-returning function used for "should never happen"
conditions. The compiler emits a `brk #1` (ARM64) or `ud2` (x86) instruction after the
call as a safety trap, because `_assertionFailure` is marked `@_silgen_name` with
`__attribute__((noreturn))`.

The developer who wrote the path router used `fatalError()` in the `default` case,
implicitly assuming **only valid AirDrop paths would ever reach this code**. This
assumption is violated because:

1. The TLS server accepts connections from **any peer** on AWDL0 (self-signed cert,
   no client certificate validation)
2. The HTTP path routing happens **before** any AirDrop application-layer
   authentication
3. An attacker can send arbitrary HTTP POSTs to port 8770

### 4.2 No Input Validation Before the Switch

There is no path whitelist check, no prefix validation, and no length check before the
switch statement. The path string from the HTTP request is passed directly to the
comparison chain.

### 4.3 iOS 16.7.11 — The Fix That Was Not Forward-Ported

iOS 16.7.11 (iPhone X) handles unknown paths correctly:

```
POST /Unknown → HTTP 400 Bad Request   (safe — no crash)
POST /Discover → HTTP 200 OK           (normal)
```

This means Apple (or a previous developer) **already fixed this bug** in iOS 16.x —
the `default` case returns an HTTP error instead of calling `fatalError()`. However,
this fix was **not forward-ported** to iOS 17+, iOS 18.x, or macOS 15+. The vulnerable
`fatalError()` path remains in all current releases.

---

## 5. Attack Surface Analysis

### 5.1 Who Can Trigger This

| Requirement | Details |
|------------|---------|
| Proximity | WiFi range (~10–30 meters via AWDL) |
| Authentication | **None** — TLS handshake only (self-signed, `verify_mode=CERT_NONE`) |
| Victim interaction | **None** — AirDrop just needs to be "on" |
| Attacker software | Python 3 (stdlib only: `ssl`, `socket`, `plistlib`) |
| Target software | **None** — no agent, relay, or implant on target |
| Privileges | `sudo` on attacker Mac (for `SO_RECV_ANYIF` socket option) |

### 5.2 Services Disrupted

`sharingd` is a system daemon managing:
- AirDrop (file sharing)
- AirPlay (screen mirroring)
- Handoff (cross-device continuity)
- Universal Clipboard
- Continuity Camera
- Nearby sharing/discovery

Crashing `sharingd` disrupts **all** of these simultaneously.

### 5.3 Persistent DoS Mechanism

```
Attacker loop:
  1. TLS connect to target:8770 via AWDL0     (~0.5s)
  2. POST /x                                   (~instant)
  3. sharingd crashes (fatalError)             (~instant)
  4. launchd restarts sharingd                 (~1-2s)
  5. goto 1                                    (interval: 2-3s)

Result: sharingd is down >60% of the time
        → target is invisible to all AirDrop users
        → no files can be sent to or from the target
```

Measured impact during live testing:
- **During DoS loop**: 0/6 connection attempts succeeded (100% denial)
- **After DoS stopped**: 10/10 connection attempts succeeded (full recovery)
- **Lingering effect**: After sustained attack, AWDL peer session may expire,
  requiring manual AirDrop re-activation on the target (~30 seconds)

---

## 6. Affected Versions Summary

| Platform | sharingd Version | Behavior | Signal |
|----------|-----------------|----------|--------|
| macOS 15.7.3 (Intel) | 2071.22.2 | `fatalError()` → crash | SIGILL |
| macOS 26.3 (ARM64) | 2094.40.71 | `fatalError()` → crash | SIGTRAP |
| iOS 18.x (ARM64) | — | `fatalError()` → crash | SIGTRAP |
| iOS 26.3 (ARM64) | — | `fatalError()` → crash | SIGTRAP |
| iOS 16.7.11 (ARM64) | — | HTTP 400 | — (no crash) |

---

## 7. Recommended Fix

Replace the `fatalError()` in the `default` case with a safe error response:

```swift
// BEFORE (vulnerable):
default:
    fatalError("Unhandled Path \(path)")

// AFTER (safe — matches iOS 16.7.11 behavior):
default:
    os_log(.error, "AirDrop: unrecognized path: %{public}@", path)
    let response = CFHTTPMessageCreateResponse(
        kCFAllocatorDefault, 400, nil, kCFHTTPVersion1_1
    ).takeRetainedValue()
    // Send 400 Bad Request and close connection
    connection.send(response)
    connection.cancel()
```

---

## 8. Key Binary Offsets (ARM64e, sharingd 2094.40.71)

| Description | Virtual Address | Image Offset |
|------------|----------------|--------------|
| TEXT segment base | `0x100000000` | `0x000000` |
| Path router function (approx start) | `0x10051b860` | `0x51b860` |
| `/Discover` string load | `0x10051b874` | `0x51b874` |
| `/Discover` comparison | `0x10051baec` | `0x51baec` |
| `/Hello` comparison | `0x10051bb78` | `0x51bb78` |
| `/Ask` comparison | `0x10051bc68` | `0x51bc68` |
| `/Upload` comparison | `0x10051bd48` | `0x51bd48` |
| `/Exchange` comparison | `0x10051be28` | `0x51be28` |
| `/IdentityShare` comparison | `0x10051c2a0` | `0x51c2a0` |
| `/Error` comparison | `0x10051c328` | `0x51c328` |
| "Unhandled Path " string build | `0x10051c430` | `0x51c430` |
| `fatalError()` call (`bl _assertionFailure`) | `0x10051c494` | `0x51c494` |
| Crash return address (imageOffset in report) | `0x10051c498` | `0x51c498` |
| `brk #1` trap instruction | `0x10051c49c` | `0x51c49c` |

---

## 9. Crash Report Correlation

From `sharingd-2026-02-23-130126-macOS26.3.ips`:

```
Exception Type:  EXC_BREAKPOINT (SIGTRAP)
Exception Codes: 0x0000000000000001, 0x00000001a8c5f9d4

Thread 3 Crashed:
0   libswiftCore.dylib   0x1a8c5f9d4  _assertionFailure + 176
1   sharingd             0x1029f8498  (imageOffset 0x51c498)
```

- Frame 0: `_assertionFailure + 176` in libswiftCore — the Swift runtime fatal error handler
- Frame 1: `imageOffset 0x51c498` = `0x10051c498` = the instruction **after** `bl _assertionFailure`
  (this is expected — `bl` pushes the return address, which is the next instruction)
- The actual crash-causing code is at `0x10051c494` (`bl _assertionFailure`)
- The source is `Network+SFAirDropMessage.swift:139` (line 0x8b)

---

## 10. Appendix: Full Disassembly Commands

```bash
# ── Identify binary ──
file /usr/libexec/sharingd
# Mach-O universal binary with 2 architectures:
#   [x86_64:Mach-O 64-bit executable x86_64]
#   [arm64e:Mach-O 64-bit executable arm64e]

# ── Get segment layout ──
otool -arch arm64e -l /usr/libexec/sharingd | grep -A5 'segname __TEXT'
# vmaddr 0x0000000100000000
# vmsize 0x00000000007d0000

# ── Disassemble crash site ──
otool -arch arm64e -tv /usr/libexec/sharingd 2>&1 | \
  sed -n '/10051c430/,/10051c4a0/p'

# ── Disassemble full switch statement ──
otool -arch arm64e -tv /usr/libexec/sharingd 2>&1 | \
  sed -n '/10051b860/,/10051c4a0/p'

# ── Find /Discover string encoding ──
otool -arch arm64e -tv /usr/libexec/sharingd 2>&1 | \
  sed -n '/10051b870/,/10051b890/p'
# mov x25, #0x442f ; movk x25, #0x7369, lsl #16 ; ...

# ── Find /Hello string encoding ──
otool -arch arm64e -tv /usr/libexec/sharingd 2>&1 | \
  sed -n '/10051bb60/,/10051bb90/p'

# ── Decode any Swift small string from register pair ──
python3 -c "
import sys
lo, hi = int(sys.argv[1], 16), int(sys.argv[2], 16)
length = (hi >> 56) & 0x0F
data = lo.to_bytes(8, 'little') + (hi & 0x00FFFFFFFFFFFFFF).to_bytes(7, 'little')
print(data[:length].decode('ascii', errors='replace'))
" 0x65766f637369442f 0xe900000000000072
# → /Discover

# ── Parse IPS crash report ──
python3 -c "
import json, sys
with open(sys.argv[1]) as f:
    lines = f.readlines()
header = json.loads(lines[0])
payload = json.loads(''.join(lines[1:]))
exc = payload.get('exception', {})
print(f'Exception: {exc.get(\"type\",\"?\")} ({exc.get(\"signal\",\"?\")})')
for frame in payload.get('threads', [])[payload.get('faultingThread', 0)].get('frames', [])[:5]:
    print(f'  {frame.get(\"imageIndex\",\"?\")}  imageOffset {hex(frame.get(\"imageOffset\",0))}')
" sharingd-2026-02-23-130126-macOS26.3.ips
```
