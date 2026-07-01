# CRASH-002: Root Cause Analysis — Stack Overflow in XMLPlistScanner.scanDict()


> **Paper**: *Protocol Prying: Systematic Vulnerability Research in the Apple AirDrop and Android Quick Share Proximity Transfer Protocols*  
> **Venue**: WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)  
> **Authors**: Arash Ale Ebrahim, Nils Ole Tippenhauer

---

## Executive Summary

**CRASH-002** is a **SIGBUS (Signal 10)** crash in Apple's `Foundation.framework`, triggered by **unbounded recursion** in `XMLPlistScanner.scanDict()`. A remotely-delivered XML plist with ~180–200 nested `<dict>` elements (~6 KB payload) exhausts the cooperative thread stack in `/usr/libexec/sharingd`, causing a write fault into the stack guard page.

**Classification:**
- **CWE-674**: Uncontrolled Recursion
- **Signal**: SIGBUS / EXC_BAD_ACCESS / KERN_PROTECTION_FAILURE
- **Exploitability**: **Denial of Service only** — not exploitable for code execution
- **CVSS v3.1**: AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H → **6.5 (Medium)**

---

## Table of Contents

1. [Analysis Environment](#1-analysis-environment)
2. [Crash Artifact Extraction](#2-crash-artifact-extraction)
3. [Exception & Register State](#3-exception--register-state)
4. [ESR Decode](#4-esr-decode)
5. [Guard Page Confirmation](#5-guard-page-confirmation)
6. [Foundation Binary Analysis](#6-foundation-binary-analysis)
7. [Disassembly: scanDict() Prologue](#7-disassembly-scandict-prologue)
8. [Disassembly: Recursive Call Sites](#8-disassembly-recursive-call-sites)
9. [Disassembly: resizeIfNecessary() — Crash Point](#9-disassembly-resizeifnecessary--crash-point)
10. [Stack Frame Size Calculation](#10-stack-frame-size-calculation)
11. [Recursion Depth vs. Stack Size](#11-recursion-depth-vs-stack-size)
12. [Exploitability Assessment](#12-exploitability-assessment)
13. [Process Security Posture](#13-process-security-posture)
14. [Hardware Mitigations](#14-hardware-mitigations)
15. [Conclusion](#15-conclusion)
16. [Commands Reference](#16-commands-reference)

---

## 1. Analysis Environment

| Property | Value |
|----------|-------|
| **Host OS** | macOS 26.3 (25D125) |
| **Architecture** | ARM64e (Apple Silicon, M-series) |
| **Target daemon** | `/usr/libexec/sharingd` (PID 85755 → 97028 → 98500) |
| **Crash .ips** | `sharingd-crash002-macos26.3-depth200.ips` (22,547 bytes) |
| **Foundation.framework** | UUID `D17BA2E6-FAB3-33AD-9F98-D4E65847EA65`, 16,399,392 bytes |
| **Foundation runtime base** | `0x196fb9000` (in dyld shared cache) |
| **Page size** | 16,384 bytes (16 KB) |
| **Kernel stack size** | 16,384 bytes |
| **Debugger** | lldb (Xcode toolchain) |

---

## 2. Crash Artifact Extraction

The `.ips` crash report is a two-line JSON file: line 1 is the header metadata, line 2 is the full crash payload. Parsed with a custom script.

### Command: Extract crash data from .ips

```bash
# Script: _extract_crash_full.py
python3 _extract_crash_full.py sharingd-crash002-macos26.3-depth200.ips
```

**Key findings from .ips:**

| Field | Value |
|-------|-------|
| **Signal** | SIGBUS (10) |
| **Exception Type** | EXC_BAD_ACCESS |
| **Exception Subtype** | KERN_PROTECTION_FAILURE at `0x16d65f910` |
| **Exception Message** | "Thread stack size exceeded due to excessive recursion" |
| **Crashing Thread** | Thread 2 (`com.apple.root.default-qos.cooperative`) |
| **Total Frames** | 36 (7 consecutive `scanDict` frames in truncated report) |
| **PID** | 85755 |
| **Process** | sharingd 2094.40.71 |

---

## 3. Exception & Register State

From the .ips crash report, thread 2 registers at time of crash:

```
x0  = 0x000000016d660e10     x1  = 0x0000000600284a48
x2  = 0x0000000000000f00     x3  = 0x0000000000000051
x4  = 0x0000000000000780     x5  = 0x0000000000000000
x6  = 0x0000000000000000     x7  = 0x0000000000000000
x8  = 0x0000000000000001     x9  = 0x0000000000001e00
x10 = 0x0000000000001e01     x11 = 0x00000000000007c0
x12 = 0x0000000000000000     x13 = 0x0000000000000000
x14 = 0x0000000000000000     x15 = 0x0000000000000000
x16 = 0x0000000196ceaee8     x17 = 0x00000001f94c8110
x18 = 0x0000000000000000     x19 = 0x0000000600284a48
x20 = 0x000000016d660b90     x21 = 0x000000016d660b90
x22 = 0x000000016d660e10     x23 = 0x0000000000000780
x24 = 0x0000000600284a48     x25 = 0x000000016d661de0
x26 = 0x000000016d661370     x27 = 0x000000016d665100
x28 = 0x0000000000000000
fp   = 0x000000016d660b50
lr   = 0x000000019768bd80     (Foundation + 0x6d2d80)
sp   = 0x000000016d65f940
pc   = 0x00000001976ceaec     (Foundation + 0x715aec)  ← resizeIfNecessary+4
cpsr = 0x60001000
esr  = 0x92000047
far  = 0x000000016d65f910     ← Faulting address (guard page)
```

**Key observations:**
- **`pc` = `0x1976ceaec`** → `Foundation + 0x715aec` → `resizeIfNecessary(with:) + 4`
- **`lr` = `0x19768bd80`** → `Foundation + 0x6d2d80` → `scanDict() + 76`
- **`sp` = `0x16d65f940`** — current stack pointer
- **`far` = `0x16d65f910`** — faulting address, 48 bytes below SP
- **`esr` = `0x92000047`** — Exception Syndrome Register (decoded below)

---

## 4. ESR Decode

The ESR (Exception Syndrome Register) value `0x92000047` encodes the exact nature of the hardware fault:

```
ESR = 0x92000047
Binary: 1001 0010 0000 0000 0000 0000 0100 0111

Bits [31:26] EC   = 0b100100 = 0x24 → Data Abort from lower Exception Level
Bit  [25]    IL   = 1        → 32-bit instruction (AArch64)
Bits [24:13] SET/FnV/EA = 0
Bit  [10]    FnV  = 0        → FAR is valid
Bit  [6]     WnR  = 1        → WRITE access caused the fault
Bits [5:0]   DFSC = 0b000111 = 0x07 → Translation fault, level 3
```

**Interpretation:**
- **EC = 0x24**: Data Abort (memory access fault)
- **WnR = 1**: The faulting instruction was a **WRITE** operation
- **DFSC = 0x07**: Translation fault at level 3 (page table walk found no valid mapping)
- The CPU attempted to **write** to address `0x16d65f910`, which is in a **guard page** (no-permission region below the thread stack). The page table entry does not have a valid translation, so the MMU triggered a Data Abort.

This confirms: **stack overflow → write to guard page → SIGBUS**.

---

## 5. Guard Page Confirmation

### Command: Check memory region at faulting address

```bash
# In lldb, attached to sharingd:
(lldb) attach -p <PID>
(lldb) memory region 0x16d65f910
```

**Result:**
```
[0x000000016d65f910-0x000000019524c000) --- 
```

The memory region at the faulting address has **no permissions** (`---` = not readable, not writable, not executable). This is the **stack guard page** — a deliberate gap placed by the OS between the bottom of the thread stack and other memory regions.

**Guard page mechanics:**
1. Each thread stack grows downward from a high address
2. Below the stack's lowest mapped page, the kernel places an unmapped (or no-permission) guard page
3. When recursion exhausts the stack, the next frame's prologue writes below the stack → into the guard page
4. The MMU raises a Data Abort → kernel delivers SIGBUS to the process

### Command: Check page size and stack configuration

```bash
sysctl hw.pagesize
# hw.pagesize: 16384

sysctl kern.stack_size
# kern.stack_size: 16384
```

The guard page is at least 16 KB (one page). The `kern.stack_size` value is the kernel thread stack size, not the user thread stack size. User threads on cooperative dispatch queues use ~512 KB stacks.

---

## 6. Foundation Binary Analysis

Foundation.framework is embedded in the dyld shared cache and cannot be directly disassembled from disk. We must attach to the running process.

### Command: Locate Foundation in the process

```bash
# In lldb, attached to sharingd:
(lldb) image list Foundation
```

**Result:**
```
[  0] D17BA2E6-FAB3-33AD-9F98-D4E65847EA65 0x0000000196fb9000
      /System/Library/Frameworks/Foundation.framework/Foundation
```

- **UUID**: `D17BA2E6-FAB3-33AD-9F98-D4E65847EA65`
- **Runtime base address**: `0x196fb9000`
- Foundation is loaded from the dyld shared cache at `/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e`

### Address calculation

From the .ips crash report:
- `scanDict()` is at `Foundation + 0x6d2d84` → runtime address `0x196fb9000 + 0x6d2d84` = **`0x19768bd84`**
  - Note: The .ips records frame 1 at offset `+80`, so the function entry is at `0x19768bd84 - 80` = **`0x19768bd34`**
- `resizeIfNecessary()` is at `Foundation + 0x715aec` → runtime address `0x196fb9000 + 0x715aec` = **`0x1976ceaec`**
  - The .ips records frame 0 at offset `+4`, so entry is at `0x1976ceaec - 4` = **`0x1976ceae8`**

---

## 7. Disassembly: scanDict() Prologue

### Command: Disassemble scanDict() entry point

```bash
# In lldb:
(lldb) disassemble --start-address 0x19768bd34 --count 50
```

**Annotated prologue:**

```asm
; ═══════════════════════════════════════════════════════════════
; XMLPlistScanner.scanDict() — Function Entry
; Address: 0x19768bd34  (Foundation + 0x6d2d34)
; ═══════════════════════════════════════════════════════════════

0x19768bd34:  pacibsp                          ; Sign return address with PAC (SP as context)
0x19768bd38:  str    x28, [sp, #-0x60]!        ; Pre-decrement SP by 0x60 (96 bytes), save x28
0x19768bd3c:  stp    x27, x26, [sp, #0x10]     ; Save x27, x26 at SP+0x10
0x19768bd40:  stp    x25, x24, [sp, #0x20]     ; Save x25, x24 at SP+0x20
0x19768bd44:  stp    x23, x22, [sp, #0x30]     ; Save x23, x22 at SP+0x30
0x19768bd48:  stp    x21, x20, [sp, #0x40]     ; Save x21, x20 at SP+0x40
0x19768bd4c:  stp    x29, x30, [sp, #0x50]     ; Save frame pointer (x29) and link register (x30)
0x19768bd50:  add    x29, sp, #0x50            ; Set frame pointer = SP + 0x50
0x19768bd54:  sub    sp, sp, #0xb30            ; <<<< ALLOCATE 0xb30 = 2864 bytes for locals
0x19768bd58:  mov    x20, x0                   ; x20 = self (first argument)
; ... function body continues ...
```

**Stack frame layout:**

```
High address (caller's SP)
├─── x28                    [SP + 0x58]     ┐
├─── x27, x26               [SP + 0x10]     │
├─── x25, x24               [SP + 0x20]     │  0x60 bytes
├─── x23, x22               [SP + 0x30]     │  (register saves)
├─── x21, x20               [SP + 0x40]     │
├─── x29 (fp), x30 (lr)     [SP + 0x50]     ┘
├─── Local variables         [SP + 0x00]     ┐
│    ... 0xb30 bytes ...                      │  0xb30 bytes
│                                             │  (2864 bytes of locals)
├─── SP (after sub)          ────────────    ┘
Low address
```

**Total frame size: `0x60 + 0xb30 = 0xb90 = 2960 bytes` per recursive call.**

---

## 8. Disassembly: Recursive Call Sites

### Command: Disassemble scanDict() body for recursive calls

```bash
# In lldb:
(lldb) disassemble --start-address 0x19768bd34 --count 200
(lldb) disassemble --start-address 0x19768bf34 --count 300
```

Two self-recursive call sites were identified within `scanDict()`:

### Recursive Call Site #1: scanDict + 832 (0x19768c074)

```asm
; ═══════════════════════════════════════════════════════════════
; Recursive call #1: scanDict() calls scanDict()
; Offset from function entry: +832 bytes (0x340)
; ═══════════════════════════════════════════════════════════════

0x19768c068:  mov    x0, x20                   ; x0 = self
0x19768c06c:  mov    x1, ...                   ; Set up arguments for nested dict
0x19768c070:  ...
0x19768c074:  bl     0x19768bd34               ; <<<< RECURSIVE CALL to scanDict()
                                                ;      Target = 0x19768bd34 (same function)
0x19768c078:  ...                              ; Return from recursion, continue parsing
```

### Recursive Call Site #2: scanDict + 1712 (0x19768c3e4)

```asm
; ═══════════════════════════════════════════════════════════════
; Recursive call #2: scanDict() calls scanDict()
; Offset from function entry: +1712 bytes (0x6B0)
; ═══════════════════════════════════════════════════════════════

0x19768c3d8:  mov    x0, x20                   ; x0 = self
0x19768c3dc:  ...                              ; Set up arguments
0x19768c3e4:  bl     0x19768bd34               ; <<<< RECURSIVE CALL to scanDict()
                                                ;      Target = 0x19768bd34 (same function)
0x19768c3e8:  ...                              ; Return from recursion
```

### No Depth Check

**Critical observation:** At neither recursive call site is there any depth counter check, comparison, or conditional branch that would limit recursion depth. The function unconditionally recurses into nested dictionaries.

Other calls within scanDict() for reference:
- `bl scanArray()` — for `<array>` elements (also potentially recursive)
- `bl scanAnyValue(for:)` — for other value types
- `bl checkForCloseTag()` — XML parsing helpers
- `bl peekXMLElement()` — peek at next element type

The function is approximately 8000+ bytes long, implementing the full XML dictionary parsing logic.

---

## 9. Disassembly: resizeIfNecessary() — Crash Point

The actual SIGBUS occurs in `resizeIfNecessary(with:)`, which is called from `scanDict()` at offset +76 (`+0x4C`).

### Command: Disassemble resizeIfNecessary()

```bash
# In lldb:
(lldb) disassemble --start-address 0x1976ceae8 --count 100
```

**Annotated crash point:**

```asm
; ═══════════════════════════════════════════════════════════════
; XMLPlistScanner.PartialMapData.resizeIfNecessary(with:)
; Address: 0x1976ceae8 (Foundation + 0x715ae8)
; This is where the CPU actually faults.
; ═══════════════════════════════════════════════════════════════

0x1976ceae8:  pacibsp                          ; Sign return address with PAC
0x1976ceaec:  stp    x22, x21, [sp, #-0x30]!   ; <<<< CRASH HERE (offset +4)
              ;                                 ;      Pre-decrement SP by 0x30 (48 bytes)
              ;                                 ;      WRITES to [SP - 0x30]
              ;                                 ;      At this point, SP - 0x30 is in the guard page
              ;                                 ;      → MMU fault → SIGBUS
0x1976ceaf0:  stp    x20, x19, [sp, #0x10]     ; Save x20, x19
0x1976ceaf4:  stp    x29, x30, [sp, #0x20]     ; Save fp, lr
0x1976ceaf8:  add    x29, sp, #0x20            ; Set frame pointer
; ... function body ...
```

**What happens at the crash:**

1. `scanDict()` has recursed ~180–200 times, consuming ~2960 bytes per frame
2. SP is now very close to the bottom of the thread stack
3. `scanDict()` calls `resizeIfNecessary()` via `bl` at +76
4. `resizeIfNecessary()` executes `pacibsp` (no memory access, just PAC signing) — succeeds
5. `resizeIfNecessary()` executes `stp x22, x21, [sp, #-0x30]!` — this writes 16 bytes to `SP - 0x30`
6. `SP - 0x30` falls within the guard page (no permissions)
7. **MMU triggers Data Abort** → kernel delivers SIGBUS

**Crash address math:**
```
SP at crash:        0x16d65f940
Fault address:      0x16d65f910
Difference:         0x16d65f940 - 0x16d65f910 = 0x30 = 48 bytes

This matches exactly: stp x22, x21, [sp, #-0x30]!
The STP writes to SP - 0x30 = 0x16d65f940 - 0x30 = 0x16d65f910 ✓
```

---

## 10. Stack Frame Size Calculation

### Per-frame breakdown

| Component | Size | Source |
|-----------|------|--------|
| Register saves (`str x28, [sp, #-0x60]!`) | 0x60 = 96 bytes | Saves x19–x28, fp, lr |
| Local variables (`sub sp, sp, #0xb30`) | 0xb30 = 2,864 bytes | Swift function locals, temporaries |
| **Total per scanDict() call** | **0xb90 = 2,960 bytes** | — |

### Additional per-iteration cost

Before the guard page hit, `resizeIfNecessary()` tries to allocate 0x30 = 48 more bytes. So the effective per-iteration cost when crashing is:

```
scanDict frame:            2,960 bytes
resizeIfNecessary frame:      48 bytes (attempted, causes crash)
Total at crash boundary:   3,008 bytes
```

---

## 11. Recursion Depth vs. Stack Size

### Cooperative thread stack size

`sharingd` dispatches plist parsing onto a cooperative dispatch queue (`com.apple.root.default-qos.cooperative`). The default cooperative thread stack on Apple platforms is **512 KB** (524,288 bytes).

### Maximum recursion depth calculation

```
Thread stack:      524,288 bytes (512 KB)
Base frame cost:   ~10,000 bytes (non-recursive frames: PropertyListDecoder,
                                  scanXMLPropertyList, scanXMLElement, scanPlist,
                                  scanAnyValue, libdispatch frames)
Available for recursion:  ~514,288 bytes

Max depth = 514,288 / 2,960 ≈ 173 frames
```

### Observed thresholds

| Platform | Observed Threshold | Predicted (theoretical) | Notes |
|----------|-------------------|------------------------|-------|
| macOS 26.3 (M-series) | ~200 | ~173 | Slightly higher — may have 576KB stack |
| iOS 26.3 (A-series) | ~180 | ~173 | Close match to 512KB prediction |

The slight discrepancy on macOS may be due to:
- M-series cooperative threads having a slightly larger default stack (~576 KB)
- Compiler optimizations reducing effective frame size in some paths
- Variability in base frame count

Either way, the attack requires only **~180–200 nested `<dict>` elements** — a trivially small XML payload of approximately **5.6–6.2 KB**.

---

## 12. Exploitability Assessment

### Can this be escalated beyond DoS?

**No.** The stack overflow is **not exploitable for code execution** on this platform. Here is the detailed assessment:

#### 12.1. Guard Page Protection

The guard page is an **unmapped memory region** (no read/write/execute permissions) placed at the bottom of the thread stack by the kernel. When the stack overflows:

- The CPU's MMU immediately traps the write
- There is **no way to "skip" past the guard page** — the `stp` instruction cannot be made to target a different address
- The page table explicitly has no valid translation for this region (DFSC = 0x07, Translation fault level 3)
- The kernel delivers SIGBUS before any attacker-controlled data could be written

**Result: Stack overflow → immediate hard crash. No corruption of adjacent memory.**

#### 12.2. Stack Clash Attack?

A classic "stack clash" attack attempts to skip over the guard page with a large stack allocation. This is **not applicable** here because:

1. Each recursive frame allocates exactly 2,960 bytes — far less than the 16 KB guard page
2. There is no single allocation large enough to jump over the guard page
3. The `sub sp, sp, #0xb30` instruction only moves SP by 2,864 bytes; the actual crash occurs at the next memory access, not during the `sub`
4. Even if SP mathematically passed the guard page, the first `stp`/`str` within the guard region would fault

#### 12.3. Pointer Authentication (PAC)

All functions in the call chain use PAC:
- `pacibsp` at function entry — signs the return address using SP as diversity
- `retab` / `autibsp` at function exit — verifies the return address signature
- Any corruption of saved LR values would cause an **authentication failure** and immediate crash (SIGILL)

#### 12.4. FPAC (Faulting PAC)

The hardware has **FEAT_FPAC = 1**, meaning:
- Bad PAC verification doesn't just produce a poisoned pointer — it **immediately faults**
- There is no window to use a PAC-failed pointer; the CPU traps synchronously
- This completely prevents PAC bypass via brute-force or speculative execution

#### 12.5. BTI (Branch Target Identification)

The hardware has **FEAT_BTI = 1**, meaning:
- Indirect branches must land on valid BTI landing pads
- Even if an attacker could somehow redirect control flow (they can't), BTI would restrict valid targets

#### 12.6. No Attacker-Controlled Stack Data

The stack frames contain:
- Saved callee-saved registers (x19–x28, fp, lr) — kernel/runtime-controlled
- Local parsing state (buffer pointers, indices) — derived from input but not directly usable
- The attacker controls the **plist content** but not the **stack layout**

#### 12.7. Summary

| Attack Vector | Feasibility | Reason |
|---------------|-------------|--------|
| Code execution via stack corruption | **Impossible** | Guard page prevents any write past stack boundary |
| Stack clash (skip guard page) | **Impossible** | Frame size (2,960) << guard page (16,384) |
| Return address hijack | **Impossible** | PAC + FPAC: signed LR, fault on bad auth |
| ROP/JOP gadget chain | **Impossible** | No corruption vector, BTI restricts targets |
| Heap spray via recursion | **Not applicable** | Recursion corrupts stack, not heap |
| Information disclosure | **No** | Crash kills process, no data exfiltration path |
| **Denial of Service** | **Yes — reliable** | 100% reproducible crash, zero-click, remote |

---

## 13. Process Security Posture

### Command: Check sharingd entitlements

```bash
codesign -d --entitlements - /usr/libexec/sharingd
```

**Key entitlements:**

```xml
<key>com.apple.private.security.hardened-process</key>
<true/>
<key>com.apple.security.network.server</key>
<true/>
<key>com.apple.security.network.client</key>
<true/>
<key>com.apple.private.tcc.allow</key>
<array>
    <string>kTCCServiceAddressBook</string>
</array>
```

### Command: Check code signing details

```bash
codesign -dv /usr/libexec/sharingd
```

**Result:**
```
Executable=/usr/libexec/sharingd
Identifier=com.apple.sharingd
Format=Mach-O thin (arm64e)
CodeDirectory v=20400 size=79965 flags=0x0(none) hashes=2485+7 location=embedded
Platform identifier=26
Signature size=4442
Signed Time=Jan 23, 2026 at 7:13:48 PM
Info.plist=not bound
TeamIdentifier=not set
Sealed Resources=none
Internal requirements count=1 size=68
```

**Security posture summary:**

| Property | Value | Security Impact |
|----------|-------|-----------------|
| **Architecture** | arm64e | PAC enabled on all pointers |
| **Hardened process** | Yes | Memory protections enforced |
| **Platform binary** | Yes (Platform=26) | System-level trust, runs as root |
| **App Sandbox** | **Not sandboxed** | No capability restrictions beyond entitlements |
| **Network server** | Yes | Accepts inbound connections (AWDL) |
| **CodeDirectory flags** | 0x0 (none) | No runtime hardening flags beyond platform default |
| **Address Book access** | Yes | Can read/write contacts |

**Impact of crash:** sharingd runs as a system daemon with network server capability and address book access. Repeated crashes cause:
1. AirDrop becomes non-functional (no file transfer service)
2. launchd throttling (exponential backoff on respawn)
3. Potential impact on Handoff, Universal Clipboard, and other Continuity features that share the sharingd process

---

## 14. Hardware Mitigations

### Command: Check ARM security features

```bash
sysctl hw.optional.arm.FEAT_PAuth hw.optional.arm.FEAT_FPAC hw.optional.arm.FEAT_BTI
```

**Result:**
```
hw.optional.arm.FEAT_PAuth: 1
hw.optional.arm.FEAT_FPAC: 1
hw.optional.arm.FEAT_BTI: 1
```

| Feature | Status | Impact |
|---------|--------|--------|
| **FEAT_PAuth** (Pointer Authentication) | ✅ Enabled | Return addresses are signed with PAC keys |
| **FEAT_FPAC** (Faulting PAC) | ✅ Enabled | Bad PAC verification immediately faults (SIGILL) |
| **FEAT_BTI** (Branch Target Identification) | ✅ Enabled | Indirect branches restricted to BTI landing pads |
| **Guard pages** | ✅ Present | 16 KB unmapped region at stack bottom |
| **ASLR** | ✅ Enabled | dyld shared cache randomized per boot |
| **W^X** | ✅ Enforced | No memory region is both writable and executable |

All modern Apple Silicon mitigations are active. The combination of PAC + FPAC + guard pages makes stack overflow exploitation effectively impossible.

---

## 15. Conclusion

### Root Cause

`XMLPlistScanner.scanDict()` in Foundation.framework performs **unbounded recursive descent** for each nested `<dict>` element in an XML plist. The function has:

- **No depth counter** — there is no variable tracking nesting depth
- **No depth limit check** — no comparison or conditional branch guards the two recursive `bl` call sites
- **A large frame** — each invocation consumes 2,960 bytes of stack

When an attacker delivers a plist with ~180–200 nested dictionaries over AWDL to sharingd's `/Discover` endpoint, the cooperative thread stack (~512 KB) is exhausted within ~180 calls, and `resizeIfNecessary()` faults trying to write into the stack guard page.

### Exploitability Verdict

| Category | Assessment |
|----------|-----------|
| **Remote Code Execution** | **Not exploitable** |
| **Information Disclosure** | **Not exploitable** |
| **Denial of Service** | **Fully exploitable** — reliable, remote, zero-click |

**Rationale:** The combination of 16 KB guard pages (cannot be skipped with 2,960-byte frames), PAC/FPAC (signed return addresses with hardware fault on bad verification), and BTI (restricted branch targets) eliminates all known escalation paths from stack overflow to code execution. The bug is strictly a **remote DoS** vulnerability.

### Severity

- **CVSS v3.1**: `AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` → **6.5 (Medium)**
- **Impact**: Persistent denial of AirDrop and related Continuity services
- **Scope**: Foundation.framework is shared across all Apple platforms (iOS, macOS, watchOS, tvOS, visionOS)

### Remediation

1. **Add depth limit** — enforce a maximum recursion depth (e.g., 128) in `scanDict()` with an early return/error on exceeding it
2. **Iterative rewrite** — replace recursive descent with an iterative parser using an explicit stack data structure
3. **Apply uniformly** — ensure depth limits in all plist parsing paths (binary plist, JSON, XML)
4. **defensive stack check** — optionally, use `pthread_get_stacksize_np()` / `pthread_get_stackaddr_np()` to detect impending overflow

---

## 16. Commands Reference

All commands used during this root cause analysis, in order of execution:

### A. Crash Artifact Extraction

```bash
# Parse .ips crash report (two-line JSON format)
python3 _extract_crash_full.py sharingd-crash002-macos26.3-depth200.ips
```

### B. lldb — Attach to sharingd

```bash
# Find current sharingd PID
pgrep sharingd

# Attach lldb
sudo lldb -p <PID>
```

### C. lldb — Locate Foundation

```
(lldb) image list Foundation
# Output: [0] D17BA2E6-... 0x0000000196fb9000 /System/.../Foundation.framework/Foundation
```

### D. lldb — Disassemble scanDict() Prologue

```
# scanDict entry = Foundation_base + 0x6d2d84 - 80 = Foundation_base + 0x6d2d34
(lldb) disassemble --start-address 0x196fb9000+0x6d2d34 --count 50
```

### E. lldb — Disassemble scanDict() Recursive Calls

```
# Scan wider body of scanDict() for bl self-references
(lldb) disassemble --start-address 0x19768bd34 --count 200
(lldb) disassemble --start-address 0x19768bf34 --count 300
```

### F. lldb — Disassemble resizeIfNecessary() (Crash Function)

```
# resizeIfNecessary entry = Foundation_base + 0x715aec - 4 = Foundation_base + 0x715ae8
(lldb) disassemble --start-address 0x196fb9000+0x715ae8 --count 100
```

### G. lldb — Check Memory Region at Faulting Address

```
(lldb) memory region 0x16d65f910
# Output: [0x16d65f910-0x19524c000) ---   (no permissions = guard page)
```

### H. System Configuration

```bash
# Page size
sysctl hw.pagesize
# → 16384

# Kernel stack size
sysctl kern.stack_size
# → 16384

# ARM security features
sysctl hw.optional.arm.FEAT_PAuth    # → 1
sysctl hw.optional.arm.FEAT_FPAC     # → 1
sysctl hw.optional.arm.FEAT_BTI      # → 1
```

### I. Code Signing Analysis

```bash
# Entitlements
codesign -d --entitlements - /usr/libexec/sharingd

# Code signing details
codesign -dv /usr/libexec/sharingd
```

### J. Reproduction

```bash
# Trigger crash locally (macOS)
python3 reproduce_crash_002.py --local --mode single --depth 200

# Trigger crash remotely (iPhone over AWDL)
sudo python3 reproduce_crash_002.py --target fe80::XXXX --mode single --depth 200

# Find crash threshold
python3 reproduce_crash_002.py --local --mode scan
```

---

*Analysis performed on macOS 26.3 (25D125), Apple Silicon (M-series), 2026-02-23.*
*Foundation.framework UUID: D17BA2E6-FAB3-33AD-9F98-D4E65847EA65*
