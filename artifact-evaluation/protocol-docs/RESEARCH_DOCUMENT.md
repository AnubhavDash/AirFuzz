# AirDrop Protocol Reverse Engineering — iOS 18 Compatibility


> **Paper**: *Protocol Prying: Systematic Vulnerability Research in the Apple AirDrop and Android Quick Share Proximity Transfer Protocols*  
> **Venue**: WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)  
> **Authors**: Arash Ale Ebrahim, Nils Ole Tippenhauer

---

## Complete Research Log: From Failure to Working File Transfer

**Date:** 2026  
**Target:** iOS 18.1 (iPhone "Arash's iPhone")  
**Platform:** macOS (Finder AirDrop as reference implementation)  
**Tools:** Python 3, Frida 17.3.2, zeroconf, sharingd disassembly, Wireshark

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Background & Starting Point](#2-background--starting-point)
3. [The Problem: iOS 18 Rejects Uploads](#3-the-problem-ios-18-rejects-uploads)
4. [Investigation Phase 1: TLS Client Certificates](#4-investigation-phase-1-tls-client-certificates)
5. [Investigation Phase 2: HTTP Framing & Headers](#5-investigation-phase-2-http-framing--headers)
6. [Investigation Phase 3: Capturing Real AirDrop Traffic](#6-investigation-phase-3-capturing-real-airdrop-traffic)
7. [Investigation Phase 4: Systematic Ask Plist Analysis](#7-investigation-phase-4-systematic-ask-plist-analysis)
8. [Investigation Phase 5: Connection Topology](#8-investigation-phase-5-connection-topology)
9. [Investigation Phase 6: sharingd Disassembly](#9-investigation-phase-6-sharingd-disassembly)
10. [Investigation Phase 7: Capturing Binary Plists from Real AirDrop](#10-investigation-phase-7-capturing-binary-plists-from-real-airdrop)
11. [The Breakthrough: TransferID Format](#11-the-breakthrough-transferid-format)
12. [Final Working Implementation](#12-final-working-implementation)
13. [Protocol Specification (iOS 18)](#13-protocol-specification-ios-18)
14. [Tools & Scripts Created](#14-tools--scripts-created)
15. [Appendix: Key Frida Scripts](#15-appendix-key-frida-scripts)
16. [Appendix: Failed Hypotheses Summary](#16-appendix-failed-hypotheses-summary)
17. [Appendix: File Inventory](#17-appendix-file-inventory)

---

## 1. Executive Summary

We reverse-engineered Apple's AirDrop protocol to build a Python script that sends files from macOS to iOS 18+ devices over AWDL (Apple Wireless Direct Link). 

**The core discovery:** iOS 18 requires specific plist field formats in the `/Ask` request that differ from iOS 16 and from all public documentation. Specifically:

- `TransferID` must be a **dictionary** `{"id": "<UUID>"}`, not a plain string
- `TransferType` must be a **dictionary** `{"files": {}}`, not an integer `0`
- `Items` must be an **empty list** `[]`
- `FileBomPath` must have a `./` prefix
- The Upload must occur on the **same TLS connection** as the Ask

Without the correct `TransferID` format, iOS 18 silently ignores all Upload requests — the Ask may return 200 OK, but no transfer popup appears, and Upload times out or gets RST.

**Result:** Working Python script `airdrop_ios18_sender.py` (644 lines) that reliably sends files to iOS 18 devices.

---

## 2. Background & Starting Point

### AirDrop Protocol Overview

AirDrop uses:
1. **AWDL (Apple Wireless Direct Link)** — a proprietary Wi-Fi protocol for peer discovery and data transfer via the `awdl0` interface
2. **BLE advertisements** — for initial device discovery signaling
3. **mDNS** — service announcement via `_airdrop._tcp.local.`
4. **HTTPS over AWDL** — for the actual file transfer protocol

### The Transfer Flow

```
Sender                          Receiver (iPhone)
  │                                  │
  │── mDNS scan ──────────────────→  │  (find device on _airdrop._tcp.local.)
  │                                  │
  │── TLS connect ─────────────────→ │  (port 8770 over awdl0)
  │── POST /Discover ──────────────→ │  (get receiver info)
  │←─ 200 OK + plist ──────────────  │
  │── close connection ────────────  │
  │                                  │
  │── TLS connect ─────────────────→ │  (NEW connection for Ask+Upload)
  │── POST /Ask ───────────────────→ │  (file metadata, show popup)
  │←─ 200 OK + plist ──────────────  │  (user accepted)
  │── POST /Upload ────────────────→ │  (SAME connection, CPIO+DVZip data)
  │←─ 200 OK ──────────────────────  │
  │── close connection ────────────  │
```

### Working Baseline: iOS 16

We had a working script (`airdrop_single_conn.py`, 528 lines) that could send files to an older iPhone running iOS 16.7.11 ("iPhone (65)" at `fe80::bce8:45ff:fe69:8e7c`). This script:

- Used separate TLS connections for Ask and Upload
- Used `Content-Length` encoding (not chunked)
- Used simple string values for TransferID
- Worked reliably for the old device

**The question:** Why does the same approach fail on iOS 18?

---

## 3. The Problem: iOS 18 Rejects Uploads

### Symptoms

When sending to iOS 18.1 ("Arash's iPhone" at `fe80::2075:20ff:fe1a:9ed8`):

1. `/Discover` — **works fine** (200 OK, returns device info)
2. `/Ask` — **returns 200 OK** (but no popup on iPhone, or popup then no transfer)
3. `/Upload` — **times out or gets connection reset** (iPhone silently ignores it)

### Initial Observations

- The iPhone's AirDrop sharing was set to "Everyone"
- TLS handshake completed successfully (TLS 1.3, `TLS_AES_256_GCM_SHA384`)
- The Discover response included valid fields: `ReceiverComputerName`, `IDSSessionID`, `ReceiverPseudonym`, etc.
- The Ask 200 response included fields like `ReceiverComputerName`
- But Upload always failed — timeout, RST, or silent ignore

---

## 4. Investigation Phase 1: TLS Client Certificates

### Hypothesis

Perhaps iOS 18 requires TLS mutual authentication (client certificates) that iOS 16 didn't require.

### Investigation

1. **Generated self-signed certificates** in `keys/` directory
2. **Tested client cert authentication** — loading cert/key into `ssl.SSLContext.load_cert_chain()`
3. **Examined real AirDrop via Frida** — hooked sharingd to check TLS parameters
4. **Result from Frida hooks:** `senderTLSCertDigest: <none>`, `success: true`

### Conclusion

**DISPROVED.** Real Finder AirDrop does NOT use TLS client certificates. The `senderTLSCertDigest` field in the receiver's processing is `<none>` even for successful transfers. Client certs are completely irrelevant.

### Scripts Created
- Various test scripts with `--client-cert` / `--client-key` options
- Certificate generation scripts

---

## 5. Investigation Phase 2: HTTP Framing & Headers

### Hypothesis

Maybe the HTTP headers or transfer encoding (chunked vs Content-Length) matter for iOS 18.

### Investigation

We created `hook_http_v2.js` — a Frida script that hooks `SSL_write` and `SSL_read` in sharingd to capture the exact HTTP bytes that real Finder AirDrop sends and receives.

#### Captured Real Finder AirDrop HTTP (Ask request):

```http
POST /Ask HTTP/1.1
User-Agent: AirDrop/1.0
Content-Type: application/octet-stream
Connection: keep-alive
Transfer-Encoding: chunked

185
<binary plist body in chunked encoding>
0

```

#### Key Differences Found Between Our Script and Real AirDrop:

| Header | Our Script | Real AirDrop |
|--------|-----------|--------------|
| `Host` | Present | **Absent** |
| `Accept` | Present (from http.client) | **Absent** |
| `Accept-Language` | Present | **Absent** |
| `Accept-Encoding` | Present | **Absent** |
| `Transfer-Encoding` | `Content-Length` | `chunked` |
| `User-Agent` | `AirDrop/1.0` | `AirDrop/1.0` |

### Testing

Created `test_framing.py` with variations:
1. **Chunked encoding** — no improvement
2. **Removed Host/Accept headers** — no improvement
3. **Exact header match** — no improvement

### Conclusion

**HTTP framing and headers are NOT the problem.** Both chunked and Content-Length work for Ask. The issue is in the plist body content.

### Scripts Created
- `hook_http_v2.js` — Frida SSL_write/SSL_read hook
- `test_framing.py` — HTTP framing variations test
- `test_auth_fields.py` — Header and auth field variations

---

## 6. Investigation Phase 3: Capturing Real AirDrop Traffic

### Approach

Using Frida to instrument sharingd (macOS AirDrop daemon, PID 14910), we captured the exact bytes flowing through TLS.

#### Frida Environment Notes

- **Frida 17.3.2** — critical compatibility note:
  - Must use `Module.findGlobalExportByName(name)` NOT `Module.findExportByName(null, name)` for global symbol lookups
  - No `TextDecoder` available in Frida's JavaScript runtime (use manual byte-to-char conversion)

#### hook_http_v2.js Results

Captured to `/tmp/hook_http_v2.txt`:

```
[WRITE → SSL_write] 218 bytes
POST /Ask HTTP/1.1
User-Agent: AirDrop/1.0
Content-Type: application/octet-stream
Connection: keep-alive
Transfer-Encoding: chunked

[WRITE → SSL_write] 397 bytes (chunked body)
185
<binary plist>
0

[READ ← SSL_read] HTTP/1.1 200 OK
Content-Length: 176

<binary plist response>
```

But we could only see the HTTP layer, not the raw binary plist content in a parseable form. We needed the actual binary plist bytes.

---

## 7. Investigation Phase 4: Systematic Ask Plist Analysis

### Hypothesis

The plist body of the `/Ask` request must contain specific fields in specific formats.

### Known Working Format (iOS 16)

```python
ask_plist = {
    "SenderComputerName": "Mac",
    "BundleID": "com.apple.finder",
    "SenderModelName": "MacBook Pro",
    "SenderID": "486ac2a94ac6",
    "ConvertMediaFormats": False,
    "Files": [{
        "FileName": "photo.png",
        "FileType": "public.data",
        "FileSize": 12345,
        "FileBomPath": "photo.png",
        "FileIsDirectory": False,
        "ConvertMediaFormats": False,
    }],
}
```

### Tested Additions

Created `test_ask_systematic.py` and `test_ask_plist.py` to systematically add fields that we saw in documentation or captured HTTP:

1. **TransferID as string:** `"TransferID": "7B3B0F5E-..."` — Ask returns 200 but no popup
2. **TransferType as integer:** `"TransferType": 0` — no change
3. **Items list:** `"Items": [{"..."}]` — no change
4. **SenderIdentityAuthTag:** empty bytes — no change
5. **Various combinations** — nothing worked

### Key Observation

When we added TransferID as a plain UUID string, the Ask still returned 200 OK, but the iPhone never showed the accept/decline popup. The Ask was being silently accepted/ignored by the protocol layer without reaching the UI.

### Scripts Created
- `test_ask_quick.py` — Quick Ask field testing
- `test_ask_systematic.py` — Systematic field combination testing  
- `test_ask_plist.py` — Individual field testing
- `test_critical.py` — Critical field isolation

---

## 8. Investigation Phase 5: Connection Topology

### Hypothesis

Perhaps Ask and Upload must be on the same TLS connection (connection reuse).

### Investigation

Created `test_full_transfer.py` with multiple test cases:

| Test | Configuration | Result |
|------|-------------|--------|
| A | Ask + Upload on SAME connection | Times out (Ask format still wrong at this point) |
| B | Ask + Upload on SEPARATE connections | Connection reset on Upload |
| C | Upload ONLY (no Ask) | Times out |
| D | Fresh Discover (sanity check) | 200 OK ✓ |

### Key Finding

**Test B (separate connections) actively gets RST** while Test A (same connection) at least times out gracefully. This strongly suggested same-connection is required, which was later confirmed.

### Other Connection Tests

- **TLS Session Resumption:** Tested whether the Upload connection needs to resume the Ask TLS session. Result: TLS 1.3, server doesn't support session resumption. Not relevant.
- **IDSSessionID as TransferID:** Tried using the IDSSessionID from the Discover response as the TransferID. No improvement.
- **TotalBytes header:** Tested adding `TotalBytes: <size>` header to Upload. With wrong Ask format, this caused an active TCP RST (interesting — the server validates more strictly when TotalBytes is present).

### Scripts Created
- `test_full_transfer.py` — Multi-variant transfer test
- `test_separate_conn.py` — Separate vs same connection
- `test_tls_resume.py` — TLS session resumption
- `test_ids_session.py` — IDSSessionID correlation
- `test_server_behavior.py` — Server behavior probing

---

## 9. Investigation Phase 6: sharingd Disassembly

### Approach

Disassembled the macOS `sharingd` binary to find protocol validation logic.

### Key Strings Found

```
"No ASK request before UPLOAD"
"HELLO request present"
"Receiver does not support HELLO, skipping"
"invalid TransferID"
"invalid TransferType"
```

### HELLO Endpoint

Found references to a `/Hello` handshake in the disassembly. Tested:

```python
conn.post("/Hello", plistlib.dumps({}, fmt=plistlib.FMT_BINARY))
# Result: Timeout — iPhone doesn't respond to /Hello
```

The disassembly comment "Receiver does not support HELLO, skipping" confirms this is an optional macOS-to-macOS handshake that iOS devices don't implement.

### TransferID Validation

The disassembly showed TransferID validation code but the exact expected format wasn't clear from static analysis alone. We needed to capture the actual binary plist from a working transfer.

---

## 10. Investigation Phase 7: Capturing Binary Plists from Real AirDrop

### The Critical Frida Script: hook_dump_full.js

We created `hook_dump_full.js` to capture the complete binary plist bodies from a real Finder AirDrop transfer. This script:

1. Hooks `SSL_write` to capture HTTP request bodies (chunked decoding)
2. Accumulates chunked data across multiple `SSL_write` calls
3. Detects `/Ask` and `/Upload` paths from HTTP headers
4. Saves raw binary plist to `/tmp/real_ask_raw.bin`
5. Saves raw DVZip upload to `/tmp/real_upload_raw.bin`

### Capture Procedure

```bash
# Terminal 1: Attach Frida to sharingd
frida -p 14910 -l hook_dump_full.js

# Terminal 2: (User performs real AirDrop from Finder to iPhone)
# Finder → AirDrop → drag file → accept on iPhone

# After transfer completes:
ls -la /tmp/real_ask_raw.bin   # 585 bytes
ls -la /tmp/real_upload_raw.bin # 76166 bytes
```

### Decoding the Captured Ask Plist

```python
import plistlib
data = open("/tmp/real_ask_raw.bin", "rb").read()
plist = plistlib.loads(data)

# Result:
{
    'BundleID': 'com.apple.finder',
    'ConvertMediaFormats': False,
    'Files': [{
        'FileBomPath': './IMG_0049.HEIC',        # ← NOTE: ./ prefix!
        'FileIsDirectory': False,
        'FileName': 'IMG_0049.HEIC',
        'FileSize': 141853,
        'FileType': 'public.heic',
        'ShouldConvertMediaFormats': False,       # ← NOTE: "Should" prefix!
    }],
    'Items': [],                                   # ← NOTE: empty list!
    'SenderComputerName': "Arash's MacBook Pro",
    'SenderID': '486ac2a94ac6',
    'SenderIdentityAuthTag': b'\x0cPK',           # ← NOTE: only 3 bytes!
    'SenderModelName': 'MacBook Pro',
    'TransferID': {'id': 'A3F34E01-...'},          # ← THE KEY: it's a DICT!
    'TransferType': {'files': {}},                  # ← THE KEY: it's a DICT!
}
```

### **The Smoking Gun**

| Field | What We Sent | What Real AirDrop Sends |
|-------|-------------|------------------------|
| **TransferID** | `"A3F34E01-..."` (string) | `{"id": "A3F34E01-..."}` (dict) |
| **TransferType** | `0` (integer) | `{"files": {}}` (dict) |
| **Items** | Not included / `[{...}]` | `[]` (empty list) |
| **FileBomPath** | `"photo.png"` | `"./photo.png"` (./ prefix) |
| **Files[].ConvertMediaFormats** | `ConvertMediaFormats` | `ShouldConvertMediaFormats` |
| **SenderIdentityAuthTag** | Not included | `b'\x0cPK'` (3 bytes) |

**TransferID as a dictionary was the root cause of all failures.** Without a valid TransferID that iOS 18 can parse, the receiver cannot correlate the Upload request with the Ask request, so Upload is silently dropped.

---

## 11. The Breakthrough: TransferID Format

### Verification Testing

Created `test_real_format.py` with 5 variants to confirm which fields matter:

| Variant | Changes | Result |
|---------|---------|--------|
| 1 | TransferID as dict only | **200 OK** ✓ |
| 2 | TransferID + TransferType as dicts | **200 OK** ✓ |
| 3 | All fields (TransferID, TransferType, Items, FileBomPath, ShouldConvert) | **200 OK** ✓ |
| 4 | TransferID as string (old format) | 200 OK but no popup |
| 5 | Same as variant 3 + Upload | **Ask 200 + Upload 200** ✓ |

### Full Transfer Test

```
Test A: Ask + Upload (same connection)
  Ask → 200 OK ✓
  Upload → 200 OK ✓  ← FIRST SUCCESSFUL UPLOAD!
  
Test B: Ask + Upload (separate connections)
  Ask → 200 OK ✓
  Upload → Connection closed  ← Confirms same-connection requirement
```

### Why TransferID Format Matters

In binary plist format, a string and a dict serialize very differently:

**String TransferID (WRONG for iOS 18):**
```xml
<key>TransferID</key>
<string>A3F34E01-1234-5678-ABCD-EF0123456789</string>
```

**Dict TransferID (CORRECT for iOS 18):**
```xml
<key>TransferID</key>
<dict>
    <key>id</key>
    <string>A3F34E01-1234-5678-ABCD-EF0123456789</string>
</dict>
```

iOS 18's sharingd expects to look up `TransferID["id"]` to extract the UUID. When it receives a plain string, the lookup fails, and the transfer is silently discarded.

### Upload Headers

The captured real Upload also revealed required HTTP headers:

```http
POST /Upload HTTP/1.1
User-Agent: AirDrop/1.0
TransferID: A3F34E01-1234-5678-ABCD-EF0123456789
TotalBytes: 0
Content-Type: application/x-dvzip
Connection: keep-alive
Content-Length: 76166
```

Note: `TotalBytes: 0` is always 0 (not the actual size). The `TransferID` header must match the UUID inside the Ask plist's `TransferID.id` field.

---

## 12. Final Working Implementation

### airdrop_ios18_sender.py (644 lines)

The final working script implements:

#### Connection Management
```python
class AWDLConn:
    """Raw TLS over AWDL with atomic HTTP writes."""
    # - TLS 1.3, no client certs, no hostname verification
    # - SO_RECV_ANYIF for AWDL interface binding
    # - TCP_NODELAY for minimal latency
    # - Atomic sendall() to avoid TCP fragmentation issues
    # - Chunked and Content-Length encoding support
```

#### Ask Plist (Correct Format)
```python
ask_plist = {
    "TransferID": {"id": transfer_id},        # DICT, not string
    "TransferType": {"files": {}},              # DICT, not integer
    "SenderComputerName": "Mac",
    "BundleID": "com.apple.finder",
    "SenderModelName": "MacBook Pro",
    "SenderID": "486ac2a94ac6",
    "ConvertMediaFormats": False,
    "Files": [{
        "FileName": filename,
        "FileType": "public.data",
        "FileSize": len(filedata),
        "FileBomPath": f"./{filename}",         # ./ prefix
        "FileIsDirectory": False,
        "ShouldConvertMediaFormats": False,     # "Should" prefix
    }],
    "Items": [],                                # Empty list
}
```

#### Upload (Same Connection)
```python
upload_headers = {
    "TotalBytes": "0",                # Always 0
    "TransferID": transfer_id,        # UUID string matching Ask
}
conn.post("/Upload", upload_data,
          content_type="application/x-dvzip",
          extra_headers=upload_headers,
          chunked=False)              # Content-Length encoding
```

#### Payload Format
```
CPIO (odc format) → DVZip compression
  Entry 1: "."           (root directory, mode 040755)
  Entry 2: "./filename"  (file data, mode 0100644)  
  Entry 3: "TRAILER!!!"  (terminator)
```

DVZip = `[4-byte BE length][zlib chunk]...` with 64KB chunks.

### Usage

```bash
# Scan and send (interactive)
python3 airdrop_ios18_sender.py -f photo.png

# Direct send to known IP
python3 airdrop_ios18_sender.py -i fe80::2075:20ff:fe1a:9ed8 -f photo.png

# Scan only (10 second default)
python3 airdrop_ios18_sender.py --scan

# Scan with custom duration
python3 airdrop_ios18_sender.py --scan --duration 15

# Debug mode (dump payloads to /tmp)
python3 airdrop_ios18_sender.py -i <ip> -f photo.png --dump
```

### Confirmed Working Transfer

```
============================================================
  AirDrop → test (12 bytes)
  To: Arash's iPhone  [fe80::2075:20ff:fe1a:9ed8:8770]
============================================================

[1/3] Discover...
  → Arash's iPhone

[*] Pre-building Upload payload...
  CPIO: 290 bytes → DVZip: 130 bytes

[*] Opening shared TLS connection...
  Connected.

[2/3] Ask — tap ACCEPT on Arash's iPhone...
  → Status: 200
  → ACCEPTED!

[3/3] Upload (same connection, immediate)...
  → Status: 200

  ✅ Sent to Arash's iPhone!
```

---

## 13. Protocol Specification (iOS 18)

### Network Layer

| Property | Value |
|----------|-------|
| Interface | `awdl0` (Apple Wireless Direct Link) |
| Socket Option | `SO_RECV_ANYIF` (0x1104) for AWDL binding |
| Address Family | IPv6 link-local (`fe80::`) |
| Default Port | 8770 |
| TLS Version | 1.3 |
| Cipher Suite | `TLS_AES_256_GCM_SHA384` |
| Client Certificates | **Not required** |
| ALPN | None |

### Service Discovery

| Property | Value |
|----------|-------|
| Protocol | mDNS/DNS-SD |
| Service Type | `_airdrop._tcp.local.` |
| Discovery Library | zeroconf (Python) with `apple_p2p=True` |
| Properties | `flags` field indicates sharing mode |

### HTTP Protocol

All requests use `HTTP/1.1` with `User-Agent: AirDrop/1.0`.

#### POST /Discover
- **Purpose:** Get receiver info (name, capabilities)
- **Connection:** Throwaway (close after response)
- **Request Body:** Empty binary plist `{}`
- **Response:** Binary plist with `ReceiverComputerName`, `ReceiverModelName`, `IDSSessionID`, etc.

#### POST /Ask
- **Purpose:** Request permission to send file(s), show accept/decline popup
- **Connection:** Shared with Upload (keep-alive)
- **Content-Type:** `application/octet-stream`
- **Transfer-Encoding:** `chunked` (real AirDrop) or `Content-Length` (both work)
- **Request Body:** Binary plist (see format above)
- **Response:** 200 OK with binary plist on accept; timeout on decline

#### POST /Upload  
- **Purpose:** Send file data after Ask accepted
- **Connection:** MUST be same connection as Ask
- **Content-Type:** `application/x-dvzip`
- **Extra Headers:** `TransferID: <UUID>`, `TotalBytes: 0`
- **Transfer-Encoding:** `Content-Length` (real AirDrop uses this for Upload)
- **Request Body:** DVZip-compressed CPIO archive
- **Response:** 200 OK on success

### Ask Plist Schema (iOS 18)

```
TransferID: dict
  id: string (UUID, uppercase)
TransferType: dict  
  files: dict (empty)
SenderComputerName: string
BundleID: string ("com.apple.finder")
SenderModelName: string  
SenderID: string (hex MAC-like identifier)
ConvertMediaFormats: bool (false)
SenderIdentityAuthTag: data (optional, 3 bytes for non-contact)
Files: array of dict
  FileName: string
  FileType: string (UTI, e.g. "public.data", "public.heic")
  FileSize: integer
  FileBomPath: string ("./filename" — must have ./ prefix)
  FileIsDirectory: bool
  ShouldConvertMediaFormats: bool
Items: array (empty for file transfers)
```

### DVZip Format

```
Repeat until EOF:
  [4 bytes, big-endian] compressed_chunk_length
  [compressed_chunk_length bytes] zlib-compressed data
  
Original data is split into 64KB chunks before compression.
Each chunk is independently zlib-compressed at level 6.
```

### CPIO Format (odc)

AirDrop uses the "odc" (old character) CPIO format with 76-byte ASCII headers:

```
070707              magic (6 bytes)
%06o dev            device number
%06o ino            inode number  
%06o mode           file mode
%06o uid            user ID (501)
%06o gid            group ID (20)
%06o nlink          number of links
%06o rdev           device type
%011o mtime         modification time
%06o namesize       filename length (including null)
%011o filesize      file data length
<name\0>            filename (null-terminated)
<filedata>          file contents
```

Required entries: `.` (root dir), `./filename` (file), `TRAILER!!!` (terminator).

---

## 14. Tools & Scripts Created

### Core Scripts

| Script | Purpose | Status |
|--------|---------|--------|
| `airdrop_ios18_sender.py` | Main iOS 18 AirDrop sender | ✅ Working |
| `airdrop_single_conn.py` | Original iOS 16 sender (reference) | ✅ Working (old iOS) |

### Frida Instrumentation Scripts

| Script | Purpose | Key Findings |
|--------|---------|-------------|
| `hook_dump_full.js` | Capture full binary Ask/Upload from real AirDrop | Revealed TransferID dict format |
| `hook_http_v2.js` | Capture HTTP bytes via SSL_write/SSL_read | Showed header differences |
| `frida_airdrop.js` | Initial AirDrop tracing | Connection flow |
| `frida_airdrop_v2.js` | Enhanced tracing | ... |
| `frida_enum.js` / `frida_enum2.js` | Class/method enumeration | sharingd internals |
| `trace_*.js` (20+ scripts) | Various protocol tracing | Protocol details |

### Test Scripts

| Script | What Was Tested | Result |
|--------|----------------|--------|
| `test_real_format.py` | Correct vs incorrect plist format | Confirmed dict format required |
| `test_full_transfer.py` | Same vs separate connection for Upload | Same connection required |
| `test_ask_systematic.py` | Systematic field addition/removal | TransferID format is key |
| `test_ask_plist.py` | Individual plist field testing | ... |
| `test_framing.py` | Chunked vs Content-Length encoding | Both work |
| `test_auth_fields.py` | Auth-related fields | Not required for "Everyone" |
| `test_tls_resume.py` | TLS session resumption | Not supported |
| `test_server_behavior.py` | Server response to various inputs | ... |
| `test_separate_conn.py` | Connection separation testing | Separate = fail |
| `test_ids_session.py` | IDSSessionID as TransferID | Doesn't help |
| `test_hello.py` | /Hello endpoint testing | iOS doesn't support it |
| `decode_caps.py` | Discover response capabilities | Decoded flag values |
| `test_discover_detail.py` | Detailed Discover analysis | Full response fields |

### Utility Scripts

| Script | Purpose |
|--------|---------|
| `extract_dvzip.py` | Parse and decompress DVZip archives |
| `analyze_dvzip.py` | Analyze DVZip structure |
| `scan.sh` | Quick mDNS scan wrapper |
| `start_airdrop_server.sh` | Start receiver server |

---

## 15. Appendix: Key Frida Scripts

### hook_dump_full.js (Core Capture Script)

This script was the key to the breakthrough. It captures the complete binary plist body from real Finder AirDrop transfers by:

1. Hooking `SSL_write` in libboringssl
2. Parsing HTTP chunked encoding on-the-fly
3. Detecting Ask/Upload paths from HTTP headers
4. Accumulating chunked body data across multiple write calls
5. Writing complete binary bodies to `/tmp/real_ask_raw.bin` and `/tmp/real_upload_raw.bin`

**Usage:**
```bash
frida -p $(pgrep sharingd) -l hook_dump_full.js
# Then perform a real AirDrop from Finder
```

### hook_http_v2.js (HTTP Layer Capture)

Captures raw HTTP request/response bytes flowing through TLS, useful for seeing exact headers.

**Key output format:**
```
[WRITE → SSL_write] <N> bytes
<raw HTTP bytes>

[READ ← SSL_read] <N> bytes  
<raw HTTP bytes>
```

---

## 16. Appendix: Failed Hypotheses Summary

### Hypothesis → Test → Result

1. **"iOS 18 requires TLS client certificates"**
   - Test: Generated certs, loaded into TLS context
   - Result: ❌ Real AirDrop shows `senderTLSCertDigest: <none>`
   - Conclusion: Client certs not needed

2. **"HTTP headers must match exactly (no Host, no Accept)"**
   - Test: Removed all extra headers, matched Finder exactly
   - Result: ❌ No improvement
   - Conclusion: Headers don't matter

3. **"Must use chunked Transfer-Encoding"**
   - Test: Switched to chunked encoding
   - Result: ❌ Both chunked and Content-Length work
   - Conclusion: Encoding doesn't matter

4. **"TransferID must be a UUID string"**
   - Test: Added TransferID as plain string
   - Result: ❌ Ask 200 but no popup, Upload ignored
   - Conclusion: String format is WRONG

5. **"Upload needs separate connection"**
   - Test: Used separate connection for Upload
   - Result: ❌ Connection reset
   - Conclusion: Must use same connection

6. **"TLS session resumption needed"**
   - Test: Attempted session resumption
   - Result: ❌ Server doesn't support it (TLS 1.3)
   - Conclusion: Not relevant

7. **"IDSSessionID should be used as TransferID"**
   - Test: Used Discover's IDSSessionID
   - Result: ❌ No improvement
   - Conclusion: TransferID is independently generated

8. **"/Hello handshake required first"**
   - Test: Sent POST /Hello with empty plist
   - Result: ❌ Timeout (iOS doesn't support /Hello)
   - Conclusion: Hello is macOS-only, optional

9. **"SenderIdentityAuthTag is required"**
   - Test: Omitted vs included
   - Result: ❌ Not required for "Everyone" mode
   - Conclusion: Only needed for contact-restricted sharing

10. **"TransferID must be a dict with 'id' key"**
    - Test: Changed TransferID from string to `{"id": "UUID"}`
    - Result: ✅ **Ask shows popup, Upload succeeds!**
    - Conclusion: **THIS WAS THE ROOT CAUSE**

---

