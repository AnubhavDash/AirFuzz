# AirDrop Protocol Documentation


> **Paper**: *Protocol Prying: Systematic Vulnerability Research in the Apple AirDrop and Android Quick Share Proximity Transfer Protocols*  
> **Venue**: WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)  
> **Authors**: Arash Ale Ebrahim, Nils Ole Tippenhauer

---

## Overview

This document summarizes the AirDrop protocol based on reverse engineering of:
- **seregonwar/AirWin** - Rust implementation of AirDrop for Windows
- **sharingd** binary analysis from macOS
- Network packet captures

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                        AirDrop Protocol Stack                        │
├─────────────────────────────────────────────────────────────────────┤
│  Application Layer    │  /Discover, /Ask, /Upload HTTP endpoints    │
├───────────────────────┼─────────────────────────────────────────────┤
│  Presentation Layer   │  Binary Plist / JSON serialization          │
├───────────────────────┼─────────────────────────────────────────────┤
│  Security Layer       │  TLS 1.2/1.3 (self-signed certificates)     │
├───────────────────────┼─────────────────────────────────────────────┤
│  Transport Layer      │  TCP port 8770 (iPhone) / 8771 (Mac)        │
├───────────────────────┼─────────────────────────────────────────────┤
│  Network Layer        │  IPv6 Link-Local (fe80::)                   │
├───────────────────────┼─────────────────────────────────────────────┤
│  Discovery Layer      │  mDNS (_airdrop._tcp.local)                 │
├───────────────────────┼─────────────────────────────────────────────┤
│  Link Layer           │  AWDL / Wi-Fi Direct / BLE (proximity)      │
└─────────────────────────────────────────────────────────────────────┘
```

## mDNS Service Discovery

### Service Type
```
_airdrop._tcp.local.
```

### Standard Ports
- **iPhone**: 8770
- **Mac**: 8770 or 8771

### TXT Records (from AirWin apple_records.rs)

```rust
// Core AirDrop properties
"flags": "1019"              // 0x3FB - capability flags
"protocol_version": "2"
"service_id": "<12-char-hex>"
"service_type": "1"          // AirDrop service

// Device identification
"computerid": "<16-char-hex-uppercase>"
"systemid": "<UUID-uppercase>"
"machine_id": "<same as computerid>"
"model": "Macintosh"         // or "iPhone", "iPad"
"name": "<hostname>"
"system_version": "14.0"

// Capabilities
"supports_url": "1"
"supports_dvzip": "1"
"supports_dv": "1"
"supports_pipelining": "1"
"supports_mixed_types": "1"
"supports_contacts": "1"
"supports_discover": "1"
"supports_airdrop": "1"
"supports_sharing": "1"

// Transport
"supports_awdl": "1"
"supports_ble": "1"
"supports_wifi_direct": "1"

// Privacy
"phash": "<12-char-device-hash>"
"discoverable": "1"
"status_flags": "0x1"
```

### Flags Bitmap (0x3FB = 1019)
```
Bit 0: SUPPORTS_URL
Bit 1: SUPPORTS_DVZIP
Bit 2: SUPPORTS_PIPELINING
Bit 3: SUPPORTS_MIXED_TYPES
Bit 4: SUPPORTS_UNKNOWN1
Bit 5: SUPPORTS_UNKNOWN2
Bit 6: SUPPORTS_IRIS
Bit 7: SUPPORTS_DISCOVER_MAYBE
Bit 8: SUPPORTS_UNKNOWN3
Bit 9: SUPPORTS_ASSET_BUNDLE
```

## HTTP Protocol

### Connection Setup
1. Establish TCP connection to target's IPv6 link-local address
2. Perform TLS handshake (self-signed certificates, no verification)
3. Send HTTP/1.1 requests

### Endpoints

#### 1. POST /Discover
Exchange device capabilities and verify receiver identity.

**Request:**
```json
{
    "SenderComputerName": "MacBook-Pro",
    "SenderModelName": "Macintosh",
    "SenderID": "UUID",
    "SenderRecordData": null
}
```

**Response:**
```json
{
    "ReceiverComputerName": "iPhone",
    "ReceiverModelName": "iPhone12,1",
    "ReceiverMediaCapabilities": {
        "Version": 1,
        "Vendor": {
            "com.apple": {
                "OSVersion": [17, 0],
                "OSBuildVersion": "21A342"
            }
        }
    }
}
```

#### 2. POST /Ask
Request permission to send files.

**Request:**
```json
{
    "SenderComputerName": "MacBook-Pro",
    "SenderModelName": "Macintosh",
    "SenderID": "UUID",
    "BundleID": "com.apple.finder",
    "Files": [
        {
            "FileName": "document.pdf",
            "FileSize": 1048576,
            "FileType": "application/pdf",
            "FileIsDirectory": false,
            "FileBomPath": "document.pdf"
        }
    ],
    "ConvertMediaFormats": false,
    "SenderRecordData": null
}
```

**Response (Accepted):**
```json
{
    "ReceiverComputerName": "iPhone",
    "ReceiverModelName": "iPhone12,1"
}
```

**Response (Declined):**
- HTTP 403 Forbidden

#### 3. POST /Upload
Transfer file data as CPIO archive.

**Request Headers:**
```
POST /Upload HTTP/1.1
Host: AirDrop
Content-Type: application/x-cpio
Content-Encoding: gzip
Content-Length: <size>
```

**Request Body:**
- CPIO archive (newc format)
- Optionally gzip compressed

**Response:**
```
HTTP/1.1 200 OK
Content-Length: 0
```

## CPIO Archive Format

AirDrop uses CPIO "newc" format for file transfers.

### Header Structure (110 bytes ASCII)
```
Offset  Size  Field
0       6     Magic "070701"
6       8     inode
14      8     mode
22      8     uid
30      8     gid
38      8     nlink
46      8     mtime
54      8     filesize
62      8     devmajor
70      8     devminor
78      8     rdevmajor
86      8     rdevminor
94      8     namesize (including null terminator)
102     8     checksum (0 for newc)
```

### Archive Structure
```
[header][filename\0][padding][filedata][padding]
[header][filename\0][padding][filedata][padding]
...
[header]["TRAILER!!!\0"][padding]
```

- All numeric fields are 8-digit hex ASCII
- Padding after filename to 4-byte boundary
- Padding after file data to 4-byte boundary
- Final padding to 512-byte boundary

## Security Considerations

### TLS
- Self-signed certificates generated on-the-fly
- No hostname verification
- Certificate fingerprint may be used for device identity

### Authentication
- **Everyone mode**: No authentication required
- **Contacts Only**: Uses iCloud identity certificates
- **SenderRecordData**: Contains signed identity data for contacts

### Potential Attack Vectors

1. **Path Traversal**
   - Malicious filenames in /Ask or /Upload
   - CPIO paths outside destination directory

2. **DoS**
   - Large file size claims
   - Gzip bombs
   - Connection exhaustion

3. **Memory Corruption**
   - Malformed CPIO headers
   - Oversized fields
   - Integer overflows in size calculations

4. **Logic Bugs**
   - Duplicate file entries
   - Symlink following
   - Race conditions in file creation

## Implementation Files

### airdrop_client.py
Complete Python implementation with:
- mDNS discovery
- TLS connection handling
- /Discover, /Ask, /Upload protocol
- CPIO archive creation
- Fuzzing capabilities

### Usage

```bash
# Discover devices
python3 airdrop_client.py discover --timeout 30

# Test connection
python3 airdrop_client.py test -t fe80::1234:5678:abcd:ef01 -i awdl0

# Send file
python3 airdrop_client.py send -t fe80::... -f /path/to/file.pdf

# Fuzz target
python3 airdrop_client.py fuzz -t fe80::... 
```

## References

- https://github.com/seregonwar/AirWin
- https://github.com/seemoo-lab/opendrop
- Apple sharingd binary (macOS)
- AWDL protocol research by Milan Stute et al.
