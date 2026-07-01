# AirDrop Receive Function Analysis


> **Paper**: *Protocol Prying: Systematic Vulnerability Research in the Apple AirDrop and Android Quick Share Proximity Transfer Protocols*  
> **Venue**: WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)  
> **Authors**: Arash Ale Ebrahim, Nils Ole Tippenhauer

---

## Overview

The file receive functionality in AirDrop is primarily handled by `SDAirDropConnection` in `sharingd`. This document details the complete receive flow based on reverse engineering.

## Key Classes

### 1. SDAirDropConnection (Main Handler)
**Location:** sharingd binary
**Purpose:** Handles individual AirDrop connections, both sending and receiving

### 2. SDAirDropReceiveManager  
**Purpose:** Manages the receive operation lifecycle

### 3. SDAirDropCompressor
**Purpose:** Handles CPIO/gzip compression/decompression

### 4. SDAirDropReceiveHandler (Swift)
**Purpose:** Swift-based receive handler wrapping the ObjC implementation

## Complete Receive Flow

```
┌─────────────────────────────────────────────────────────────────┐
│  1. CONNECTION ESTABLISHED                                       │
│     - TLS handshake on port 8770 (iPhone) / 8771 (Mac)          │
│     - Self-signed certificates, no verification                  │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│  2. didReceiveRequest: (Entry Point)                             │
│     - Called for each HTTP request                               │
│     - Routes to appropriate handler based on path                │
└─────────────────────────────────────────────────────────────────┘
                              │
              ┌───────────────┼───────────────┐
              ▼               ▼               ▼
       /Discover           /Ask          /Upload
              │               │               │
              ▼               ▼               ▼
┌─────────────────┐  ┌─────────────────┐  ┌─────────────────┐
│parseDiscoverReq │  │ parseAskRequest │  │startReceivingBod│
│handleDiscoverReq│  │handleAskRequest │  │startReceivingFil│
│sendDiscoverResp │  │ sendAskResponse │  │sendUploadRespons│
└─────────────────┘  └─────────────────┘  └─────────────────┘
```

## Detailed Method Analysis

### Phase 1: Discovery (/Discover)

```objc
- (void)parseDiscoverRequest
```
- Parses incoming binary plist
- Extracts `SenderRecordData` (certificate/identity)

```objc
- (void)handleDiscoverRequest  
```
- Validates sender identity
- Checks if sender is in contacts (for "Contacts Only" mode)

```objc
- (void)sendDiscoverResponse:forKnownAlias:
```
- Sends response with:
  - `ReceiverComputerName`
  - `ReceiverModelName`  
  - `ReceiverRecordData` (our identity)

### Phase 2: Permission Request (/Ask)

```objc
- (BOOL)parseAskRequest
```
- Parses binary plist with file metadata:
  - `SenderComputerName`
  - `SenderModelName`
  - `BundleID`
  - `Files` array with:
    - `FileName`
    - `FileType` (UTI)
    - `FileSize`
    - `FileBomPath` (path in CPIO archive)
    - `FileIsDirectory`
  - `FileIcon` (PNG preview)

```objc
- (void)handleAskRequest
```
- Creates `SDAirDropPerson` for UI display
- Shows notification/popup to user
- **SECURITY CHECK**: Calls `senderIsTrusted:` and `senderIsBlocked`

```objc
- (void)sendAskResponse:
```
- Sends HTTP 200 (accept) or error (reject)

### Phase 3: File Transfer (/Upload)

```objc
- (BOOL)startReceivingBody:error:
```
- Prepares to receive HTTP body
- Sets up stream handlers

```objc
- (BOOL)startReceivingFile:error:
```
**KEY RECEIVE FUNCTION**
- Creates destination directory via `makeDestinationDirectory`
- Initializes `SDAirDropCompressor` for decompression
- Sets up read stream from network
- Begins file extraction

```objc
- (void)handleReadStreamEvent:event:
```
- Called repeatedly as data arrives
- Events: kCFStreamEventHasBytesAvailable, kCFStreamEventEndEncountered

```objc
- (void)finishOperation
```
- Called when transfer complete
- Moves files to final destination
- Sets file attributes (quarantine, spotlight metadata)

## Compression Handling (SDAirDropCompressor)

```objc
- (id)initWithReadStream:writeStream:
```
- Initializes with network read stream and file write stream

```objc
- (void)readIncomingChunk
```
- Reads chunk of compressed data from network

```objc
- (BOOL)executeReadWithAdaptiveCompression
```
**KEY DECOMPRESSION FUNCTION**
- Decompresses gzip data
- Extracts CPIO archive
- Writes files to disk

### Compression Types
From `compressionType` method:
- `extractCPIO` - CPIO newc archive
- `extractPKZip` - ZIP archive
- `compressCPIO` - For sending

## File Writing

Files are written via:
```objc
[NSFileManager createFileAtPath:contents:attributes:]
```

With attributes including:
- `LSQuarantineTypeAirDrop` - Quarantine flag
- Spotlight metadata via `setSpotlightMetadata:`

## Security Considerations

### Validation Methods
```objc
- (BOOL)senderIsTrusted:(id)arg1
- (BOOL)senderIsBlocked  
- (BOOL)senderIsMe
- (BOOL)thereIsEnoughFreeSpace
```

### Known Attack Vectors

1. **Path Traversal in FileBomPath**
   - CPIO archive contains relative paths
   - If not properly sanitized, could write outside destination

2. **Symlink Following**
   - CPIO supports symlinks
   - Could link to sensitive files

3. **Integer Overflow in FileSize**
   - Large values could cause issues in allocation

4. **Format String in SenderComputerName**
   - Used in UI/logging - if not sanitized, could leak info

## Tracing Commands

Run Frida tracer:
```bash
frida -n sharingd -l airdrop_receive_full.js
```

Then send a file via AirDrop to see the complete flow.

## File Locations

- Temporary: `/private/var/folders/.../com.apple.AirDrop/`
- Final: `~/Downloads/` (macOS) or app-specific (iOS)

## Key Plist Keys (from sharingd strings)

| Key | Type | Description |
|-----|------|-------------|
| SenderRecordData | Data | Certificate chain |
| SenderComputerName | String | Display name |
| SenderModelName | String | Device model |
| BundleID | String | Source app |
| Files | Array | File metadata |
| FileName | String | File name |
| FileSize | Integer | Size in bytes |
| FileBomPath | String | Path in archive |
| FileIcon | Data | PNG preview |
