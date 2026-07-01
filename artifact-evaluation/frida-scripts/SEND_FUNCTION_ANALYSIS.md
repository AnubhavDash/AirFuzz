# AirDrop Send Function Analysis


> **Paper**: *Protocol Prying: Systematic Vulnerability Research in the Apple AirDrop and Android Quick Share Proximity Transfer Protocols*  
> **Venue**: WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)  
> **Authors**: Arash Ale Ebrahim, Nils Ole Tippenhauer

---

## Overview

The file send functionality in AirDrop is primarily handled by `SDAirDropClient` in `sharingd`. This document details the complete send flow based on reverse engineering.

## Key Classes

### 1. SDAirDropClient (Main Sender)
**Location:** sharingd binary  
**Purpose:** Handles outgoing AirDrop file transfers

### 2. SDAirDropSendStateMachine (Swift)
**Purpose:** State machine for send operations

### 3. SDAirDropCompressor  
**Purpose:** Creates compressed CPIO archives for sending

### 4. SDAirDropFileZipper
**Purpose:** Zips files before sending

## Complete Send Flow

```
┌─────────────────────────────────────────────────────────────────┐
│  1. USER SELECTS FILE TO SHARE                                  │
│     - Finder/App calls sharingd via XPC                         │
│     - Items and target person passed in                         │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│  2. initWithPerson:items:forDiscovery:                          │
│     - Creates SDAirDropClient instance                          │
│     - Stores target person and items to send                    │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│  3. startSending                                                 │
│     - Begins the send operation                                  │
│     - Calls validateAirDropItemsWithCompletionHandler:          │
│     - Resolves Bonjour service to get IP/port                   │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│  4. sendRequest: (POST /Discover)                                │
│     - discoverBodyDataInFormat: creates plist                   │
│     - Sends SenderRecordData (identity)                         │
│     - parseDiscoverResponse: handles reply                      │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│  5. sendRequest: (POST /Ask)                                     │
│     - askBodyDataInFormat: creates plist with file metadata     │
│     - Includes FileIcon, Files array, SenderComputerName       │
│     - Waits for receiver to Accept/Decline                      │
│     - parseAskResponse: handles reply                           │
└─────────────────────────────────────────────────────────────────┘
                              │
           ┌──────────────────┴──────────────────┐
           ▼                                      ▼
      [ACCEPTED]                             [DECLINED]
           │                                      │
           ▼                                      ▼
┌─────────────────┐                    ┌─────────────────┐
│  6. startZipping│                    │ finishOperation │
│  Create CPIO    │                    │ (with error)    │
└─────────────────┘                    └─────────────────┘
           │
           ▼
┌─────────────────────────────────────────────────────────────────┐
│  7. sendRequest: (POST /Upload)                                  │
│     - Streams gzipped CPIO archive                              │
│     - URLSession:task:didSendBodyData:... tracks progress       │
│     - notifyClientOfBytesCopied:timeRemaining:                  │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│  8. didFinishLoading / finishOperation                          │
│     - Transfer complete                                          │
│     - Cleanup resources                                          │
└─────────────────────────────────────────────────────────────────┘
```

## Detailed Method Analysis

### Initialization

```objc
- (id)initWithPerson:items:forDiscovery:
```
- Creates client with target person (from discovery)
- Stores items (files/URLs) to send
- Sets up delegates and observers

### Starting Transfer

```objc
- (void)startSending
```
- Entry point for send operation
- Resolves Bonjour service if needed
- Calls `validateAirDropItemsWithCompletionHandler:`
- Proceeds to discover phase

```objc
- (void)validateAirDropItemsWithCompletionHandler:
```
- Validates items can be sent via AirDrop
- Checks file permissions
- Prepares item metadata

### Discovery Phase

```objc
- (NSData *)discoverBodyDataInFormat:
```
- Creates plist for /Discover request:
```
{
    "SenderRecordData": <certificate data>
}
```

```objc
- (void)parseDiscoverResponse:
```
- Parses receiver's response
- Extracts ReceiverComputerName, ReceiverModelName
- Validates receiver identity

### Ask Phase

```objc
- (NSData *)askBodyDataInFormat:
```
- Creates plist for /Ask request:
```
{
    "SenderComputerName": "MacBook Pro",
    "SenderModelName": "MacBookPro18,1",
    "BundleID": "com.apple.finder",
    "Files": [
        {
            "FileName": "document.pdf",
            "FileType": "com.adobe.pdf",
            "FileSize": 12345,
            "FileBomPath": "document.pdf",
            "FileIsDirectory": false
        }
    ],
    "FileIcon": <PNG data>,
    "ConvertMediaFormats": false
}
```

```objc
- (NSString *)askRequestClientBundleID
```
- Returns bundle ID of the sending application

```objc
- (void)parseAskResponse:
```
- Parses HTTP response
- HTTP 200 = accepted
- Other = rejected

### Upload Phase

```objc
- (void)startZipping
```
- Initiates CPIO archive creation
- Uses SDAirDropCompressor or SDAirDropFileZipper

```objc
- (void)sendRequest:
```
- Sends the /Upload request
- Streams the gzipped CPIO body

### NSURLSession Delegate Methods

```objc
- (void)URLSession:dataTask:didReceiveResponse:completionHandler:
```
- Handles HTTP response headers

```objc
- (void)URLSession:task:didSendBodyData:totalBytesSent:totalBytesExpectedToSend:
```
- Tracks upload progress
- Calls `notifyClientOfBytesCopied:timeRemaining:`

```objc
- (void)URLSession:task:didCompleteWithError:
```
- Called when request completes
- Routes to didFinishLoading or didFail:

### Completion

```objc
- (void)didFinishLoading
```
- Successful transfer completion

```objc
- (void)finishOperation
```
- Final cleanup
- Releases resources

## CPIO Archive Creation

The send process creates a CPIO newc archive:

1. **File Enumeration**: `appendFileURL:withBase:toItems:`
2. **Compression**: SDAirDropCompressor handles gzip
3. **Streaming**: Data streamed via URLSession body stream

### Archive Format
```
[GZIP Header]
  [CPIO newc Header] (110 bytes)
  [Filename + NUL]
  [Padding to 4-byte boundary]
  [File contents]
  [Padding to 4-byte boundary]
  ... (repeat for each file)
  [TRAILER!!! entry]
[GZIP Footer]
```

## Security Considerations

### Sender Identity
```objc
- (void)addHashesAndValidationRecordToRequest:
```
- Adds cryptographic validation to requests
- Includes hash of sender identity

### TLS Configuration
```objc
- (SecTrustRef)secTrustRef
- (void)URLSession:didReceiveChallenge:completionHandler:
```
- Handles TLS challenges
- Validates receiver certificate (if enabled)

### Metadata Handling
```objc
- (NSDictionary *)whereFromInfo
- (void)setSpotlightMetadata:
```
- Sets quarantine attributes
- Adds Spotlight metadata

## Tracing Send Operations

Run Frida tracer:
```bash
frida -n sharingd -l airdrop_send_trace.js
```

Then share a file via AirDrop to see the complete flow.

## Key Methods Summary

| Method | Purpose |
|--------|---------|
| `initWithPerson:items:forDiscovery:` | Initialize with target and files |
| `startSending` | Begin send operation |
| `discoverBodyDataInFormat:` | Create /Discover plist |
| `askBodyDataInFormat:` | Create /Ask plist with file metadata |
| `startZipping` | Create CPIO archive |
| `sendRequest:` | Send HTTP request |
| `URLSession:task:didSendBodyData:...` | Track upload progress |
| `finishOperation` | Complete transfer |

## Related Classes

- **SDAirDropFileZipper**: Creates ZIP archives for certain transfers
- **SDAirDropCompressor**: Handles gzip compression
- **SFBOMCopier**: Low-level CPIO/BOM handling (in Sharing.framework)
