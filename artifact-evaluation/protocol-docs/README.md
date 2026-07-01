# Protocol Documentation


> **Paper**: *Protocol Prying: Systematic Vulnerability Research in the Apple AirDrop and Android Quick Share Proximity Transfer Protocols*  
> **Venue**: WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)  
> **Authors**: Arash Ale Ebrahim, Nils Ole Tippenhauer

---

Reverse-engineered documentation of the AirDrop and Quick Share protocols.

---

## Files

| File | Description |
|------|-------------|
| `AIRDROP_PROTOCOL.md` | AirDrop 7-layer protocol stack — full technical specification derived from static and dynamic analysis of `sharingd` and `Sharing.framework` |
| `RESEARCH_DOCUMENT.md` | Complete reverse engineering notes: HTTP endpoints, binary plist structures, CPIO/DVZip encoding, BLE advertisement format, TXT record keys |
| `VULNERABILITY_CLASSIFICATION.md` | CWE classification of all six vulnerabilities |
| `VULN_REPORT_COMPREHENSIVE.md` | Comprehensive vulnerability report covering attack surface, proof-of-concept details, and mitigations |

---

## AirDrop HTTP Endpoints (Summary)

The following HTTP endpoints are exposed by `sharingd` on port 8770 over TLS (self-signed, no client cert):

| Endpoint | Method | Description | Auth required |
|----------|--------|-------------|---------------|
| `/Discover` | POST | BLE handshake + capability exchange | No |
| `/Ask` | POST | Transfer request (filename, size, type) | No |
| `/Upload` | POST | File upload (multipart/form-data, DVZip+CPIO) | Ask must succeed |
| `/AskUnknown` | POST | Transfer from unknown device | No |
| `/Cancel` | POST | Cancel in-progress transfer | No |

All endpoints are reachable from any device within AWDL range — there is no IP-layer access control.

---

## Quick Share Protocol (Summary)

Quick Share (Samsung Android + Google Windows) uses:
- **Discovery**: BLE advertisement + NFC
- **Transport**: Wi-Fi Direct (P2P) with TCP
- **Framing**: Protocol Buffers (`OfflineFrame` / `V1Frame` wrappers)
- **Security**: UKEY2 handshake (Diffie-Hellman key agreement) + D2D `SecureMessage` encryption

The full state machine is documented in the paper (Figure 2).
