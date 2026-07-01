# Frida Instrumentation Scripts


> **Paper**: *Protocol Prying: Systematic Vulnerability Research in the Apple AirDrop and Android Quick Share Proximity Transfer Protocols*  
> **Venue**: WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)  
> **Authors**: Arash Ale Ebrahim, Nils Ole Tippenhauer

---

This directory contains all Frida-based dynamic instrumentation scripts used in the paper.

---

## Auto-Accept Daemon (Required for Fuzzing)

| File | Description |
|------|-------------|
| `frida_auto_accept.js` | Frida JS gadget — hooks AirDrop accept/reject UI to always accept incoming transfers |
| `frida_auto_accept_daemon.py` | Python wrapper — attaches frida to `sharingd`, loads the JS gadget, keeps it alive |

**Usage** (on the target Mac, with frida-server running or SIP disabled):
```bash
python3 frida_auto_accept_daemon.py
# sharingd will now auto-accept all incoming AirDrop requests
# Run your fuzzer or PoC scripts from the attacker machine
```

---

## AirDrop Protocol Tracing (`airdrop-tracing/`)

These scripts hook into `sharingd` and `Sharing.framework` to trace the full protocol at runtime.

Key scripts:
- `airdrop_send_trace.js` / `airdrop_receive_trace.js` — trace the send/receive path end-to-end
- `trace_airdrop_http.js` / `trace_airdrop_http_v2.js` — trace all HTTP messages at the application layer
- `trace_ssl_keys.js` — extract TLS session keys for Wireshark decryption
- `trace_discovery.js` / `trace_advertisers.js` — trace BLE/mDNS discovery
- `hook_tls.js` / `hook_tls_v2.js` — hook TLS read/write to dump plaintext
- `trace_network_layer.js` — trace the NWConnection / Network.framework path

**Usage**:
```bash
frida -n sharingd -l airdrop-tracing/trace_airdrop_http.js
```

---

## Coverage Collection (`coverage/`)

| File | Description |
|------|-------------|
| `deep_strike_coverage.js` | Frida Stalker-based edge coverage for `sharingd` (used in AirFuzz) |
| `deep_strike_coverage_v6.js` | V6 variant with better thread filtering and dedup |

These scripts are loaded by `airfuzz/main.py` automatically when running with `--coverage`.

---

## Reference Documents

| File | Description |
|------|-------------|
| `RECEIVE_FUNCTION_ANALYSIS.md` | Full analysis of the file receive path in `sharingd` (function names, offsets, call graph) |
| `SEND_FUNCTION_ANALYSIS.md` | Full analysis of the file send path |
| `AIRDROP_OFFSETS.txt` | Memory offsets for key functions in `sharingd` 2060.80.31.1.2 (macOS 15.7.4 x86_64) |
