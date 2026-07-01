# V6 — Google Quick Share for Windows Use-After-Free (Endpoint Lifecycle)


> **Paper**: *Protocol Prying: Systematic Vulnerability Research in the Apple AirDrop and Android Quick Share Proximity Transfer Protocols*  
> **Venue**: WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)  
> **Authors**: Arash Ale Ebrahim, Nils Ole Tippenhauer

---

**CVE**: Pending (Google VRP acknowledgement received)  
**CWE**: CWE-416 (Use After Free)  
**CVSS**: 8.1 (AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H)  
**Paper section**: §5.3

---

## Vulnerability Description

Google Quick Share for Windows manages active transfer endpoints in a shared map, accessed concurrently from multiple threads. When two connections arrive simultaneously with colliding endpoint identifiers (e.g., two devices with the same Bluetooth MAC in a spoofed scenario, or a rapid disconnect/reconnect), a race condition allows one thread to free an endpoint object while another thread holds a raw pointer to it.

The freed endpoint object may contain:
- Active encryption keys (Curve25519 session key, HKDF-derived D2D encryption keys)
- Open file descriptors and active network sockets
- Callbacks and function pointers (vtable entries on Windows heap)

This makes the UAF a potential path to code execution on Windows (see paper §8.5 Future Work — we did not escalate to code execution).

**Root cause**: The endpoint map and endpoint objects lack a unified locking strategy. Endpoint insertion, lookup, and deletion are individually synchronized but not as an atomic unit. Deallocation of endpoint objects is not deferred until all in-flight operations on the object complete.

---

## Analysis Materials

Analysis was performed via static analysis of the Google Quick Share Windows binary (`nearby_sharing.exe`) using IDA Pro and WinDbg.

**Race condition** (simplified pseudocode from analysis):
```cpp
// Thread A: Processing incoming data for endpoint E
Endpoint* ep = endpoint_map.get(id);   // ep = 0x12345678
// ← Context switch here ←
process_frame(ep);                      // UAF: ep may be freed

// Thread B (concurrent): Handling disconnect for same ID
endpoint_map.remove(id);
delete ep;                              // frees 0x12345678
```

**Fix recommendation**: 
- Use a reference-counted wrapper (`std::shared_ptr`) for endpoint objects
- Hold the reference across the lookup-and-use operation
- Use epoch-based reclamation or hazard pointers for lock-free paths

---

## Disclosure Timeline

- **2026-03-01**: Reported to Google Vulnerability Reward Program  
- **2026-03-07**: Google acknowledged the report  
- **Status**: Remediation in progress
