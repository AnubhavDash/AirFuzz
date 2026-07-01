# V4 — Samsung Quick Share Pre-Authentication Frame Dispatch


> **Paper**: *Protocol Prying: Systematic Vulnerability Research in the Apple AirDrop and Android Quick Share Proximity Transfer Protocols*  
> **Venue**: WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)  
> **Authors**: Arash Ale Ebrahim, Nils Ole Tippenhauer

---

**CVE**: Pending  
**CWE**: CWE-287 (Improper Authentication)  
**CVSS**: 7.5 (AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:H)  
**Paper section**: §5.1

---

## Vulnerability Description

Samsung Quick Share's protocol dispatcher processes certain `OfflineFrame` types before the UKEY2 authentication handshake completes. Specifically, frame types that are intended to be post-authentication are dispatched and handled by their individual frame handlers, which do not themselves verify the authentication state.

**Root cause**: Authentication enforcement is per-handler rather than at the dispatcher level. When a new `OfflineFrame` type handler is added, it is the developer's responsibility to add an authentication guard. Several handlers were added without this guard.

**Affected versions**: Samsung Quick Share on Android (all Samsung devices as of 2026-02-25); possibly other Android OEMs integrating Quick Share.

**Impact**: An attacker within Bluetooth/Wi-Fi Direct range can send certain OfflineFrame types before authentication, potentially triggering file transfers, connection state changes, or information disclosure without the victim's approval.

---

## Analysis Materials

Since Quick Share is closed-source, we performed static analysis via decompiled APK bytecode and Frida-based dynamic tracing. The analysis is documented in the WOOT'26 paper (§5.1).

**Dispatch path** (simplified pseudocode from decompilation):
```java
void dispatchFrame(OfflineFrame frame) {
    switch (frame.getType()) {
        case UKEY2_ALERT:
        case UKEY2_CLIENT_FINISH:
            handleUkey2(frame);  // auth handler
            break;
        case PAIRED_KEY_ENCRYPTION:
        case BANDWIDTH_UPGRADE_NEGOTIATION:
        case KEEP_ALIVE:
            // ← These are dispatched WITHOUT checking isAuthenticated()
            handlePostAuth(frame);
            break;
        // ...
    }
}
```

**Fix recommendation**: Check `isAuthenticated()` at the dispatcher level before dispatching any non-handshake frame type.

---

## Disclosure Timeline

- **2026-02-25**: Reported to Samsung Mobile Security  
- **Status**: Acknowledgement pending
