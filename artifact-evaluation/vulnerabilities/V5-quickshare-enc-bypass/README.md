# V5 — Samsung Quick Share Missing D2D Encryption Enforcement


> **Paper**: *Protocol Prying: Systematic Vulnerability Research in the Apple AirDrop and Android Quick Share Proximity Transfer Protocols*  
> **Venue**: WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)  
> **Authors**: Arash Ale Ebrahim, Nils Ole Tippenhauer

---

**CVE**: Pending  
**CWE**: CWE-311 (Missing Encryption of Sensitive Data)  
**CVSS**: 7.5 (AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N)  
**Paper section**: §5.2

---

## Vulnerability Description

Samsung Quick Share's post-handshake protocol requires all data frames to be wrapped in a `SecureMessage` envelope (D2D encryption). However, certain post-handshake `OfflineFrame` types are processed by handlers that accept the raw (unencrypted) protobuf payload without verifying the presence or integrity of the `SecureMessage` wrapper.

**Root cause**: Encryption decryption and integrity verification is per-handler rather than enforced at the dispatcher. Handlers added after the encryption requirement was established do not consistently unwrap and verify the `SecureMessage` layer.

**Affected versions**: Samsung Quick Share on Android (all Samsung devices as of 2026-02-25).

**Impact**: An attacker within Bluetooth/Wi-Fi Direct range can send post-handshake frames without the mandatory encryption wrapper. Depending on the frame type, this may allow:
- Injecting transfer metadata without confidentiality guarantees
- Bypassing message integrity checks (no HMAC verification)
- Potentially influencing file transfer paths

---

## Analysis Materials

Analysis was performed via static decompilation of Samsung Quick Share APK and Frida dynamic tracing.

**Encryption path** (simplified pseudocode from decompilation):
```java
void handlePostHandshakeFrame(OfflineFrame frame) {
    // Some handlers do this correctly:
    byte[] decrypted = d2dEncryption.decryptAndVerify(frame.getPayload());
    processPayload(decrypted);
    
    // But some handlers do this (VULNERABLE):
    byte[] payload = frame.getPayload().toByteArray();  // ← no decryption
    processPayload(payload);  // processes unencrypted attacker-controlled data
}
```

**Fix recommendation**: Decrypt and integrity-verify all post-handshake frames at the dispatcher level, before passing payloads to individual handlers.

---

## Disclosure Timeline

- **2026-02-25**: Reported to Samsung Mobile Security  
- **Status**: Acknowledgement pending
