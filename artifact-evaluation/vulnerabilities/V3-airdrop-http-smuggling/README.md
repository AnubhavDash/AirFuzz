# V3 — AirDrop HTTP Request Smuggling / NULL Dereference


> **Paper**: *Protocol Prying: Systematic Vulnerability Research in the Apple AirDrop and Android Quick Share Proximity Transfer Protocols*  
> **Venue**: WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)  
> **Authors**: Arash Ale Ebrahim, Nils Ole Tippenhauer

---

**CVE**: Pending  
**CWE**: CWE-476 (NULL Pointer Dereference)  
**CVSS**: 6.5 (AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H)  
**Paper section**: §4.3

---

## Vulnerability Description

`sharingd`'s HTTP/1.1 parser does not reject requests with conflicting framing headers. Sending an HTTP request with both a `Content-Length` header and a `Transfer-Encoding: chunked` header, or with negative chunk sizes, causes a state confusion in the `nw_http_transaction` path that results in a NULL pointer dereference (SIGSEGV).

**Root cause**: The `_http_parser_execute` function (in libnetwork / Network.framework) does not validate conflicting framing fields per RFC 9110 §8.6. When both headers are present, the parser enters an inconsistent state where a subsequent pointer dereference occurs on a NULL `nw_http_transaction` object.

**Impact**: Remote crash of `sharingd` (denial of service). No code execution in the current PoC; however, V3 warrants further investigation as a potential escalation path (see paper §8.5 Future Work).

---

## Files

| File | Description |
|------|-------------|
| `reproduce_crash_004.py` | PoC reproducer (S4 strategy — content-length + chunked conflict) |
| `CRASH-004-http-request-smuggling.md` | Root cause analysis and HTTP framing details |
| `crash-logs/sharingd-crash-s4-bug001.ips` | Crash log from macOS 26.3 |

---

## Reproduction

**Requirements**: Python 3.10+, `cryptography` library, a Mac target with AirDrop enabled.

```bash
python3 reproduce_crash_004.py --target fe80::TARGET_ADDR%awdl0
```

**Expected output**:
```
[*] Sending conflicting Content-Length + Transfer-Encoding: chunked to /AskUnknown...
[+] Connection reset — crash triggered
[+] sharingd PID changed
```

---

## Crash Log Evidence

`crash-logs/sharingd-crash-s4-bug001.ips`

Key fields:
```
Exception Type:  EXC_BAD_ACCESS (SIGSEGV)
Exception Codes: KERN_INVALID_ADDRESS at 0x0000000000000000

Thread N Crashed:
  0  libnetwork.dylib    nw_http_transaction_... + ...
  1  libnetwork.dylib    _http_parser_execute + ...
  2  sharingd            (HTTP dispatch)
```

---

## Disclosure Timeline

- **2026-02-20**: Reported to Apple Product Security  
- **2026-02-22**: Apple acknowledged receipt  
- **Status**: Patch in progress
