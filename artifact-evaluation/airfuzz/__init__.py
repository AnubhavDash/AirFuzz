# ============================================================================
# Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
#          AirDrop and Android Quick Share Proximity Transfer Protocols
# Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
# Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
# ============================================================================
"""
AirFuzz — Coverage-guided protocol fuzzer for Apple AirDrop.

Architecture:
  - Frida Stalker on macOS sharingd for AFL-style edge coverage
  - Protocol-aware multi-layer mutations (HTTP / Plist / CPIO / DVZip)
  - AFLFast power scheduling for seed queue
  - Cross-platform differential fuzzing (macOS instrumented + iOS black-box)
"""

__version__ = "0.1.0"
