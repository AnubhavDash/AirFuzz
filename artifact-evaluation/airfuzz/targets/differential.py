# ============================================================================
# Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
#          AirDrop and Android Quick Share Proximity Transfer Protocols
# Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
# Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
# ============================================================================
"""
Cross-platform differential executor.

Sends each fuzz input to BOTH macOS (instrumented) and iOS (black-box),
then compares their responses. Behavioral differences indicate
implementation divergence — potential attack surface.

Differential signals:
  - Status code mismatch (macOS 200 vs iOS 500)
  - Outcome mismatch (macOS normal vs iOS crash)
  - Response body difference
  - Timing anomaly (macOS fast vs iOS slow, suggesting different code path)
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Optional, Tuple

from ..core.corpus import AirDropInput
from ..core.coverage import Bitmap
from ..protocol.decoder import FuzzResponse, Outcome
from .macos_local import MacOSLocalExecutor
from .ios_remote import iOSRemoteExecutor


@dataclass
class DiffResult:
    """Result of differential execution."""
    macos_response: FuzzResponse
    ios_response: FuzzResponse
    macos_bitmap: Bitmap

    # Diff signals
    status_mismatch: bool = False
    outcome_mismatch: bool = False
    body_mismatch: bool = False
    timing_anomaly: bool = False

    @property
    def is_interesting(self) -> bool:
        return (
            self.status_mismatch
            or self.outcome_mismatch
            or self.body_mismatch
            or self.timing_anomaly
        )

    @property
    def severity(self) -> str:
        """Rate the severity of the differential."""
        if self.outcome_mismatch:
            if self.ios_response.is_crash:
                return "CRITICAL"
            if self.ios_response.is_hang:
                return "HIGH"
            return "MEDIUM"
        if self.status_mismatch:
            return "MEDIUM"
        if self.timing_anomaly:
            return "LOW"
        return "INFO"

    def summary(self) -> str:
        parts = []
        if self.status_mismatch:
            parts.append(
                f"status: macOS={self.macos_response.status} "
                f"vs iOS={self.ios_response.status}"
            )
        if self.outcome_mismatch:
            parts.append(
                f"outcome: macOS={self.macos_response.outcome.value} "
                f"vs iOS={self.ios_response.outcome.value}"
            )
        if self.timing_anomaly:
            parts.append(
                f"timing: macOS={self.macos_response.elapsed_ms:.0f}ms "
                f"vs iOS={self.ios_response.elapsed_ms:.0f}ms"
            )
        if self.body_mismatch:
            parts.append("body_mismatch")
        return " | ".join(parts) if parts else "no diff"


class DifferentialExecutor:
    """
    Runs inputs on both macOS and iOS, compares results.

    Usage:
      diff = DifferentialExecutor(macos_exec, ios_exec)
      diff.setup()
      result = diff.execute(inp)
      if result.is_interesting:
          print(f"DIFF: {result.summary()}")
    """

    def __init__(self, macos: MacOSLocalExecutor, ios: iOSRemoteExecutor,
                 timing_threshold_ms: float = 5000):
        self.macos = macos
        self.ios = ios
        self.timing_threshold_ms = timing_threshold_ms
        self._diff_count = 0
        self._total_count = 0
        self._diffs: list[DiffResult] = []

    def setup(self) -> dict:
        """Initialize both targets."""
        macos_info = self.macos.setup()
        ios_info = self.ios.setup()
        return {"macos": macos_info, "ios": ios_info}

    def execute(self, inp: AirDropInput) -> DiffResult:
        """
        Execute input on both targets and compare.

        macOS runs first (with coverage), then iOS (black-box).
        """
        self._total_count += 1

        # Execute on macOS (with coverage)
        macos_resp, bitmap = self.macos.execute(inp)

        # Execute on iOS (black-box)
        ios_resp, _ = self.ios.execute(inp)

        # Compare
        result = DiffResult(
            macos_response=macos_resp,
            ios_response=ios_resp,
            macos_bitmap=bitmap,
        )

        # Check for status mismatch
        if macos_resp.status != ios_resp.status:
            # Ignore expected mismatches (e.g., both are error codes)
            if not (macos_resp.status == 0 and ios_resp.status == 0):
                result.status_mismatch = True

        # Check for outcome mismatch
        if macos_resp.outcome != ios_resp.outcome:
            result.outcome_mismatch = True

        # Check for body mismatch (only if both returned 200)
        if (macos_resp.status == 200 and ios_resp.status == 200 and
                macos_resp.body != ios_resp.body):
            result.body_mismatch = True

        # Check for timing anomaly
        if (macos_resp.elapsed_ms > 0 and ios_resp.elapsed_ms > 0):
            ratio = max(macos_resp.elapsed_ms, ios_resp.elapsed_ms) / \
                    max(min(macos_resp.elapsed_ms, ios_resp.elapsed_ms), 1)
            if ratio > 10 or abs(macos_resp.elapsed_ms - ios_resp.elapsed_ms) > self.timing_threshold_ms:
                result.timing_anomaly = True

        if result.is_interesting:
            self._diff_count += 1
            self._diffs.append(result)

        return result

    def stats(self) -> dict:
        return {
            "total": self._total_count,
            "diffs": self._diff_count,
            "diff_rate": self._diff_count / max(self._total_count, 1),
            "diffs_by_severity": {
                "CRITICAL": sum(1 for d in self._diffs if d.severity == "CRITICAL"),
                "HIGH": sum(1 for d in self._diffs if d.severity == "HIGH"),
                "MEDIUM": sum(1 for d in self._diffs if d.severity == "MEDIUM"),
                "LOW": sum(1 for d in self._diffs if d.severity == "LOW"),
            },
        }

    def teardown(self):
        self.macos.teardown()
        self.ios.teardown()
