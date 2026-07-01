# ============================================================================
# Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
#          AirDrop and Android Quick Share Proximity Transfer Protocols
# Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
# Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
# ============================================================================
"""
AFLFast-inspired power scheduling for AirFuzz.

Implements multiple scheduling strategies from the AFLFast paper
(Böhme et al., CCS 2017):

  - FAST:   p(i) ∝ 2^(s(i)) / f(f(s(i)))     (default)
  - COE:    Cut-Off Exponential — skip high-freq paths
  - EXPLORE: uniform energy across corpus
  - EXPLOIT: focus energy on seeds with most new coverage
  - QUAD:    quadratic schedule — balanced
  - LINEAR:  linear schedule

The scheduler picks the next seed from the corpus queue and assigns
it an energy value (number of mutations to generate before moving on).
"""

from __future__ import annotations

import math
import random
from enum import Enum
from typing import Optional

from .corpus import Corpus, CorpusEntry


class Strategy(Enum):
    FAST = "fast"
    COE = "coe"
    EXPLORE = "explore"
    EXPLOIT = "exploit"
    QUAD = "quad"
    LINEAR = "linear"


# ─── Energy Calculation ──────────────────────────────────────

def _log2_safe(x: float) -> float:
    return math.log2(max(x, 1))


def compute_energy(entry: CorpusEntry, strategy: Strategy,
                   avg_execs: float, avg_bitmap_size: float) -> int:
    """
    Compute the energy (number of mutations) for a corpus entry.

    Based on AFLFast's power schedules:
      - s(i) = number of times the path has been exercised by the fuzzer
      - f(i) = number of inputs in corpus exercising the same path
      - β(i) = perf_score (exec speed, depth, handicap)
    """
    s = entry.times_fuzzed
    perf = _perf_score(entry, avg_execs, avg_bitmap_size)

    if strategy == Strategy.EXPLORE:
        # Uniform: constant energy
        energy = perf

    elif strategy == Strategy.EXPLOIT:
        # Focus on seeds that found the most new coverage
        edge_bonus = entry.new_edges * 50 + entry.new_hit_buckets * 10
        energy = perf * max(edge_bonus, 1)

    elif strategy == Strategy.FAST:
        # FAST schedule: exponential but capped
        if s == 0:
            energy = perf
        else:
            # energy ∝ 2^s / s, but capped
            energy = perf * min(2 ** min(s, 10), 1024) / max(s, 1)

    elif strategy == Strategy.COE:
        # Cut-Off Exponential: skip if path is too common
        if s > 2 * avg_execs and s > 10:
            return 0  # Return 0 directly — bypasses the max(1,...) floor
        else:
            energy = perf * min(2 ** min(s, 7), 128)

    elif strategy == Strategy.QUAD:
        # Quadratic: energy ∝ s^2 / (s+1)
        if s == 0:
            energy = perf
        else:
            energy = perf * min(s * s, 512) / (s + 1)

    elif strategy == Strategy.LINEAR:
        # Linear: energy ∝ s
        energy = perf * min(s + 1, 256)

    else:
        energy = perf

    # Floor and cap
    return max(1, min(int(energy), 2048))


def _perf_score(entry: CorpusEntry, avg_execs: float,
                avg_bitmap_size: float) -> float:
    """
    AFL-style perf_score based on execution speed, coverage, depth.
    Returns a float multiplier (typically 50-300).
    """
    score = 100.0

    # Execution speed factor
    if entry.exec_time_us > 0 and avg_execs > 0:
        avg_us = 1_000_000 / max(avg_execs, 0.01)  # avg time per exec
        ratio = entry.exec_time_us / max(avg_us, 1)
        if ratio > 10:
            score *= 0.1
        elif ratio > 4:
            score *= 0.25
        elif ratio > 2:
            score *= 0.5
        elif ratio > 0.75:
            pass  # normal
        elif ratio > 0.25:
            score *= 1.5
        else:
            score *= 3.0

    # Coverage factor: more unique edges = higher score
    if avg_bitmap_size > 0:
        ratio = entry.edge_count / max(avg_bitmap_size, 1)
        if ratio > 2:
            score *= 3.0
        elif ratio > 1.5:
            score *= 2.0
        elif ratio > 1:
            score *= 1.5

    # Depth factor: shallow inputs preferred (more general)
    if entry.depth <= 3:
        pass
    elif entry.depth <= 7:
        score *= 0.8
    elif entry.depth <= 14:
        score *= 0.5
    else:
        score *= 0.25

    # New edges bonus
    if entry.new_edges > 0:
        score *= 1.5

    # Handicap for late-discovered seeds
    if entry.handicap > 0:
        score *= max(0.5, 1.0 - entry.handicap * 0.1)

    return score


# ─── Scheduler ────────────────────────────────────────────────

class Scheduler:
    """
    Picks the next seed to fuzz and assigns energy.

    Maintains a queue cursor that cycles through the corpus.
    Supports strategy switching during fuzzing.
    """

    def __init__(self, corpus: Corpus, strategy: Strategy = Strategy.FAST):
        self.corpus = corpus
        self.strategy = strategy
        self._cursor = 0
        self._cycle = 0
        self._total_mutations = 0
        self._remaining_energy = 0
        self._current_entry: Optional[CorpusEntry] = None

    def next(self) -> Optional[CorpusEntry]:
        """
        Pick the next corpus entry to fuzz.

        If the current entry still has energy, return it again.
        Otherwise, advance the cursor and compute new energy.
        """
        if not self.corpus.entries:
            return None

        # If current entry has remaining energy, keep it
        if self._remaining_energy > 0 and self._current_entry:
            self._remaining_energy -= 1
            self._current_entry.times_selected += 1
            return self._current_entry

        # Advance cursor
        self._cursor = (self._cursor + 1) % len(self.corpus.entries)
        if self._cursor == 0:
            self._cycle += 1

        entry = self.corpus.entries[self._cursor]

        # Compute energy for this entry
        stats = self.corpus.stats()
        avg_execs = stats["execs_per_sec"]
        avg_bitmap = stats["total_edges"] / max(len(self.corpus.entries), 1)

        energy = compute_energy(entry, self.strategy, avg_execs, avg_bitmap)

        if energy <= 0:
            # COE skip — try next entry (iterative to avoid stack overflow)
            skips = 0
            while energy <= 0 and skips < len(self.corpus.entries):
                self._cursor = (self._cursor + 1) % len(self.corpus.entries)
                if self._cursor == 0:
                    self._cycle += 1
                entry = self.corpus.entries[self._cursor]
                energy = compute_energy(entry, self.strategy, avg_execs, avg_bitmap)
                skips += 1
            if energy <= 0:
                # All entries skipped — fall through with energy=1
                energy = 1

        self._remaining_energy = energy - 1  # -1 because we return it now
        self._current_entry = entry
        entry.times_selected += 1
        self._total_mutations += 1

        return entry

    def report_new_coverage(self, entry: CorpusEntry):
        """Called when a mutation from `entry` found new coverage."""
        entry.times_found_new += 1

    def set_strategy(self, strategy: Strategy):
        """Switch scheduling strategy mid-run."""
        self.strategy = strategy

    @property
    def cycle(self) -> int:
        return self._cycle

    @property
    def total_mutations(self) -> int:
        return self._total_mutations

    def stats(self) -> dict:
        return {
            "strategy": self.strategy.value,
            "cursor": self._cursor,
            "cycle": self._cycle,
            "total_mutations": self._total_mutations,
            "current_energy": self._remaining_energy,
            "current_entry": self._current_entry.id if self._current_entry else None,
        }
