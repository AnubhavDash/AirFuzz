# Experiment Scripts


> **Paper**: *Protocol Prying: Systematic Vulnerability Research in the Apple AirDrop and Android Quick Share Proximity Transfer Protocols*  
> **Venue**: WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)  
> **Authors**: Arash Ale Ebrahim, Nils Ole Tippenhauer

---

Standalone scripts for running the experiments described in the paper.

---

## fuzz_archive_parser.py

Main archive parser fuzzer used in §3 (Fuzzing Methodology). Fuzzes the AirDrop archive extraction path independently of the network stack.

```bash
# Fuzz local sharingd for 1 hour:
python3 fuzz_archive_parser.py --local --duration 3600 --output /tmp/archive_fuzz

# Fuzz remote target over SSH+AWDL:
python3 fuzz_archive_parser.py --target fe80::TARGET%awdl0 --ssh-host TARGET_IP --duration 3600
```

---

## concurrent_replay.py

Replays a corpus of crash-triggering inputs in parallel to measure throughput and confirm repeatability.

```bash
python3 concurrent_replay.py --input-dir /tmp/airfuzz_run/crashes --workers 4
```

---

## analyze_corpus.py

Analyzes a fuzzer corpus to compute coverage statistics, unique edge counts, and crash deduplication.

```bash
python3 analyze_corpus.py --corpus-dir ../corpus/seed-corpus
```

---

## analyze_crash.py

Parses and summarizes a single `.ips` crash log.

```bash
python3 analyze_crash.py ../vulnerabilities/V2-airdrop-xml-plist-recursion/crash-logs/sharingd-2026-03-05-071904.ips
```
