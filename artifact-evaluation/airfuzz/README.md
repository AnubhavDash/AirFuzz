# AirFuzz — Coverage-Guided AirDrop Protocol Fuzzer


> **Paper**: *Protocol Prying: Systematic Vulnerability Research in the Apple AirDrop and Android Quick Share Proximity Transfer Protocols*  
> **Venue**: WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)  
> **Authors**: Arash Ale Ebrahim, Nils Ole Tippenhauer

---

A coverage-guided protocol fuzzer for Apple's AirDrop file transfer protocol,
designed for security research on closed-source Apple binaries.

## Architecture

```
airfuzz/
├── stalker.js              # Frida Stalker AFL-style edge coverage
├── main.py                 # Main fuzzer loop + CLI
├── __main__.py             # Subcommand router (fuzz/replay/minimize/triage)
├── core/
│   ├── coverage.py         # AFL bitmap, virgin-bits, coverage diff
│   ├── corpus.py           # Seed corpus management + AirDropInput
│   ├── scheduler.py        # AFLFast power scheduling (FAST/COE/EXPLORE/...)
│   ├── minimizer.py        # Crash input minimizer (structural + byte-level)
│   ├── replay.py           # Crash replay & reproducibility checker
│   └── triage.py           # Crash dedup & severity ranking
├── protocol/
│   ├── encoder.py          # HTTP → Plist → CPIO → DVZip encoding
│   └── decoder.py          # Response parsing + outcome classification
├── mutators/
│   ├── plist_mutator.py    # Binary plist field mutations
│   ├── cpio_mutator.py     # CPIO archive structure mutations
│   ├── dvzip_mutator.py    # DVZip compression layer mutations
│   ├── http_mutator.py     # HTTP header/method/smuggling mutations
│   └── havoc.py            # AFL-style random byte-level mutations
├── targets/
│   ├── macos_local.py      # Local sharingd with Frida coverage
│   ├── ios_remote.py       # Remote iOS over AWDL (black-box)
│   └── differential.py     # Cross-platform behavioral comparison
└── tests/
    └── test_airfuzz.py     # 92 offline unit tests (no sudo/Frida needed)
```

## Key Innovations

1. **Runtime binary instrumentation**: Frida Stalker provides AFL-style edge
   coverage on closed-source `sharingd` without source code or recompilation.

2. **Protocol-aware multi-layer mutations**: Understands all four AirDrop
   protocol layers (HTTP, binary plist, CPIO odc, DVZip) and generates
   semantically meaningful mutations at each layer.

3. **AFLFast power scheduling**: Implements multiple scheduling strategies
   (FAST, COE, EXPLORE, EXPLOIT) from Böhme et al. (CCS 2017) to prioritize
   under-explored code paths.

4. **Cross-platform differential fuzzing**: Simultaneously tests macOS
   (instrumented) and iOS (black-box), flagging behavioral divergences that
   indicate implementation-specific attack surface.

## Prerequisites

```bash
# Python packages
pip install numpy frida frida-tools

# SIP must be disabled for Frida to attach to sharingd (macOS)
# csrutil disable (in Recovery Mode)

# AWDL interface must be active
open -a Finder airdrop://
```

## Usage

AirFuzz supports subcommands: `fuzz` (default), `replay`, `minimize`, `triage`.

### Running AirFuzz (important)

AirFuzz is a Python **package**, not a standalone script. All internal
imports are relative (e.g. `from .core.coverage import Bitmap`), so you
**must** invoke it as a module from the parent directory of `airfuzz/`
(i.e. the artifact root).

```bash
# Correct — from the artifact root (parent of airfuzz/)
cd /path/to/artifact-evaluation
python3 -m airfuzz                  # default subcommand: fuzz
python3 -m airfuzz --help           # show all options
python3 -m airfuzz.main              # equivalent (runs main.py as a module)
```

Running the entry point as a plain script will fail:

```bash
# Wrong — produces "ImportError: attempted relative import with no known parent package"
cd airfuzz/
python3 main.py
```

This is by design: relative imports inside a package only resolve when
Python knows the package context, which `-m airfuzz` provides and a bare
`python3 main.py` does not.

### Fuzzing

```bash
# macOS local fuzzing (coverage-guided via Frida Stalker)
sudo python3 -m airfuzz --mode local

# iOS remote fuzzing (black-box over AWDL)
python3 -m airfuzz --mode remote --target fe80::2075:20ff:fe1a:9ed8

# Differential: macOS + iOS comparison
sudo python3 -m airfuzz --mode differential --target fe80::2075:20ff:fe1a:9ed8

# Advanced options
sudo python3 -m airfuzz --mode local \
  --strategy fast \
  --timeout 10 \
  --max-time 3600 \
  --output ./airfuzz_results

# Resume from previous run
sudo python3 -m airfuzz --mode local --resume ./airfuzz_output
```

### Crash Triage

```bash
# Deduplicate and rank crashes by severity
python3 -m airfuzz triage --output-dir ./airfuzz_output

# Export smallest reproducer per unique bug
python3 -m airfuzz triage --output-dir ./airfuzz_output --export-dir ./unique_bugs
```

### Crash Replay

```bash
# Replay a single crash to confirm reproducibility
sudo python3 -m airfuzz replay --crash ./airfuzz_output/crashes/id_000042.pkl \
  --target fe80::... --retries 3

# Replay all crashes in a directory
sudo python3 -m airfuzz replay --crash-dir ./airfuzz_output/crashes/ \
  --target fe80::...

# Dump raw wire bytes for manual analysis
sudo python3 -m airfuzz replay --crash ./crash.pkl --dump-raw crash.raw
```

### Crash Minimization

```bash
# Minimize a crash to smallest reproducer
sudo python3 -m airfuzz minimize --crash ./airfuzz_output/crashes/id_000042.pkl \
  --target fe80::... -o minimized.pkl

# Remote minimization
python3 -m airfuzz minimize --crash ./crash.pkl --mode remote \
  --target fe80::... --max-rounds 200
```

### Testing

```bash
# Run all offline tests (no sudo or Frida required)
python3 -m pytest airfuzz/tests/ -v
```

## Output Structure

```
airfuzz_output/
├── config.json          # Fuzzer configuration
├── virgin_bits.bin      # Global coverage bitmap
├── corpus/              # Corpus entries (pickle)
├── crashes/             # Crash-inducing inputs + info
└── hangs/               # Hang-inducing inputs + info
```

## Scheduling Strategies

| Strategy | Description |
|----------|-------------|
| `fast`   | AFLFast default — exponential energy, deprioritize well-explored paths |
| `coe`    | Cut-Off Exponential — skip high-frequency paths entirely |
| `explore`| Uniform energy — equal time on all seeds |
| `exploit`| Focus on seeds that found the most new coverage |
| `quad`   | Quadratic schedule — balanced exploration/exploitation |
| `linear` | Linear energy scaling |

## Protocol Layers

### HTTP Layer
Methods, paths, headers (Content-Length, Transfer-Encoding, TotalBytes),
request smuggling, pipeline abuse, chunked encoding manipulation.

### Plist Layer
Binary plist field types, value boundaries, format strings, path traversal
in filenames, TransferID manipulation, nested structure bombing.

### CPIO Layer
odc archive format: header corruption, path traversal, symlink injection,
size mismatches, mode manipulation (SUID, devices), nested directories.

### DVZip Layer
Chunked zlib: length mismatches, decompression bombs, truncated chunks,
wrong compression formats, interleaved garbage.

## Mutation Stages

1. **Protocol-aware** (70%): Layer-specific mutations targeting known
   parser features — most targeted.
2. **Havoc** (15%): AFL-style random mutations — explores unexpected states.
3. **Splice** (15%): Combines two inputs — creates novel combinations.
