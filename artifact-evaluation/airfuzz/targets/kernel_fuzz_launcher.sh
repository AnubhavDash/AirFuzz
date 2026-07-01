#!/bin/bash
# ============================================================================
# Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
#          AirDrop and Android Quick Share Proximity Transfer Protocols
# Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
# Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
# ============================================================================
# ══════════════════════════════════════════════════════════════════════════════
#  Kernel Fuzzer Watchdog & Auto-Restart Launcher
#
#  This script:
#    1. Starts the crash-resilient kernel fuzzing harness
#    2. Monitors the heartbeat file for staleness (system hang detection)
#    3. Auto-restarts the fuzzer after crashes/reboots
#    4. Logs all sessions for forensic analysis
#
#  Usage:
#    sudo ./kernel_fuzz_launcher.sh [--duration 7200] [--output dir]
#
#  To install as a launchd service (auto-start on boot):
#    sudo cp com.airfuzz.kernel.plist /Library/LaunchDaemons/
#    sudo launchctl load /Library/LaunchDaemons/com.airfuzz.kernel.plist
# ══════════════════════════════════════════════════════════════════════════════

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKSPACE="$(cd "$SCRIPT_DIR/.." && pwd)"
OUTPUT_DIR="${OUTPUT_DIR:-$WORKSPACE/kernel_fuzz_resilient}"
DURATION="${DURATION:-3600}"
TIMEOUT="${TIMEOUT:-120}"
MAX_RESTARTS=50
HEARTBEAT_MAX_AGE=60  # seconds before we consider system hung
RESTART_DELAY=10      # seconds to wait before restarting after crash
MAX_FAILURES="${MAX_FAILURES:-5}"
INTERFACE="${INTERFACE:-awdl0}"
PYTHON="${PYTHON:-python3}"

# Parse command line args
while [[ $# -gt 0 ]]; do
    case $1 in
        --duration) DURATION="$2"; shift 2 ;;
        --output) OUTPUT_DIR="$2"; shift 2 ;;
        --timeout) TIMEOUT="$2"; shift 2 ;;
        --interface) INTERFACE="$2"; shift 2 ;;
        --max-restarts) MAX_RESTARTS="$2"; shift 2 ;;
        --no-bpf) NO_BPF="--no-bpf"; shift ;;
        --no-ndrv) NO_NDRV="--no-ndrv"; shift ;;
        *) echo "Unknown option: $1"; exit 1 ;;
    esac
done

mkdir -p "$OUTPUT_DIR/launcher_logs"

LOG_FILE="$OUTPUT_DIR/launcher_logs/session_$(date +%Y%m%d_%H%M%S).log"
RESTART_COUNT_FILE="$OUTPUT_DIR/launcher_logs/restart_count"
HEARTBEAT_FILE="$OUTPUT_DIR/heartbeat.json"

# Initialize restart counter
if [[ -f "$RESTART_COUNT_FILE" ]]; then
    RESTART_COUNT=$(cat "$RESTART_COUNT_FILE")
else
    RESTART_COUNT=0
fi

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" | tee -a "$LOG_FILE"
}

log "════════════════════════════════════════════════════════════════"
log "  Kernel Fuzzer Launcher"
log "  Output:     $OUTPUT_DIR"
log "  Duration:   ${DURATION}s"
log "  Timeout:    ${TIMEOUT}s per category"
log "  Interface:  $INTERFACE"
log "  Restart #:  $RESTART_COUNT / $MAX_RESTARTS"
log "════════════════════════════════════════════════════════════════"

# Check for root
if [[ $EUID -ne 0 ]]; then
    log "ERROR: Must run as root (sudo)"
    exit 1
fi

# Check interface exists
if ! ifconfig "$INTERFACE" &>/dev/null; then
    log "WARNING: Interface $INTERFACE not found, waiting 30s..."
    sleep 30
    if ! ifconfig "$INTERFACE" &>/dev/null; then
        log "ERROR: Interface $INTERFACE still not available"
        exit 1
    fi
fi

# ── Main restart loop ──
while [[ $RESTART_COUNT -lt $MAX_RESTARTS ]]; do
    RESTART_COUNT=$((RESTART_COUNT + 1))
    echo "$RESTART_COUNT" > "$RESTART_COUNT_FILE"

    log ""
    log "Starting fuzzer (attempt $RESTART_COUNT/$MAX_RESTARTS)..."
    log ""

    # Activate AWDL interface if needed
    if ! ifconfig "$INTERFACE" 2>/dev/null | grep -q RUNNING; then
        log "Activating $INTERFACE..."
        # Try to bring interface up
        ifconfig "$INTERFACE" up 2>/dev/null || true
        # Use dns-sd to activate AWDL
        dns-sd -B _airplay._tcp &
        DNSSD_PID=$!
        sleep 5
        kill $DNSSD_PID 2>/dev/null || true
    fi

    # Build command
    CMD="$PYTHON -u $SCRIPT_DIR/kernel_harness.py"
    CMD="$CMD --output $OUTPUT_DIR"
    CMD="$CMD --duration $DURATION"
    CMD="$CMD --timeout $TIMEOUT"
    CMD="$CMD --max-failures $MAX_FAILURES"
    CMD="$CMD --interface $INTERFACE"
    CMD="$CMD --resume"
    [[ -n "${NO_BPF:-}" ]] && CMD="$CMD --no-bpf"
    [[ -n "${NO_NDRV:-}" ]] && CMD="$CMD --no-ndrv"

    log "Command: $CMD"

    # Run the fuzzer
    set +e
    $CMD 2>&1 | tee -a "$LOG_FILE"
    EXIT_CODE=${PIPESTATUS[0]}
    set -e

    log ""
    log "Fuzzer exited with code: $EXIT_CODE"

    if [[ $EXIT_CODE -eq 0 ]]; then
        log "Clean exit — duration limit reached"
        break
    fi

    # Check if this was a signal death (crash)
    if [[ $EXIT_CODE -gt 128 ]]; then
        SIGNAL=$((EXIT_CODE - 128))
        log "KILLED by signal $SIGNAL"
    fi

    # Collect any crash artifacts
    log "Checking for kernel panic reports..."
    PANIC_DIR="/Library/Logs/DiagnosticReports"
    CRASH_DEST="$OUTPUT_DIR/crashes/launcher_restart_$RESTART_COUNT"
    mkdir -p "$CRASH_DEST"

    for ext in panic ips; do
        find "$PANIC_DIR" -name "*.$ext" -newer "$RESTART_COUNT_FILE" \
            -exec cp {} "$CRASH_DEST/" \; 2>/dev/null || true
    done

    PANIC_COUNT=$(find "$CRASH_DEST" -type f 2>/dev/null | wc -l | tr -d ' ')
    if [[ $PANIC_COUNT -gt 0 ]]; then
        log "Collected $PANIC_COUNT panic report(s) in $CRASH_DEST"
    fi

    # Save system state for debugging
    log "Saving system diagnostics..."
    sysctl -a 2>/dev/null | grep -iE 'awdl|skywalk|frag|flowswitch' \
        > "$CRASH_DEST/sysctl_snapshot.txt" 2>/dev/null || true
    ifconfig "$INTERFACE" > "$CRASH_DEST/ifconfig.txt" 2>/dev/null || true
    log show --predicate 'senderImagePath CONTAINS "kernel"' \
        --last 2m --style compact \
        > "$CRASH_DEST/kernel_log.txt" 2>/dev/null || true

    # Cooldown before restart
    log "Waiting ${RESTART_DELAY}s before restart..."
    sleep "$RESTART_DELAY"

    # Check if system is healthy enough to continue
    if ! ifconfig "$INTERFACE" &>/dev/null; then
        log "WARNING: Interface $INTERFACE disappeared, waiting 30s..."
        sleep 30
    fi
done

if [[ $RESTART_COUNT -ge $MAX_RESTARTS ]]; then
    log "MAX RESTARTS ($MAX_RESTARTS) REACHED — stopping"
fi

log ""
log "════════════════════════════════════════════════════════════════"
log "  Session complete. Total restarts: $RESTART_COUNT"
log "  Output: $OUTPUT_DIR"
log "════════════════════════════════════════════════════════════════"
