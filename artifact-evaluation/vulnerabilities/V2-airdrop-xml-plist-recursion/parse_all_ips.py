#!/usr/bin/env python3
"""Parse all local sharingd .ips crash logs and extract key fields."""
import json, glob, os

ips_dir = os.path.expanduser("~/Library/Logs/DiagnosticReports")
files = sorted(glob.glob(os.path.join(ips_dir, "sharingd-*.ips")))

print(f"Found {len(files)} sharingd crash logs\n")

for f in files:
    name = os.path.basename(f)
    try:
        with open(f) as fh:
            lines = fh.readlines()
        h = json.loads(lines[0])
        b = json.loads(''.join(lines[1:]))
        
        pid = b.get('pid', '?')
        exc = b.get('exception', {})
        sig = exc.get('signal', '?')
        sub = exc.get('subtype', '?')
        msg = exc.get('message', '')
        tc = b.get('throttleTimeout', 'N/A')
        cc = b.get('consecutiveCrashCount', 'N/A')
        ft = b.get('faultingThread', -1)
        threads = b.get('threads', [])
        
        nframes = len(threads[ft]['frames']) if 0 <= ft < len(threads) else '?'
        ri = threads[ft].get('recursionInfoArray', []) if 0 <= ft < len(threads) else []
        depth = ri[0]['depth'] if ri else 'N/A'
        sym = ri[0]['keyFrame'].get('symbol', '?') if ri else 'N/A'
        
        vm = b.get('vmRegionInfo', '')
        guard_line = [l for l in vm.split('\n') if 'STACK GUARD' in l]
        guard_size = guard_line[0].split('[')[1].split(']')[0].strip() if guard_line else 'N/A'
        
        capture = b.get('captureTime', 'N/A')
        
        print(f"=== {name} ===")
        print(f"  OS:          {h.get('os_version', '?')}")
        print(f"  Capture:     {capture}")
        print(f"  PID:         {pid}")
        print(f"  Signal:      {sig}")
        print(f"  Subtype:     {sub}")
        if msg:
            print(f"  Message:     {msg}")
        print(f"  Guard page:  {guard_size}")
        print(f"  Throttle:    {tc}s")
        print(f"  ConsecCrash: {cc}")
        print(f"  Thread:      {ft}, frames: {nframes}")
        print(f"  Recursion:   {sym} x{depth}")
        print()
    except Exception as e:
        print(f"=== {name} === ERROR: {e}\n")
