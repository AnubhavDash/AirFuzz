#!/usr/bin/env python3
"""Generate deeply nested XML plists for Foundation crash testing."""
import sys

def gen_plist(depth):
    parts = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
        '<plist version="1.0">',
    ]
    for i in range(depth):
        parts.append(f'<dict><key>k{i}</key>')
    parts.append('<string>trigger</string>')
    for i in range(depth):
        parts.append('</dict>')
    parts.append('</plist>')
    return '\n'.join(parts)

if __name__ == '__main__':
    depth = int(sys.argv[1]) if len(sys.argv) > 1 else 500
    outfile = sys.argv[2] if len(sys.argv) > 2 else '/tmp/crash_test.plist'
    payload = gen_plist(depth)
    with open(outfile, 'w') as f:
        f.write(payload)
    print(f'Written {len(payload)} bytes ({depth} nested dicts) to {outfile}')
