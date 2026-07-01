#!/usr/bin/env python3
"""Analyze crash pkl files in detail."""
import pickle
import sys
import os

def analyze_crash(pkl_path):
    with open(pkl_path, 'rb') as f:
        entry = pickle.load(f)

    print(f"=== Crash: {pkl_path}")
    print(f"Type: {type(entry).__name__}")
    
    if hasattr(entry, 'input'):
        inp = entry.input
    else:
        inp = entry
    
    print(f"Endpoint: {getattr(inp, 'endpoint', 'N/A')}")
    print(f"Origin: {getattr(inp, 'origin', 'N/A')}")
    print(f"Mutation log: {getattr(inp, 'mutation_log', [])}")
    
    # HTTP headers
    headers = getattr(inp, 'http_headers', {})
    if headers:
        print(f"HTTP headers: {headers}")
    
    # Plist data
    plist = getattr(inp, 'plist_data', None)
    if plist is not None:
        if isinstance(plist, dict):
            print(f"Plist data ({len(plist)} keys):")
            for k, v in plist.items():
                val_repr = repr(v)
                if len(val_repr) > 300:
                    val_repr = val_repr[:300] + '...'
                print(f"  {k}: {val_repr}")
        else:
            print(f"Plist data (non-dict): {type(plist).__name__}: {repr(plist)[:200]}")
    
    # File content
    fc = getattr(inp, 'file_content', None)
    if fc:
        print(f"File content: {len(fc)} bytes")
        print(f"  First 200 hex: {fc[:200].hex()}")
        # Check for CPIO magic
        if fc[:6] == b'070707':
            print("  Format: CPIO (odc)")
        elif fc[:2] == b'\x78\x9c' or fc[:2] == b'\x78\x01' or fc[:2] == b'\x78\xda':
            print("  Format: zlib compressed")
        elif fc[:4] == b'bpli':
            print("  Format: binary plist")
    
    # Raw bytes
    rb = getattr(inp, 'raw_bytes', None)
    if rb is not None:
        print(f"Raw bytes: {len(rb)} bytes")
        print(f"  First 200 hex: {rb[:200].hex()}")
    
    # Corpus entry metadata
    if hasattr(entry, 'edge_count'):
        print(f"Edge count: {entry.edge_count}")
    if hasattr(entry, 'bitmap_hash'):
        print(f"Bitmap hash: {entry.bitmap_hash}")
    if hasattr(entry, 'exec_time_us'):
        print(f"Exec time: {entry.exec_time_us}us")
    
    print()
    return inp


if __name__ == '__main__':
    paths = sys.argv[1:] if len(sys.argv) > 1 else []
    if not paths:
        # Find all crash pkls
        for d in sorted(os.listdir('.')):
            if d.startswith('airfuzz_output'):
                crash_dir = os.path.join(d, 'crashes')
                if os.path.isdir(crash_dir):
                    for f in sorted(os.listdir(crash_dir)):
                        if f.endswith('.pkl'):
                            paths.append(os.path.join(crash_dir, f))
    
    for p in paths:
        try:
            analyze_crash(p)
        except Exception as e:
            print(f"Error loading {p}: {e}")
