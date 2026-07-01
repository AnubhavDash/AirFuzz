#!/usr/bin/env python3
"""Analyze v13b corpus to identify coverage gaps and improvement opportunities."""
import pickle
import os
import sys
from collections import Counter

CORPUS_DIR = "airfuzz_output_v13b/corpus"
CRASH_DIR = "airfuzz_output_v13b/crashes"

def analyze():
    endpoints = Counter()
    mutation_layers = Counter()
    mutation_strategies = Counter()
    origins = Counter()
    depths = []
    wire_sizes = []
    has_raw_bytes = 0
    has_plist = 0
    has_cpio = 0
    has_dvzip = 0
    
    files = sorted(f for f in os.listdir(CORPUS_DIR) if f.endswith('.pkl'))
    
    for fname in files:
        with open(os.path.join(CORPUS_DIR, fname), 'rb') as f:
            entry = pickle.load(f)
        inp = entry.input if hasattr(entry, 'input') else entry
        
        endpoints[inp.endpoint] += 1
        origins[inp.origin] += 1
        
        if hasattr(inp, 'mutation_log'):
            for m in inp.mutation_log:
                layer = m.split(':')[0] if ':' in m else m
                mutation_layers[layer] += 1
                mutation_strategies[m] += 1
        
        if inp.raw_bytes: has_raw_bytes += 1
        if inp.plist_data: has_plist += 1
        if hasattr(inp, 'cpio_entries') and inp.cpio_entries: has_cpio += 1
        if hasattr(inp, 'dvzip_raw') and inp.dvzip_raw: has_dvzip += 1
    
    print(f"=== V13b Corpus Analysis ({len(files)} entries) ===\n")
    
    print("Endpoints:")
    for ep, count in endpoints.most_common():
        print(f"  {ep:20s}: {count:4d} ({count/len(files)*100:.1f}%)")
    
    print(f"\nOrigins:")
    for o, count in origins.most_common():
        print(f"  {o:20s}: {count:4d}")
    
    print(f"\nMutation layers:")
    for l, count in mutation_layers.most_common():
        print(f"  {l:20s}: {count:4d}")
    
    print(f"\nTop 20 mutation strategies:")
    for s, count in mutation_strategies.most_common(20):
        print(f"  {s:40s}: {count:4d}")
    
    print(f"\nData types present:")
    print(f"  raw_bytes: {has_raw_bytes}")
    print(f"  plist_data: {has_plist}")
    print(f"  cpio_entries: {has_cpio}")
    print(f"  dvzip_raw: {has_dvzip}")
    
    # Analyze crashes
    print(f"\n=== Crash Analysis ===")
    crash_files = sorted(f for f in os.listdir(CRASH_DIR) if f.endswith('.pkl'))
    for fname in crash_files:
        with open(os.path.join(CRASH_DIR, fname), 'rb') as f:
            entry = pickle.load(f)
        inp = entry.input if hasattr(entry, 'input') else entry
        print(f"\n  {fname}:")
        print(f"    endpoint: {inp.endpoint}")
        print(f"    mutations: {getattr(inp, 'mutation_log', [])}")
        print(f"    plist_keys: {list(inp.plist_data.keys()) if isinstance(inp.plist_data, dict) else 'None'}")

if __name__ == "__main__":
    analyze()
