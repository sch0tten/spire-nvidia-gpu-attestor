#!/usr/bin/env python3
"""Recompute testdata/fixtures/manifest.json: every file under each group's directory with its SHA-256.

Provenance fields are edited by hand; this only refreshes the "files" map. Usage: scripts/fixtures-rehash.py
"""
import hashlib, json, os, sys

root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "testdata", "fixtures")
path = os.path.join(root, "manifest.json")
m = json.load(open(path))
for g in m["groups"]:
    d = os.path.join(root, g["dir"])
    files = {}
    for dirpath, _, names in os.walk(d):
        for n in sorted(names):
            p = os.path.join(dirpath, n)
            files[os.path.relpath(p, d)] = hashlib.sha256(open(p, "rb").read()).hexdigest()
    if not files:
        sys.exit(f"group {g['dir']}: no files")
    g["files"] = dict(sorted(files.items()))
with open(path, "w") as f:
    json.dump(m, f, indent=1)
    f.write("\n")
print(f"{sum(len(g['files']) for g in m['groups'])} files in {len(m['groups'])} groups")
