#!/usr/bin/env python3
from __future__ import annotations

import argparse
from pathlib import Path

from boasan.cve_corpus import write_seed_cve_corpus


def main() -> int:
    parser = argparse.ArgumentParser(description="Write BOASan's starter CVE corpus manifest and harnesses")
    parser.add_argument("--out", default="datasets/cve", help="output corpus directory")
    args = parser.parse_args()
    manifest = write_seed_cve_corpus(Path(args.out))
    print(f"wrote CVE seed corpus to {args.out}: cases={len(manifest.get('cases', []))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
