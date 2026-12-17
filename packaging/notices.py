#!/usr/bin/env python3
"""Record the locked target's Cargo dependency licenses and source locations."""
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tomllib

stage = Path(sys.argv[1])
cache = Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo")
license_dir = stage / "third-party-licenses"
license_dir.mkdir(mode=0o755, exist_ok=True)
packages = {}
lock = tomllib.loads(Path("Cargo.lock").read_text(encoding="utf-8"))
locked = {(item["name"], item["version"]): item.get("source", "") for item in lock["package"]}
for line in sys.stdin:
    parts = line.rstrip("\n").split("|", 2)
    if len(parts) != 3:
        raise ValueError("malformed cargo tree record")
    title, license_name, repository = parts
    match = re.fullmatch(r"([A-Za-z0-9_-]+) v([0-9A-Za-z.+-]+)(?: .*|)", title)
    if not match:
        raise ValueError(f"unrecognized cargo package: {title}")
    name, version = match.groups()
    if title.endswith(" (/src)") or title.startswith("ftlnav-hub v") or title.startswith("ftlnav-outpost v"):
        continue
    if (name, version) in packages:
        continue
    if not license_name:
        raise ValueError(f"missing license declaration: {name} {version}")
    found = []
    roots = list((cache / "registry/src").glob(f"*/{name}-{version}"))
    source = locked.get((name, version), "")
    if not source:
        raise ValueError(f"missing locked source: {name} {version}")
    if source.startswith("git+") and "#" in source:
        roots += list((cache / "git/checkouts").glob(f"*/{source.rsplit('#', 1)[1][:7]}"))
    for source_dir in roots:
        for candidate in sorted(source_dir.iterdir()):
            if candidate.is_file() and candidate.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE")):
                if candidate.stat().st_size > 1024 * 1024:
                    continue
                filename = f"{name}-{version}-{candidate.name}"
                destination = license_dir / filename
                if not destination.exists():
                    shutil.copyfile(candidate, destination)
                destination.chmod(0o644)
                found.append(f"third-party-licenses/{filename}")
        if found:
            break
    if not found:
        raise ValueError(f"missing license text: {name} {version}")
    packages[name, version] = {
        "name": name,
        "version": version,
        "license": license_name or None,
        "repository": repository or None,
        "source": source or None,
        "license_files": found,
    }
json.dump({"format": 1, "packages": sorted(packages.values(), key=lambda item: (item["name"], item["version"]))}, sys.stdout, ensure_ascii=False, indent=2)
print()
