"""Check direct workspace dependencies and the two published crate tables."""

import json
from pathlib import Path
import re
import subprocess
import sys

root = Path(__file__).resolve().parents[2]
metadata = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"], cwd=root,
))
members = {p["name"] for p in metadata["packages"]}
edges = {
    package["name"]: {
        dep["name"] for dep in package["dependencies"]
        if dep.get("path") and dep["name"] in members and dep["kind"] != "dev"
    }
    for package in metadata["packages"]
}
protocol_and_storage = {
    "taiji-bt", "taiji-domain", "taiji-http", "taiji-io", "taiji-media",
    "taiji-metalink", "taiji-segment", "taiji-store",
}
for name in protocol_and_storage | {"taiji-engine"}:
    forbidden = {"taiji", "taiji-core", "taiji-rpc"}
    if name in protocol_and_storage:
        forbidden.add("taiji-engine")
    for dependency in sorted(edges[name] & forbidden):
        sys.exit(f"Forbidden workspace dependency: {name} -> {dependency}")

for filename, column in [("spec.md", "Direct dependencies"), ("spec.zh-CN.md", "直接依赖")]:
    path = root / "docs" / filename
    table = path.read_text().split(f"| Crate | {column} |\n", 1)[1].split("\n\n", 1)[0]
    documented = {}
    for line in table.splitlines()[1:]:
        cells = line.strip("|").split("|")
        name = cells[0].strip().strip("`")
        documented[name] = set(re.findall(r"`([^`]+)`", cells[1]))
    if documented != edges:
        mismatches = sorted(n for n in documented.keys() | edges if documented.get(n) != edges.get(n))
        sys.exit(f"{filename}: update direct dependencies for {', '.join(mismatches)}")
