"""Generate the checked-in CycloneDX inventory without running the legacy installer."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
CATALOG = "scripts/sbom-inputs.json"
OUTPUT = "sbom.cdx.json"
NON_INPUTS = {
    ".github/ISSUE_TEMPLATE.md",
    ".github/workflows/cyclonedx-sbom.yml",
    ".gitignore",
    "CHANGELOG",
    "LICENSE",
    "README.md",
    CATALOG,
    OUTPUT,
    "scripts/sbom.py",
    "scripts/test_sbom.py",
}


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")


def reviewed_inputs(expected):
    tracked = subprocess.check_output(
        ["git", "ls-files", "--cached", "-z"], cwd=ROOT
    ).decode("utf-8").split("\0")
    paths = set(tracked[:-1]) - NON_INPUTS
    added = paths - expected.keys()
    removed = expected.keys() - paths
    if added or removed:
        changes = [f"new: {path}" for path in sorted(added)]
        changes.extend(f"removed: {path}" for path in sorted(removed))
        raise ValueError("review changed SBOM inputs: " + ", ".join(changes))

    changed = []
    for path, digest in sorted(expected.items()):
        source = ROOT / path
        if source.is_symlink() or not source.is_file():
            raise ValueError(f"SBOM input must be a regular file: {path}")
        if hashlib.sha256(source.read_bytes()).hexdigest() != digest:
            changed.append(path)
    if changed:
        raise ValueError("review changed SBOM inputs: " + ", ".join(changed))


def generate():
    catalog = json.loads((ROOT / CATALOG).read_bytes())
    inputs = catalog["inputs"]
    reviewed_inputs(inputs)
    components = catalog["components"]
    seen = {"EyeWitness"}
    for component in components:
        ref = component["bom-ref"]
        if ref in seen or ref.startswith("file:"):
            raise ValueError(f"duplicate or reserved SBOM component reference: {ref}")
        seen.add(ref)
        occurrences = component["evidence"]["occurrences"]
        if not occurrences or any(item["location"] not in inputs for item in occurrences):
            raise ValueError(f"SBOM component lacks a reviewed evidence path: {ref}")

    for path, digest in inputs.items():
        if path.startswith("bin/") and Path(path).name != ".gitignore":
            components.append({
                "type": "file",
                "bom-ref": f"file:{path}",
                "name": path,
                "hashes": [{"alg": "SHA-256", "content": digest}],
            })

    return json_bytes({
        "$schema": "https://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {"type": "application", "bom-ref": "EyeWitness", "name": "EyeWitness"},
            "properties": [{
                "name": "eyewitness:sbom:reviewed-inputs-sha256",
                "value": hashlib.sha256(json_bytes(inputs)).hexdigest(),
            }],
        },
        "components": sorted(components, key=lambda component: component["bom-ref"]),
        "compositions": [{"aggregate": "incomplete", "assemblies": ["EyeWitness"]}],
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="require a current checked-in SBOM")
    args = parser.parse_args()
    try:
        generated = generate()
        output = ROOT / OUTPUT
        if args.check:
            if not output.is_file() or output.is_symlink() or output.read_bytes() != generated:
                raise ValueError(f"{OUTPUT} is missing or stale. Run python3 scripts/sbom.py.")
        else:
            if output.is_symlink():
                raise ValueError(f"{OUTPUT} must be a regular file")
            output.write_bytes(generated)
    except (KeyError, OSError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"SBOM check failed: {error}\n")


if __name__ == "__main__":
    main()
