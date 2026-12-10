"""Exercise the SBOM CLI with a small independent Git checkout."""

import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


class SbomTest(unittest.TestCase):
    def setUp(self):
        checkout = tempfile.TemporaryDirectory()
        self.addCleanup(checkout.cleanup)
        self.root = Path(checkout.name)
        self.output = self.root / "sbom.cdx.json"
        (self.root / "scripts").mkdir()
        (self.root / "bin").mkdir()
        shutil.copyfile(Path(__file__).with_name("sbom.py"), self.root / "scripts/sbom.py")
        self.input = self.root / "bin/vendor.js"
        self.input.write_bytes(b"example vendor bytes\n")
        self.review_inputs()
        self.git("init", "--quiet")
        self.git("add", ".")
        self.assertEqual(self.run_sbom().returncode, 0)

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.root, check=True)

    def review_inputs(self):
        self.digest = hashlib.sha256(self.input.read_bytes()).hexdigest()
        catalog = {
            "inputs": {"bin/vendor.js": self.digest},
            "components": [{
                "type": "library",
                "bom-ref": "example",
                "name": "Example",
                "evidence": {"occurrences": [{"location": "bin/vendor.js"}]},
            }],
        }
        (self.root / "scripts/sbom-inputs.json").write_text(json.dumps(catalog), encoding="utf-8")

    def run_sbom(self, *args):
        return subprocess.run(
            [sys.executable, "scripts/sbom.py", *args],
            cwd=self.root, text=True, capture_output=True,
        )

    def assert_failure(self, result, detail):
        self.assertEqual(result.returncode, 1)
        self.assertIn(detail, result.stderr)

    def test_written_sbom_is_deterministic_and_contains_file_hash(self):
        original = self.output.read_bytes()
        self.assertEqual(self.run_sbom().returncode, 0)
        self.assertEqual(self.output.read_bytes(), original)
        self.assertEqual(self.run_sbom("--check").returncode, 0)
        document = json.loads(original)
        self.assertEqual(document["compositions"][0]["aggregate"], "incomplete")
        components = {item["bom-ref"]: item for item in document["components"]}
        self.assertNotIn("version", components["example"])
        self.assertEqual(components["file:bin/vendor.js"]["hashes"][0]["content"], self.digest)

    def test_missing_and_altered_artifacts_fail(self):
        self.output.unlink()
        self.assert_failure(self.run_sbom("--check"), "missing or stale")
        self.output.write_text("{", encoding="utf-8")
        self.assert_failure(self.run_sbom("--check"), "missing or stale")

    def test_changed_input_requires_review_and_regeneration(self):
        self.input.write_text("changed bytes", encoding="utf-8")
        self.assert_failure(self.run_sbom("--check"), "review changed SBOM inputs: bin/vendor.js")
        self.assert_failure(self.run_sbom(), "review changed SBOM inputs: bin/vendor.js")
        self.review_inputs()
        self.assert_failure(self.run_sbom("--check"), "missing or stale")
        self.assertEqual(self.run_sbom().returncode, 0)
        self.assertEqual(self.run_sbom("--check").returncode, 0)

    def test_new_tracked_manifest_requires_review(self):
        (self.root / "requirements.txt").write_text("example==1.0\n", encoding="utf-8")
        self.git("add", "requirements.txt")
        self.assert_failure(self.run_sbom("--check"), "new: requirements.txt")

    def test_removed_tracked_input_requires_review(self):
        self.git("rm", "--quiet", "--force", "bin/vendor.js")
        self.assert_failure(self.run_sbom("--check"), "removed: bin/vendor.js")


if __name__ == "__main__":
    unittest.main()
