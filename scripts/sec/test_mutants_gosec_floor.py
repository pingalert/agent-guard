import subprocess
import tempfile
import unittest
from pathlib import Path

import mutants_gosec_floor as mutants


class MirrorTests(unittest.TestCase):
    def test_mirror_links_git_so_history_tests_can_read_commits(self):
        with tempfile.TemporaryDirectory() as tmp:
            mirror = Path(tmp)
            sec = mutants.build_mirror(mirror)
            self.assertTrue((mirror / ".git").is_symlink())
            self.assertTrue((sec / "run_appsec.py").is_file())
            self.assertFalse((mirror / "scripts").is_symlink())
            head = subprocess.run(["git", "-C", str(mirror), "rev-parse", "--verify", "HEAD"],
                                  capture_output=True, text=True)
            self.assertEqual(0, head.returncode, head.stderr)


class MutantAnchorTests(unittest.TestCase):
    def test_every_mutant_anchor_occurs_once_in_run_appsec(self):
        # The rule main() enforces before it mutates anything: a stale anchor makes the tool return 2.
        source = (mutants.HERE / "run_appsec.py").read_text(encoding="utf-8")
        for name, (old, _new) in mutants.MUTANTS.items():
            with self.subTest(mutant=name):
                self.assertEqual(1, source.count(old), name)


if __name__ == "__main__":
    unittest.main()
