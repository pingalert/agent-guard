import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_dockerfile_copies as c

DOCKERFILE = """FROM golang AS build
COPY go.mod go.sum ./
COPY cmd/svc ./cmd/svc
COPY internal/shared/a ./internal/shared/a
COPY --from=build /x /x
COPY internal/shared/b \\
     internal/shared/c ./internal/shared/
"""


MODULE = "example.com/pub/mod"  # not the private module name: the check must read the module from go.mod


def fake_deps(root, _svc):
    m = c.module_path(root)
    return ["fmt", m + "/cmd/svc", m + "/internal/shared/a", m + "/internal/shared/a/sub",
            m + "/internal/shared/c", m + "/internal/shared/d", "github.com/x/y"]


class CheckTests(unittest.TestCase):
    def fixture(self, with_cmd=True):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / "go.mod").write_text(f"module {MODULE}\n\ngo 1.27.1\n")
        (root / "deploy/local").mkdir(parents=True)
        (root / "deploy/local/Dockerfile.svc").write_text(DOCKERFILE)
        (root / "deploy/local/Dockerfile.nocmd").write_text(DOCKERFILE)
        if with_cmd:
            (root / "cmd/svc").mkdir(parents=True)
        return root

    def test_copy_sources_handles_continuations_and_from(self):
        self.assertEqual(c.copy_sources(DOCKERFILE), ["go.mod", "go.sum", "cmd/svc", "internal/shared/a",
                                                      "internal/shared/b", "internal/shared/c"])

    def test_reports_uncovered_packages_only(self):
        root = self.fixture()
        self.assertEqual(c.check(root, fake_deps), {"Dockerfile.svc": ["internal/shared/d"]})

    def test_module_path_is_read_from_go_mod(self):
        root = self.fixture()
        self.assertEqual(c.module_path(root), MODULE)
        (root / "go.mod").write_text("// c\nmodule \"other.example/x\" // t\n")
        self.assertEqual(c.module_path(root), "other.example/x")
        (root / "go.mod").write_text("go 1.27.1\n")
        with self.assertRaises(ValueError):
            c.module_path(root)

    def test_parent_copy_covers_children_but_not_siblings(self):
        self.assertTrue(c.covered("internal/shared/a/sub", ["internal/shared/a"]))
        self.assertFalse(c.covered("internal/shared/ab", ["internal/shared/a"]))

    def test_complete_dockerfile_passes_and_main_exit_codes(self):
        root = self.fixture()
        complete = lambda r, _s: [c.module_path(r) + "/internal/shared/a"]
        self.assertEqual(c.check(root, complete), {})
        orig = c.go_deps
        try:
            c.go_deps = complete
            c.check.__defaults__ = (complete,)
            self.assertEqual(c.main(["--root", str(root)]), 0)
            c.go_deps = fake_deps
            c.check.__defaults__ = (fake_deps,)
            self.assertEqual(c.main(["--root", str(root)]), 1)
        finally:
            c.go_deps = orig
            c.check.__defaults__ = (orig,)


if __name__ == "__main__":
    unittest.main()
