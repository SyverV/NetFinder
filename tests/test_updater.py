import io
import os
import tempfile
import unittest
import zipfile
from unittest import mock

from net_finder import updater


def _zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, text in files.items():
            z.writestr("owner-NetFinder-abc123/" + name, text)
    return buf.getvalue()


class UpdaterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        os.makedirs(os.path.join(self.root, "net_finder"))
        with open(os.path.join(self.root, "net_finder", "__init__.py"), "w") as f:
            f.write("old")
        with open(os.path.join(self.root, "net_finder", "gone.py"), "w") as f:
            f.write("old file removed upstream")
        with open(os.path.join(self.root, "my notes.txt"), "w") as f:
            f.write("user file")
        patches = [mock.patch.object(updater, "ROOT", self.root),
                   mock.patch.object(updater, "STAMP", os.path.join(self.root, "installed_commit.txt"))]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        self.tmp.cleanup()

    def read(self, *parts):
        with open(os.path.join(self.root, *parts)) as f:
            return f.read()

    def test_install_replaces_program_and_keeps_other_files(self):
        blob = _zip({"net_finder/__init__.py": "new", "README.md": "readme"})
        with mock.patch.object(updater, "_get", return_value=blob):
            updater.install("abc123")
        self.assertEqual(self.read("net_finder", "__init__.py"), "new")
        self.assertFalse(os.path.exists(os.path.join(self.root, "net_finder", "gone.py")))
        self.assertEqual(self.read("README.md"), "readme")
        self.assertEqual(self.read("my notes.txt"), "user file")
        self.assertEqual(updater.installed_commit(), "abc123")
        self.assertFalse(os.path.exists(os.path.join(self.root, "_update_new")))
        self.assertFalse(os.path.exists(os.path.join(self.root, "_update_old")))

    def test_rejects_download_that_is_not_the_program(self):
        blob = _zip({"something/else.py": "x"})
        with mock.patch.object(updater, "_get", return_value=blob):
            with self.assertRaises(updater.UpdateError):
                updater.install("abc123")
        self.assertEqual(self.read("net_finder", "__init__.py"), "old")

    def test_git_copy_is_never_overwritten_with_a_download(self):
        os.makedirs(os.path.join(self.root, ".git"))  # broken git folder: git fails
        blob = _zip({"net_finder/__init__.py": "new"})
        with mock.patch.object(updater, "_get", return_value=blob):
            with self.assertRaises(updater.UpdateError):
                updater.install("abc123")
        self.assertEqual(self.read("net_finder", "__init__.py"), "old")


if __name__ == "__main__":
    unittest.main()
