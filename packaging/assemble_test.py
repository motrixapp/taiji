"""Release assembly names each archive after the tag and the target, and rejects stale versions and unreviewed source inputs."""
import argparse
import hashlib
import json
import os
import tempfile
import tarfile
import zipfile
import unittest
from pathlib import Path
from unittest.mock import patch

import assemble


class AssemblyTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "LICENSE").write_text("engine license")
        license_root = self.root / "packaging" / "licenses"
        license_root.mkdir(parents=True)
        (license_root / "supplements.json").write_text("{}")
        (self.root / "taiji").write_bytes(b"engine binary")
        self.args = argparse.Namespace(target="aarch64-apple-darwin", platform="macos-arm64",
            binary=str(self.root / "taiji"), output=str(self.root / "out"), version="v0.2.0")
        self.metadata = {"workspace_root": str(self.root),
            "packages": [{"id": "taiji", "name": "taiji", "version": "0.2.0", "source": None}],
            "resolve": {"nodes": [{"id": "taiji", "deps": []}]}}
        self.dirty = ""

    def run_command(self, *args):
        if args[:2] == ("cargo", "metadata"):
            return json.dumps(self.metadata)
        if args[:2] == ("git", "status"):
            return self.dirty
        if args[:2] == ("git", "show"):
            return "1700000000"
        if args[:2] == ("git", "rev-parse"):
            return "a" * 40
        if args[:2] == ("rustc", "--version"):
            return "rustc fixture"
        raise AssertionError(args)

    def test_tag_mismatch_writes_nothing(self):
        self.args.version = "v0.1.0"
        with patch.object(assemble, "run", self.run_command), self.assertRaises(ValueError):
            assemble.assemble(self.args)
        self.assertFalse(Path(self.args.output).exists())

    def test_ci_rejects_dirty_source(self):
        self.dirty = " M Cargo.toml"
        with patch.object(assemble, "run", self.run_command), patch.dict(assemble.os.environ,
            {"GITHUB_ACTIONS": "true"}), self.assertRaises(ValueError):
            assemble.assemble(self.args)
        self.assertFalse(Path(self.args.output).exists())

    def test_checksums_bind_every_shipped_file(self):
        with patch.object(assemble, "run", self.run_command):
            assemble.assemble(self.args)
        output = Path(self.args.output)
        manifest = json.loads((output / "VERSION.json").read_text())
        self.assertEqual(manifest["version"], "0.2.0")
        self.assertEqual(manifest["git_sha"], "a" * 40)
        records = dict(line.split("  ")[::-1] for line in
            (output / "SHA256SUMS").read_text().splitlines())
        self.assertEqual(set(records), {p.name for p in output.iterdir()} - {"SHA256SUMS"})
        for name, digest in records.items():
            self.assertEqual(digest, hashlib.sha256((output / name).read_bytes()).hexdigest())

    def test_zip_and_tar_preserve_the_same_release_directory(self):
        directory = self.root / assemble.release_stem("v0.2.0", "x86_64-pc-windows-msvc")
        directory.mkdir()
        (directory / "taiji.exe").write_bytes(b"binary")
        (directory / "SHA256SUMS").write_text("checksum")
        expected = {f"{directory.name}/taiji.exe": b"binary",
                    f"{directory.name}/SHA256SUMS": b"checksum"}
        for extension in ("zip", "tar.gz"):
            destination = self.root / f"release.{extension}"
            assemble.archive_release(directory, destination)
            if extension == "zip":
                with zipfile.ZipFile(destination) as archive:
                    actual = {name: archive.read(name) for name in archive.namelist()}
            else:
                with tarfile.open(destination) as archive:
                    actual = {member.name: archive.extractfile(member).read()
                              for member in archive.getmembers() if member.isfile()}
            self.assertEqual(actual, expected)

    def test_release_stem_names_the_archive_and_its_directory(self):
        # One form for every target: the plain version and the Rust target
        # triple, whichever way the tag spells the version.
        self.assertEqual(assemble.release_stem("v0.9.3", "aarch64-apple-darwin"),
                         "taiji-0.9.3-aarch64-apple-darwin")
        self.assertEqual(assemble.release_stem("0.9.3", "aarch64-apple-darwin"),
                         "taiji-0.9.3-aarch64-apple-darwin")
        targets = ("aarch64-apple-darwin", "x86_64-apple-darwin",
                   "x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu",
                   "x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc", "aarch64-linux-android")
        names = [assemble.release_stem("v0.9.3", target) for target in targets]
        self.assertEqual(len(set(names)), len(targets))
        for target, name in zip(targets, names):
            self.assertTrue(name.startswith("taiji-0.9.3-"), name)
            self.assertTrue(name.endswith(target), name)

    def test_cli_derives_the_archive_from_the_tag_and_target(self):
        # The name is not an option: the workflow passes the tag and the
        # target, and gets the archive path back.
        cwd = os.getcwd()
        os.chdir(self.root)
        self.addCleanup(os.chdir, cwd)
        with patch.object(assemble, "run", self.run_command):
            archive = assemble.main(["--version", "v0.2.0", "--target", "aarch64-apple-darwin",
                "--platform", "macos-arm64", "--binary", str(self.root / "taiji"),
                "--archive-format", "tar.gz"])
        self.assertEqual(archive, "taiji-0.2.0-aarch64-apple-darwin.tar.gz")
        self.assertTrue((self.root / archive).is_file())
        # One top-level directory, named like the archive.
        with tarfile.open(self.root / archive) as bundle:
            roots = {member.name.split("/")[0] for member in bundle.getmembers()}
        self.assertEqual(roots, {"taiji-0.2.0-aarch64-apple-darwin"})
        manifest = json.loads((self.root / "taiji-0.2.0-aarch64-apple-darwin" / "VERSION.json").read_text())
        self.assertEqual(manifest["target"], "aarch64-apple-darwin")
        self.assertEqual(manifest["platform_layout"], "taiji-0.2.0-aarch64-apple-darwin")

    def test_license_paths_cannot_escape_package(self):
        package = self.root / "dependency"
        package.mkdir()
        (package / "LICENSE").symlink_to(self.root / "LICENSE")
        self.assertEqual(assemble.license_files({"manifest_path": str(package / "Cargo.toml"),
            "license_file": "../LICENSE"}), [])


if __name__ == "__main__":
    unittest.main()
