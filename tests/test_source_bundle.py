from __future__ import annotations

import hashlib
import json
import shutil
import stat
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

from scripts.build_source_bundle import (
    ARCHIVE_FORMAT,
    FIXED_ZIP_TIMESTAMP,
    SourceBundleError,
    build_source_bundle,
    verify_source_bundle,
)


def _git(repo: Path, *arguments: str, stdin: bytes | None = None) -> bytes:
    completed = subprocess.run(
        ["git", *arguments],
        cwd=repo,
        input=stdin,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if completed.returncode != 0:
        raise AssertionError(completed.stderr.decode("utf-8", errors="replace"))
    return completed.stdout


def _write(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)


class SourceBundleContractTests(unittest.TestCase):
    def setUp(self) -> None:
        if shutil.which("git") is None:
            self.skipTest("Git is required for source-bundle contract tests")
        self.temporary = tempfile.TemporaryDirectory(prefix="buildproof-source-bundle-test-")
        self.root = Path(self.temporary.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        _git(self.repo, "init", "--quiet")
        _git(self.repo, "config", "user.name", "BuildProof Test")
        _git(self.repo, "config", "user.email", "buildproof-test.invalid@example.invalid")
        _git(self.repo, "config", "core.autocrlf", "false")
        # Keep the synthetic index mode stable even on Windows filesystems that
        # cannot materialize POSIX executable bits in the worktree.
        _git(self.repo, "config", "core.filemode", "false")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _commit_safe_tree(self) -> str:
        _write(
            self.repo / ".gitignore",
            b".env\nevidence/\n.venv/\nignored.txt\n*.zip\n*.manifest.json\n",
        )
        _write(self.repo / "README.md", b"# Portable project\n")
        _write(self.repo / "src" / "main.py", b"print('safe')\n")
        _write(self.repo / "scripts" / "run.sh", b"#!/bin/sh\necho safe\n")
        _git(self.repo, "add", ".")
        _git(self.repo, "update-index", "--chmod=+x", "scripts/run.sh")
        _git(self.repo, "commit", "--quiet", "-m", "fixture")
        return _git(self.repo, "rev-parse", "HEAD").decode("ascii").strip()

    def _build_twice(self, commit: str) -> tuple[Path, Path, Path, Path]:
        archive_one = self.root / "one.zip"
        manifest_one = self.root / "one.manifest.json"
        archive_two = self.root / "two.zip"
        manifest_two = self.root / "two.manifest.json"
        build_source_bundle(
            self.repo,
            archive_one,
            manifest_one,
            expected_commit=commit,
        )
        build_source_bundle(
            self.repo,
            archive_two,
            manifest_two,
            expected_commit=commit,
        )
        return archive_one, manifest_one, archive_two, manifest_two

    def test_build_is_byte_identical_and_manifest_is_path_free(self) -> None:
        commit = self._commit_safe_tree()
        archive_one, manifest_one, archive_two, manifest_two = self._build_twice(commit)

        self.assertEqual(archive_one.read_bytes(), archive_two.read_bytes())
        self.assertEqual(manifest_one.read_bytes(), manifest_two.read_bytes())
        manifest = json.loads(manifest_one.read_text(encoding="utf-8"))
        self.assertEqual(manifest["archive_format"], ARCHIVE_FORMAT)
        self.assertEqual(manifest["git_commit"], commit)
        self.assertEqual(
            manifest["zip_sha256"], hashlib.sha256(archive_one.read_bytes()).hexdigest()
        )
        self.assertNotIn(str(self.repo), manifest_one.read_text(encoding="utf-8"))
        self.assertEqual(
            [item["path"] for item in manifest["files"]],
            sorted(item["path"] for item in manifest["files"]),
        )

        with zipfile.ZipFile(archive_one) as archive:
            for info in archive.infolist():
                self.assertEqual(info.date_time, FIXED_ZIP_TIMESTAMP)
                self.assertEqual(info.compress_type, zipfile.ZIP_STORED)
                self.assertEqual(info.create_system, 3)
                self.assertFalse(stat.S_ISLNK(info.external_attr >> 16))

    def test_only_safe_tracked_files_are_bundled_and_safe_extract_works(self) -> None:
        commit = self._commit_safe_tree()
        secret = b"AIza" + b"A" * 35
        host_path = b"C:\\" + b"Users\\private-user\\project\\secret.txt"
        _write(self.repo / ".env", b"API_KEY=" + secret + b"\n")
        _write(self.repo / "evidence" / "report.txt", host_path)
        _write(self.repo / ".venv" / "host.txt", host_path)
        _write(self.repo / "ignored.txt", b"ignored-local-artifact")
        archive = self.root / "source.zip"
        manifest = self.root / "source.manifest.json"

        build_source_bundle(self.repo, archive, manifest, expected_commit=commit)
        payload = archive.read_bytes() + manifest.read_bytes()
        self.assertNotIn(secret, payload)
        self.assertNotIn(host_path, payload)
        self.assertNotIn(b"ignored-local-artifact", payload)
        with zipfile.ZipFile(archive) as source_zip:
            names = source_zip.namelist()
        self.assertEqual(names, [".gitignore", "README.md", "scripts/run.sh", "src/main.py"])
        self.assertTrue(all(".git" not in Path(name).parts for name in names))

        extracted = self.root / "extracted"
        report = verify_source_bundle(
            archive,
            manifest,
            repo_root=self.repo,
            expected_commit=commit,
            extract_to=extracted,
        )
        self.assertTrue(report["valid"])
        self.assertTrue(report["extracted"])
        self.assertEqual((extracted / "src" / "main.py").read_bytes(), b"print('safe')\n")
        self.assertFalse((extracted / ".env").exists())
        self.assertFalse((extracted / "evidence").exists())

    def test_dirty_untracked_or_modified_tree_is_rejected(self) -> None:
        commit = self._commit_safe_tree()
        _write(self.repo / "pending.txt", b"not committed")
        with self.assertRaisesRegex(SourceBundleError, "dirty"):
            build_source_bundle(
                self.repo,
                self.root / "dirty.zip",
                self.root / "dirty.json",
                expected_commit=commit,
            )
        (self.repo / "pending.txt").unlink()
        _write(self.repo / "README.md", b"modified\n")
        with self.assertRaisesRegex(SourceBundleError, "dirty"):
            build_source_bundle(
                self.repo,
                self.root / "modified.zip",
                self.root / "modified.json",
                expected_commit=commit,
            )

    def test_uncommitted_or_wrong_commit_is_rejected(self) -> None:
        with self.assertRaisesRegex(SourceBundleError, "UNCOMMITTED"):
            build_source_bundle(
                self.repo,
                self.root / "unborn.zip",
                self.root / "unborn.json",
                expected_commit="0" * 40,
            )
        commit = self._commit_safe_tree()
        wrong = ("0" if commit[0] != "0" else "1") + commit[1:]
        with self.assertRaisesRegex(SourceBundleError, "does not equal"):
            build_source_bundle(
                self.repo,
                self.root / "wrong.zip",
                self.root / "wrong.json",
                expected_commit=wrong,
            )
        with self.assertRaisesRegex(SourceBundleError, "UNCOMMITTED"):
            build_source_bundle(
                self.repo,
                self.root / "label.zip",
                self.root / "label.json",
                expected_commit="UNCOMMITTED",
            )

    def test_zip_or_manifest_tamper_is_rejected(self) -> None:
        commit = self._commit_safe_tree()
        archive, manifest, _, _ = self._build_twice(commit)
        tampered_archive = self.root / "tampered.zip"
        payload = bytearray(archive.read_bytes())
        payload[len(payload) // 2] ^= 0x01
        tampered_archive.write_bytes(payload)
        with self.assertRaisesRegex(SourceBundleError, "SHA-256"):
            verify_source_bundle(
                tampered_archive, manifest, repo_root=self.repo, expected_commit=commit
            )

        tampered_manifest = self.root / "tampered.manifest.json"
        data = json.loads(manifest.read_text(encoding="utf-8"))
        data["files"][0]["sha256"] = "0" * 64
        tampered_manifest.write_bytes(
            (
                json.dumps(data, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
                + "\n"
            ).encode("utf-8")
        )
        with self.assertRaisesRegex(SourceBundleError, "content does not match"):
            verify_source_bundle(
                archive, tampered_manifest, repo_root=self.repo, expected_commit=commit
            )

    def test_manifest_path_traversal_and_noncanonical_names_are_rejected(self) -> None:
        commit = self._commit_safe_tree()
        archive, manifest, _, _ = self._build_twice(commit)
        data = json.loads(manifest.read_text(encoding="utf-8"))
        data["files"][0]["path"] = "../escape.txt"
        traversal_manifest = self.root / "traversal.manifest.json"
        traversal_manifest.write_bytes(
            (
                json.dumps(data, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
                + "\n"
            ).encode("utf-8")
        )
        with self.assertRaisesRegex(SourceBundleError, "traversal|non-canonical"):
            verify_source_bundle(
                archive, traversal_manifest, repo_root=self.repo, expected_commit=commit
            )

        data["files"][0]["path"] = "C:/escape.txt"
        traversal_manifest.write_bytes(
            (
                json.dumps(data, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
                + "\n"
            ).encode("utf-8")
        )
        with self.assertRaisesRegex(SourceBundleError, "Windows|absolute"):
            verify_source_bundle(
                archive, traversal_manifest, repo_root=self.repo, expected_commit=commit
            )

    def test_tracked_secret_and_embedded_host_path_are_rejected(self) -> None:
        _write(self.repo / "credentials.json", b'{"private_key":"not-even-needed"}\n')
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "--quiet", "-m", "tracked credential")
        commit = _git(self.repo, "rev-parse", "HEAD").decode("ascii").strip()
        with self.assertRaisesRegex(SourceBundleError, "secret-bearing"):
            build_source_bundle(
                self.repo,
                self.root / "secret.zip",
                self.root / "secret.json",
                expected_commit=commit,
            )

        _git(self.repo, "rm", "--quiet", "credentials.json")
        _write(
            self.repo / "notes.txt",
            b"local=C:\\" + b"Users\\private-user\\repo\\file\n",
        )
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "--quiet", "-m", "tracked host path")
        commit = _git(self.repo, "rev-parse", "HEAD").decode("ascii").strip()
        with self.assertRaisesRegex(SourceBundleError, "user-home path"):
            build_source_bundle(
                self.repo,
                self.root / "host.zip",
                self.root / "host.json",
                expected_commit=commit,
            )

    def test_tracked_symlink_mode_is_rejected_without_os_symlink_support(self) -> None:
        _write(self.repo / "target.txt", b"target\n")
        _write(self.repo / "link", b"target.txt")
        _git(self.repo, "add", ".")
        object_id = _git(self.repo, "hash-object", "-w", "--stdin", stdin=b"target.txt").decode(
            "ascii"
        ).strip()
        _git(self.repo, "update-index", "--add", "--cacheinfo", f"120000,{object_id},link")
        _git(self.repo, "commit", "--quiet", "-m", "symlink tree entry")
        commit = _git(self.repo, "rev-parse", "HEAD").decode("ascii").strip()
        # With core.symlinks=false Git represents a committed symlink as a plain
        # text file in the worktree, so this fixture is portable to Windows.
        if _git(
            self.repo, "status", "--porcelain=v1", "-z", "--untracked-files=all"
        ):
            self.skipTest("this Git installation cannot materialize a clean symlink fixture")
        with self.assertRaisesRegex(SourceBundleError, "symlink"):
            build_source_bundle(
                self.repo,
                self.root / "symlink.zip",
                self.root / "symlink.json",
                expected_commit=commit,
            )

    def test_extract_refuses_existing_destination(self) -> None:
        commit = self._commit_safe_tree()
        archive, manifest, _, _ = self._build_twice(commit)
        destination = self.root / "existing"
        destination.mkdir()
        marker = destination / "keep.txt"
        marker.write_text("keep", encoding="utf-8")
        with self.assertRaisesRegex(SourceBundleError, "must not already exist"):
            verify_source_bundle(
                archive,
                manifest,
                repo_root=self.repo,
                expected_commit=commit,
                extract_to=destination,
            )
        self.assertEqual(marker.read_text(encoding="utf-8"), "keep")

    def test_verify_rejects_self_consistent_bundle_not_matching_git(self) -> None:
        commit = self._commit_safe_tree()
        archive, manifest, _, _ = self._build_twice(commit)
        data = json.loads(manifest.read_text(encoding="utf-8"))
        replacement = b"-----BEGIN " + b"PRIVATE KEY-----\nforged\n"
        target = next(item for item in data["files"] if item["path"] == "README.md")
        target["size"] = len(replacement)
        target["sha256"] = hashlib.sha256(replacement).hexdigest()

        forged_archive = self.root / "forged.zip"
        with zipfile.ZipFile(forged_archive, "w", allowZip64=True) as output:
            output.comment = b""
            with zipfile.ZipFile(archive) as source:
                for item in data["files"]:
                    content = replacement if item["path"] == "README.md" else source.read(item["path"])
                    info = zipfile.ZipInfo(item["path"], date_time=FIXED_ZIP_TIMESTAMP)
                    info.compress_type = zipfile.ZIP_STORED
                    info.create_system = 3
                    permissions = 0o755 if item["mode"] == "100755" else 0o644
                    info.external_attr = (stat.S_IFREG | permissions) << 16
                    info.internal_attr = 0
                    info.extra = b""
                    info.comment = b""
                    output.writestr(info, content)
        data["zip_sha256"] = hashlib.sha256(forged_archive.read_bytes()).hexdigest()
        forged_manifest = self.root / "forged.manifest.json"
        forged_manifest.write_bytes(
            (json.dumps(data, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
        )
        with self.assertRaisesRegex(SourceBundleError, "private-key|committed Git"):
            verify_source_bundle(
                forged_archive,
                forged_manifest,
                repo_root=self.repo,
                expected_commit=commit,
            )

    def test_verify_requires_the_exact_clean_repository_root(self) -> None:
        commit = self._commit_safe_tree()
        archive, manifest, _, _ = self._build_twice(commit)
        _write(self.repo / "pending.txt", b"dirty\n")
        with self.assertRaisesRegex(SourceBundleError, "dirty"):
            verify_source_bundle(
                archive,
                manifest,
                repo_root=self.repo,
                expected_commit=commit,
            )
        (self.repo / "pending.txt").unlink()
        with self.assertRaisesRegex(SourceBundleError, "exact Git repository root"):
            verify_source_bundle(
                archive,
                manifest,
                repo_root=self.repo / "src",
                expected_commit=commit,
            )

    def test_build_never_overwrites_existing_output(self) -> None:
        commit = self._commit_safe_tree()
        archive = self.root / "existing.zip"
        manifest = self.root / "new.manifest.json"
        archive.write_bytes(b"keep-this-file")
        with self.assertRaisesRegex(SourceBundleError, "overwrite"):
            build_source_bundle(
                self.repo,
                archive,
                manifest,
                expected_commit=commit,
            )
        self.assertEqual(archive.read_bytes(), b"keep-this-file")
        self.assertFalse(manifest.exists())


if __name__ == "__main__":
    unittest.main()
