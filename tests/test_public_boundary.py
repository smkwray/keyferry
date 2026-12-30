import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name: str, path: Path):
    import sys

    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


SCAN = load("check_public_tree", ROOT / "scripts" / "check_public_tree.py")
PACKAGE = load("package_controller_release", ROOT / "scripts" / "package_controller_release.py")


class PublicBoundaryTests(unittest.TestCase):
    def setUp(self):
        # The developer's own Git hooks and settings must not run on the fixture repositories.
        isolated = unittest.mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": os.devnull})
        isolated.start()
        self.addCleanup(isolated.stop)
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.project = self.root / "project"
        (self.project / "scripts").mkdir(parents=True)
        (self.project / "scripts" / "install_windows_controller.ps1").write_text("installer\n")
        (self.project / "scripts" / "install_unix_controller.sh").write_text("installer\n")
        self.registry = self.root / "private-identifiers.txt"
        self.uuid = "12345678-1234-4234-9234-123456789abc"
        self.mac_bytes = bytes((0x10, 0x20, 0x30, 0x40, 0x50, 0x60))
        self.mac = ":".join(f"{value:02x}" for value in self.mac_bytes)
        self.secret = bytes(range(32))
        self.der = b"\x30\x16\x02\x01\x01\x04\x11private-der-value"
        self.registry.write_text(f"private-machine-z9\n{self.uuid}\n{self.mac}\n{self.secret.hex()}\n")
        private_der = self.project / "secrets" / "private-cert.der"
        private_der.parent.mkdir()
        private_der.write_bytes(self.der)

    def tearDown(self):
        self.temporary.cleanup()

    def windows_inputs(self, contaminated: bytes | None = None):
        paths = []
        for index, name in enumerate(("controller.exe", "daemon.exe", "pairing.exe", "keyctl.exe")):
            path = self.root / name
            path.write_bytes(contaminated if index == 0 and contaminated else name.encode())
            paths.append(path)
        return paths

    def mac_app(self) -> Path:
        app = self.root / "Keyferry.app"
        for relative in SCAN.MACOS_MEMBERS:
            if not relative.startswith("Keyferry.app/"):
                continue
            path = app / relative.removeprefix("Keyferry.app/")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(relative.encode())
        return app

    def push_repo(self, name: str) -> tuple[Path, Path]:
        repo = self.root / name
        remote = self.root / (name + "-remote.git")
        repo.mkdir()
        subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
        for relative in (".gitattributes", ".githooks/pre-push", "scripts/check_public_tree.py"):
            destination = repo / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / relative, destination)
        (repo / ".githooks/pre-push").chmod(0o755)
        (repo / ".gitignore").write_text("secrets/\n")
        (repo / "source.txt").write_text("public fixture\n")
        (repo / "secrets").mkdir()
        (repo / "secrets/private-identifiers.txt").write_text("private-machine-z9\n")
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-qm", "public fixture"], cwd=repo, check=True)
        subprocess.run(["git", "config", "core.hooksPath", ".githooks"], cwd=repo, check=True)
        subprocess.run(["git", "init", "--bare", "-q", str(remote)], check=True)
        return repo, remote

    def test_pre_push_allows_public_branch_and_tag_and_deletion(self):
        repo, remote = self.push_repo("push-clean")
        for relative in ("apps/product/data/value.txt", "protocol/fixtures/data/value.txt"):
            path = repo / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("shared public data fixture\n")
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-qm", "public data directories"], cwd=repo, check=True)
        subprocess.run(["git", "tag", "preview"], cwd=repo, check=True)
        push = subprocess.run(["git", "push", str(remote), "main", "preview"],
                              cwd=repo, capture_output=True, text=True)
        self.assertEqual(push.returncode, 0, push.stderr)
        refs = subprocess.run(["git", "show-ref"], cwd=remote, check=True,
                              capture_output=True, text=True).stdout
        self.assertIn("refs/heads/main", refs)
        self.assertIn("refs/tags/preview", refs)
        deletion = subprocess.run(["git", "push", str(remote), ":refs/tags/preview"],
                                  cwd=repo, capture_output=True, text=True)
        self.assertEqual(deletion.returncode, 0, deletion.stderr)

    def test_pre_push_rejects_deleted_private_history(self):
        repo, remote = self.push_repo("push-history")
        private = repo / "innocent.bin"
        private.write_bytes(b"prefix\0private-machine-z9\0suffix")
        subprocess.run(["git", "add", "innocent.bin"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-qm", "add fixture"], cwd=repo, check=True)
        private.unlink()
        subprocess.run(["git", "commit", "-qam", "delete fixture"], cwd=repo, check=True)
        self.assertEqual(SCAN.current_tree_failures(repo, SCAN.private_patterns(repo)), [])
        push = subprocess.run(["git", "push", str(remote), "main"],
                              cwd=repo, capture_output=True, text=True)
        self.assertNotEqual(push.returncode, 0)
        self.assertIn("reachable objects contain private identity material", push.stdout)
        self.assertNotIn("private-machine-z9", push.stdout + push.stderr)
        self.assertNotEqual(subprocess.run(["git", "show-ref", "--verify", "refs/heads/main"],
                                          cwd=remote, capture_output=True).returncode, 0)

    def test_pre_push_rejects_private_and_reserved_destination_refs(self):
        repo, remote = self.push_repo("push-destinations")
        for destination, reason in (
            ("refs/heads/private-machine-z9", "publication ref name contains private identity material"),
            ("refs/tags/private-machine-z9", "publication ref name contains private identity material"),
            ("refs/t3/checkpoint", "Only branch and tag destination namespaces"),
            ("refs/private/backup", "Only branch and tag destination namespaces"),
        ):
            with self.subTest(destination=destination):
                push = subprocess.run(["git", "push", str(remote), "main", "main:" + destination],
                                      cwd=repo, capture_output=True, text=True)
                self.assertNotEqual(push.returncode, 0)
                self.assertIn(reason, push.stdout + push.stderr)
                self.assertNotIn("private-machine-z9", push.stdout + push.stderr)
                self.assertNotEqual(subprocess.run(["git", "show-ref"], cwd=remote,
                                                  capture_output=True).returncode, 0)

    def test_pre_push_rejects_private_tree_tags(self):
        repo, remote = self.push_repo("push-private-tree-tag")
        payload = b"unregistered-fixture-" + os.urandom(32)
        self.assertIsNone(SCAN._content_failure(payload, SCAN.private_patterns(repo)))
        for name in ("a.txt", "z.key"):
            (repo / name).write_bytes(payload)
        subprocess.run(["git", "add", "-f", "--", "a.txt", "z.key"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-qm", "private tree fixture"], cwd=repo, check=True)
        tree = subprocess.run(["git", "rev-parse", "HEAD^{tree}"], cwd=repo, check=True,
                              capture_output=True, text=True).stdout.strip()
        subprocess.run(["git", "tag", "-a", "tree-preview", tree, "-m", "tree fixture"], cwd=repo, check=True)
        for name in ("a.txt", "z.key"):
            (repo / name).unlink()
        subprocess.run(["git", "commit", "-qam", "delete tree fixtures"], cwd=repo, check=True)
        for source in (tree, "tree-preview"):
            push = subprocess.run(["git", "push", str(remote), source + ":refs/tags/tree-preview"],
                                  cwd=repo, capture_output=True, text=True)
            self.assertNotEqual(push.returncode, 0)
            self.assertIn("Git history contains a prohibited private path or filename", push.stdout)

    def test_pre_push_rejects_incomplete_or_malformed_input(self):
        repo, _ = self.push_repo("push-input")
        oid = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True,
                             capture_output=True, text=True).stdout.strip()
        valid = f"refs/heads/main {oid} refs/heads/main {'0' * 40}"
        supplied = self.root / "push-input.txt"
        for content, reason in (
            (valid, "Incomplete push input"),
            (valid + " extra\n", "Malformed push input"),
            ("refs/heads/main bad refs/heads/main bad\n", "Malformed push object hash"),
            ("\n", "Malformed push input"),
            (valid + "\nmissing fields\n", "Malformed push input"),
        ):
            with self.subTest(reason=reason, content=content):
                supplied.write_bytes(content.encode("ascii"))
                run = subprocess.run(["git", "hook", "run", "--to-stdin=" + str(supplied),
                                      "pre-push"], cwd=repo, capture_output=True, text=True)
                self.assertNotEqual(run.returncode, 0)
                self.assertIn(reason, run.stderr)

    def test_pre_push_rejects_missing_private_registry(self):
        repo, remote = self.push_repo("push-missing-registry")
        (repo / "secrets/private-cert.der").write_bytes(self.der)
        (repo / "secrets/private-identifiers.txt").unlink()
        push = subprocess.run(["git", "push", str(remote), "main"],
                              cwd=repo, capture_output=True, text=True)
        self.assertNotEqual(push.returncode, 0)
        self.assertIn("a populated readable private identity registry is required", push.stdout)

    def test_cli_requires_active_registry_despite_existing_secret_files(self):
        repo, _ = self.push_repo("registry-source")
        (repo / "secrets/private-cert.der").write_bytes(self.der)
        (repo / "secrets/secret.bin").write_bytes(self.secret)
        registry = repo / "secrets/private-identifiers.txt"
        for content in (None, "", "# empty registry\n\n", "x\n"):
            with self.subTest(registry_content=content):
                if content is None:
                    registry.unlink()
                else:
                    registry.write_text(content)
                self.assertTrue(SCAN.private_patterns(repo))
                run = subprocess.run([sys.executable, "scripts/check_public_tree.py",
                                      "--require-private-registry"],
                                     cwd=repo, capture_output=True, text=True)
                self.assertEqual(run.returncode, 1)
                self.assertIn("a populated readable private identity registry is required", run.stdout)
                self.assertNotIn("private-der-value", run.stdout + run.stderr)
        registry.write_text("private-machine-z9\n")
        run = subprocess.run([sys.executable, "scripts/check_public_tree.py",
                              "--require-private-registry"],
                             cwd=repo, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_private_storage_paths_fail_current_and_deleted_history_with_unknown_bytes(self):
        repo, _ = self.push_repo("private-storage-paths")
        patterns = SCAN.private_patterns(repo)
        payload = b"unregistered-fixture-" + os.urandom(32)
        self.assertIsNone(SCAN._content_failure(payload, patterns))
        private_paths = (
            ".env", ".env.local", "configs/.env.production", ".env.credentials/value.txt",
            "data/unregistered.bin", "var/unregistered.bin", "outputs/unregistered.bin",
            "dist/unregistered.bin", "tmp/unregistered.bin", "configs/controller.pem",
            "configs/controller.key", "configs/controller.p12", "configs/controller.pfx",
            "configs/controller.mobileprovision", "configs/UPPER.PEM",
        )
        public_paths = ("apps/product/data/schema.json", "protocol/fixtures/data/sample.bin",
                        "apps/product/src/key.rs", "configs/.environment")
        for relative in (*private_paths, *public_paths):
            path = repo / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)
        subprocess.run(["git", "add", "-f", "--", *private_paths, *public_paths], cwd=repo, check=True)
        current = SCAN.current_tree_failures(repo, patterns)
        self.assertEqual(len(current), len(private_paths))
        for relative in private_paths:
            self.assertTrue(any(relative in failure for failure in current), relative)
        for relative in public_paths:
            self.assertFalse(any(relative in failure for failure in current), relative)
        subprocess.run(["git", "commit", "-qm", "add path fixtures"], cwd=repo, check=True)
        for relative in private_paths:
            (repo / relative).unlink()
        subprocess.run(["git", "commit", "-qam", "delete private paths"], cwd=repo, check=True)
        self.assertEqual(SCAN.current_tree_failures(repo, patterns), [])
        self.assertEqual(SCAN.history_failures(patterns, repo),
                         ["Git history contains a prohibited private path or filename"])

    def test_pre_push_rejects_current_and_deleted_private_paths_with_unknown_bytes(self):
        for index, relative in enumerate((".env.local", "data/unregistered.bin", "configs/private.key")):
            with self.subTest(private_path=relative):
                repo, remote = self.push_repo(f"push-private-storage-{index}")
                payload = b"unregistered-fixture-" + os.urandom(32)
                self.assertIsNone(SCAN._content_failure(payload, SCAN.private_patterns(repo)))
                path = repo / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(payload)
                subprocess.run(["git", "add", "-f", "--", relative], cwd=repo, check=True)
                subprocess.run(["git", "commit", "-qm", "add private path"], cwd=repo, check=True)
                current_push = subprocess.run(["git", "push", str(remote), "main"],
                                              cwd=repo, capture_output=True, text=True)
                self.assertNotEqual(current_push.returncode, 0)
                self.assertIn("is tracked", current_push.stdout)
                path.unlink()
                subprocess.run(["git", "commit", "-qam", "delete private path"], cwd=repo, check=True)
                history_push = subprocess.run(["git", "push", str(remote), "main"],
                                              cwd=repo, capture_output=True, text=True)
                self.assertNotEqual(history_push.returncode, 0)
                self.assertIn("Git history contains a prohibited private path or filename", history_push.stdout)
                self.assertNotIn("reachable objects contain private identity material", history_push.stdout)
                self.assertNotEqual(subprocess.run(["git", "show-ref"], cwd=remote,
                                                  capture_output=True).returncode, 0)

    def test_pre_push_rejects_deleted_private_aliases_of_public_objects(self):
        for index, (public_name, private_name) in enumerate((
            ("a.txt", "z.key"),
            ("a-public-directory/value.txt", "hardware/evidence/private/value.txt"),
        )):
            with self.subTest(alias=index):
                repo, remote = self.push_repo(f"push-private-alias-{index}")
                payload = b"unregistered-fixture-" + os.urandom(32)
                patterns = SCAN.private_patterns(repo)
                self.assertIsNone(SCAN._content_failure(payload, patterns))
                for relative in (public_name, private_name):
                    path = repo / relative
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(payload)
                subprocess.run(["git", "add", "-f", "--", public_name, private_name], cwd=repo, check=True)
                subprocess.run(["git", "commit", "-qm", "add aliased fixtures"], cwd=repo, check=True)
                for relative in (public_name, private_name):
                    (repo / relative).unlink()
                subprocess.run(["git", "commit", "-qam", "delete aliased fixtures"], cwd=repo, check=True)
                self.assertEqual(SCAN.current_tree_failures(repo, patterns), [])
                push = subprocess.run(["git", "push", str(remote), "main"],
                                      cwd=repo, capture_output=True, text=True)
                self.assertNotEqual(push.returncode, 0)
                self.assertIn("Git history contains a prohibited private path or filename", push.stdout)
                self.assertNotIn("reachable objects contain private identity material", push.stdout)
                self.assertNotEqual(subprocess.run(["git", "show-ref"], cwd=remote,
                                                  capture_output=True).returncode, 0)

    def test_packager_rejects_private_bytes_extra_grant_and_unsafe_names(self):
        inputs = self.windows_inputs(bytes.fromhex(self.uuid.replace("-", "")))
        with self.assertRaisesRegex(ValueError, "privacy scan failed"):
            PACKAGE.package("windows", *inputs, self.root / "keyferry-windows-x64.zip",
                            "1.2.3", self.project, self.registry)

        app = self.mac_app()
        (app / "Contents" / "Resources" / "device-grant.json").write_text("{}")
        with self.assertRaisesRegex(ValueError, "manifest mismatch"):
            PACKAGE.package("macos", app, None, None, None,
                            self.root / "keyferry-macos-arm64.zip", "1.2.3",
                            self.project, self.registry)

        clean = self.windows_inputs()
        with self.assertRaisesRegex(ValueError, "version must be"):
            PACKAGE.package("windows", *clean, self.root / "keyferry-windows-x64.zip",
                            "private-machine-z9", self.project, self.registry)
        with self.assertRaisesRegex(ValueError, "output filename must be exactly"):
            PACKAGE.package("windows", *clean, self.root / "private-machine-z9.zip",
                            "1.2.3", self.project, self.registry)

    def test_zip_scanner_rejects_links_traversal_duplicates_and_nested_archives(self):
        archive_path = self.root / "keyferry-windows-x64.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("../escape", b"x")
            archive.writestr("nested.zip", b"x")
            archive.writestr("duplicate", b"one")
            archive.writestr("duplicate", b"two")
            link = zipfile.ZipInfo("linked")
            link.create_system = 3
            link.external_attr = 0o120777 << 16
            archive.writestr(link, b"target")
        failures = SCAN.artifact_failures(
            archive_path, SCAN.private_patterns(self.project, self.registry)
        )
        joined = "\n".join(failures)
        self.assertIn("unsafe archive member path", joined)
        self.assertIn("nested archive", joined)
        self.assertIn("duplicate archive member", joined)
        self.assertIn("link is forbidden", joined)

    def test_deleted_binary_private_values_remain_history_failures(self):
        repo = self.root / "history"
        repo.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
        payload = (bytes.fromhex(self.uuid.replace("-", ""))
                   + self.mac_bytes + self.secret)
        hidden = repo / "innocent.bin"
        hidden.write_bytes(payload)
        subprocess.run(["git", "add", "innocent.bin"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-qm", "add fixture"], cwd=repo, check=True)
        hidden.unlink()
        subprocess.run(["git", "add", "-u"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-qm", "remove fixture"], cwd=repo, check=True)
        patterns = SCAN.private_patterns(repo, self.registry)
        failures = SCAN.history_failures(patterns, repo)
        self.assertTrue(any("reachable objects" in failure for failure in failures))

    def test_private_workflow_paths_fail_in_current_tree_and_history(self):
        repo = self.root / "workflow-history"
        repo.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
        private_paths = (
            "workorders/one.md", "docs/plan.md", ".claude/settings.json",
            ".codex/config.toml", ".cursor/rules.md", ".agents/SKILL.md", ".tools/task.md",
            ".worktrees/agent/private.md",
            "do/state.md", "AGENTS.md", "CLAUDE.md", "START_HERE.md",
            "SEED_VALIDATION.md",
            ".private-denylist", "project.local.toml",
        )
        public_path = "apps/agent/prompts/default.md"
        for relative in (*private_paths, public_path):
            path = repo / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("harmless fixture\n")
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        current = SCAN.current_tree_failures(repo, [])
        for relative in private_paths:
            self.assertTrue(any(relative in failure for failure in current), relative)
        self.assertFalse(any(public_path in failure for failure in current))
        subprocess.run(["git", "commit", "-qm", "add fixtures"], cwd=repo, check=True)
        for relative in private_paths:
            (repo / relative).unlink()
        subprocess.run(["git", "add", "-u"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-qm", "remove private fixtures"], cwd=repo, check=True)
        self.assertEqual(SCAN.current_tree_failures(repo, []), [])
        self.assertIn(
            "Git history contains a prohibited private path or filename",
            SCAN.history_failures([], repo),
        )

    def test_dot_prefixed_path_normalization_keeps_private_directory_name(self):
        self.assertEqual(SCAN._path_failure("./.claude/settings.json"), "private path")
        self.assertEqual(SCAN._path_failure(".\\.codex\\config.toml"), "private path")
        self.assertEqual(SCAN._path_failure("./.worktrees/agent/private.md"), "private path")
        self.assertIsNone(SCAN._path_failure("apps/agent/prompts/default.md"))
        self.assertIsNone(SCAN._path_failure("apps/agent/AGENTS.md"))

    def test_publication_refs_include_private_tag_messages_and_names(self):
        repo = self.root / "publication-refs"
        repo.mkdir()
        subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
        (repo / "source.txt").write_text("public fixture\n")
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-qm", "public source"], cwd=repo, check=True)
        subprocess.run(["git", "checkout", "-qb", "maintenance"], cwd=repo, check=True)
        (repo / "source.txt").write_text(self.uuid)
        subprocess.run(["git", "commit", "-qam", "private maintenance"], cwd=repo, check=True)
        subprocess.run(["git", "checkout", "-q", "main"], cwd=repo, check=True)
        subprocess.run(["git", "tag", "-a", "preview", "-m", self.uuid], cwd=repo, check=True)
        subprocess.run(["git", "tag", "private-machine-z9"], cwd=repo, check=True)
        patterns = SCAN.private_patterns(repo, self.registry)
        self.assertEqual(SCAN.history_failures(patterns, repo), [])
        for ref in ("maintenance", "preview", "private-machine-z9"):
            self.assertTrue(SCAN.history_failures(patterns, repo, ("HEAD", ref)), ref)

    def test_private_identity_in_tracked_filename_is_rejected(self):
        repo = self.root / "private-filename"
        repo.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        (repo / "private-machine-z9.txt").write_text("public fixture\n")
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        failures = SCAN.current_tree_failures(repo, SCAN.private_patterns(repo, self.registry))
        self.assertTrue(failures)
        self.assertNotIn("private-machine-z9", "\n".join(failures))
        self.assertIn("[private filename]", "\n".join(failures))

    def test_current_binary_blob_is_scanned_instead_of_skipped(self):
        repo = self.root / "current"
        repo.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        path = repo / "innocent.bin"
        path.write_bytes(b"\0prefix" + self.secret)
        subprocess.run(["git", "add", "innocent.bin"], cwd=repo, check=True)
        failures = SCAN.current_tree_failures(repo, SCAN.private_patterns(repo, self.registry))
        self.assertTrue(any("private identity material" in failure for failure in failures))

    def test_private_der_and_root_name_are_scanned(self):
        patterns = SCAN.private_patterns(self.project, self.registry)
        self.assertEqual(
            SCAN._content_failure(b"prefix" + self.der + b"suffix", patterns),
            "matches local private identity material",
        )
        artifact = self.root / "owner-kit-candidate"
        artifact.mkdir()
        failures = SCAN.artifact_failures(artifact, patterns)
        self.assertIn("artifact root has a private-looking name", failures)

    def test_registered_names_are_found_in_utf16_binaries(self):
        patterns = SCAN.private_patterns(self.project, self.registry)
        wide = "PRIVATE-MACHINE-Z9".encode("utf-16-le")
        self.assertEqual(
            SCAN._content_failure(b"\x01\x02" + wide + b"\x03", patterns),
            "matches local private identity material",
        )

    def test_unregistered_home_paths_fail_but_placeholders_pass(self):
        # Assembled at runtime so this file does not itself contain a home path.
        account = b"builder7"
        leaked = [
            b"unreachable codeC:\\Users\\" + account + b"\\.cargo\\registry\\src\\x.rs",
            b"/Users/" + account + b"/.cargo/registry/src/x.rs",
            b"/home/" + account + b"/.cargo/registry/src/x.rs",
            ("C:\\Users\\" + account.decode() + "\\AppData").encode("utf-16-le"),
        ]
        for data in leaked:
            self.assertEqual(SCAN._content_failure(data, []), "contains an absolute user home path")
        for data in (b"/Users/" + b"owner/Library", b"/home/" + b"owner/.local",
                     b"C:" + b"/Users/" + b"USER/x"):
            self.assertIsNone(SCAN._content_failure(data, []))

    def test_packager_rejects_a_binary_built_without_path_remapping(self):
        inputs = self.windows_inputs(b"C:\\Users\\" + b"builder7\\.cargo\\registry\\src\\lib.rs")
        with self.assertRaisesRegex(ValueError, "privacy scan failed"):
            PACKAGE.package("windows", *inputs, self.root / "keyferry-windows-x64.zip",
                            "1.2.3", self.project, self.registry)


if __name__ == "__main__":
    unittest.main()
