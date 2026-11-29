import importlib.util
import plistlib
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "package_controller_release.py"
SPEC = importlib.util.spec_from_file_location("package_controller_release", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)


class ControllerReleaseTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "win32" and shutil.which("pwsh"), "requires PowerShell 7 on Windows")
    def test_windows_retirement_rollback_and_drive_root_argument(self):
        installer = SCRIPT.with_name("install_windows_controller.ps1")
        source = installer.read_text(encoding="utf-8")
        self.assertLess(source.index("$newServiceMayHaveRun = $true"),
                        source.index("Register-ScheduledTask -TaskName $taskName -Action"))
        self.assertIn("Test-ProgramRollbackAllowed $newServiceMayHaveRun $installedInstallation", source)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixture = root / "check.ps1"
            fixture.write_text(r"""
param([string]$Installer, [string]$Scratch)
$ErrorActionPreference = 'Stop'
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Installer, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }
foreach ($name in 'Test-ProgramRollbackAllowed', 'Format-RetirementDirectoryArgument') {
    $function = $ast.Find({ param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
    }, $true)
    if ($null -eq $function) { throw "Expected installer function $name" }
    . ([scriptblock]::Create($function.Extent.Text))
}
$installation = Join-Path $Scratch 'installation'
New-Item -ItemType Directory -Path $installation | Out-Null
if (-not (Test-ProgramRollbackAllowed $false $installation)) { throw 'Safe rollback refused' }
if (Test-ProgramRollbackAllowed $true $installation) { throw 'Program-only rollback can restart the old daemon' }
$floor = Join-Path $installation '.retirement-floor'
New-Item -ItemType Directory -Path $floor | Out-Null
if (Test-ProgramRollbackAllowed $false $installation) { throw 'Existing retirement floor ignored' }
$drive = 'D:\'
$argument = Format-RetirementDirectoryArgument $drive
if ($argument -cne 'D:\.' -or -not [IO.Path]::IsPathFullyQualified($argument) -or
    [IO.Path]::GetFullPath($argument) -cne $drive) { throw 'Drive root was changed or made relative' }
if ((Format-RetirementDirectoryArgument 'D:\shared folder\') -cne 'D:\shared folder') {
    throw 'Directory ending separator was not normalized'
}
""", encoding="utf-8")
            subprocess.run(["pwsh", "-NoProfile", "-File", str(fixture), str(installer), str(root)],
                           check=True, timeout=30)

    def test_revoke_verify_waits_for_local_status_even_without_grants(self):
        windows = SCRIPT.with_name("install_windows_controller.ps1").read_text(encoding="utf-8")
        macos = SCRIPT.with_name("install_unix_controller.sh").read_text(encoding="utf-8")
        self.assertIn("$daemonProcessId = if ($hasInstallation)", windows)
        self.assertIn("& $installedCli verify-retirement $RevokeDevice", windows)
        self.assertIn('[ "$has_installation" = false ] ||', macos)
        self.assertIn('"$installed_cli" verify-retirement "$revoke_device"', macos)

    def macos_retirement_plist_commands(self):
        source = SCRIPT.with_name("install_unix_controller.sh").read_text(encoding="utf-8")
        commands = [shlex.split(line) for line in source.splitlines()
                    if "plutil " in line and "-string" in line
                    and ("-string --retirement-directory" in line or '-string "$retirement_directory"' in line)]
        self.assertEqual(len(commands), 2)
        return commands

    def test_macos_plutil_uses_an_indexed_insert_for_retirement(self):
        for command in self.macos_retirement_plist_commands():
            self.assertEqual(command[:4], ["plutil", "-insert", "ProgramArguments.$argument_index", "-string"])

    @unittest.skipUnless(sys.platform == "darwin", "requires macOS plutil")
    def test_macos_plutil_adds_exact_retirement_arguments(self):
        commands = self.macos_retirement_plist_commands()
        with tempfile.TemporaryDirectory() as directory:
            plist = Path(directory) / "fixture.plist"
            inbox = str(Path(directory) / "retirement inbox & records")
            args = ["/example/keyferryd", "--installation", "/example/installation"]
            plist.write_bytes(plistlib.dumps({"ProgramArguments": args}))
            for index, command in enumerate(commands, len(args)):
                command = [token.replace("$argument_index", str(index)).replace(
                    "$retirement_directory", inbox).replace("$plist_stage", str(plist))
                           for token in command]
                subprocess.run(command, check=True, timeout=10)
            self.assertEqual(plistlib.loads(plist.read_bytes())["ProgramArguments"],
                             [*args, "--retirement-directory", inbox])

    @staticmethod
    def registry(root: Path) -> Path:
        path = root / "private-identifiers.txt"
        path.write_text("private-host-9z\n11111111-2222-4333-8444-555555555555\n")
        return path

    @staticmethod
    def mac_app(root: Path) -> Path:
        app = root / "Keyferry.app"
        files = {
            "Contents/Info.plist": b"plist",
            "Contents/Resources/keyferry.icns": b"icon",
            "Contents/_CodeSignature/CodeResources": b"signature",
            "Contents/MacOS/keyferry": b"controller",
            "Contents/MacOS/keyferryd": b"daemon",
            "Contents/MacOS/keyferry-pairing": b"pairing",
            "Contents/MacOS/keyctl": b"cli",
            "Contents/MacOS/keyferry-ble-bridge": b"ble",
        }
        for relative, data in files.items():
            path = app / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        return app

    def test_windows_release_is_generic_and_contains_no_installation_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "project"
            scripts = project / "scripts"
            scripts.mkdir(parents=True)
            (scripts / "install_windows_controller.ps1").write_text("installer\n")
            controller = root / "controller.exe"
            daemon = root / "daemon.exe"
            pairing = root / "pairing.exe"
            cli = root / "keyctl.exe"
            controller.write_bytes(b"controller")
            daemon.write_bytes(b"daemon")
            pairing.write_bytes(b"pairing")
            cli.write_bytes(b"cli")
            output = root / "keyferry-windows-x64.zip"

            MODULE.package(
                "windows",
                controller,
                daemon,
                pairing,
                cli,
                output,
                "1.2.3",
                project,
                self.registry(root),
            )

            with zipfile.ZipFile(output) as archive:
                names = sorted(archive.namelist())
                manifest = archive.read("SHA256SUMS").decode()
                readme = archive.read("README.txt").decode()
                version = archive.read("VERSION").decode()
            self.assertEqual(
                names,
                [
                    "README.txt",
                    "SHA256SUMS",
                    "VERSION",
                    "install.ps1",
                    "keyctl.exe",
                    "keyferry-pairing.exe",
                    "keyferry.exe",
                    "keyferryd.exe",
                ],
            )
            self.assertIn("  keyferry.exe\n", manifest)
            self.assertIn("  keyferryd.exe\n", manifest)
            self.assertNotIn("installation/", manifest)
            self.assertNotIn("recovery", manifest)
            self.assertNotIn("owner-kit", manifest)
            self.assertIn("may be distributed separately from private credentials", readme)
            self.assertIn("separate private credential directory", readme)
            self.assertIn("-CliExecutable .\\keyctl.exe -Mode Plan", readme)
            self.assertIn("Authorize this computer", readme.replace("\n   ", " "))
            self.assertIn("keyctl stream DEVICE-UUID --input", readme)
            self.assertIn("& $keyctl --help", readme)
            self.assertIn("& $keyctl status DEVICE-UUID", readme)
            self.assertIn("& $keyctl capabilities", readme)
            self.assertIn("& $keyctl screen-power DEVICE-UUID off", readme)
            self.assertIn(
                "keyctl local-recover --owner-kit PATH --device DEVICE-UUID restart-network",
                readme,
            )
            self.assertIn("owner-kit password through stdin personally", readme.replace("\n", " "))
            self.assertIn("an UNKNOWN result may have acted", readme.replace("\n", " "))
            self.assertIn("exactly one device whose `link` is `authenticated`", readme)
            normalized_readme = readme.replace("\n   ", " ")
            self.assertIn("new computer cannot type until the owner approves it", normalized_readme)
            self.assertIn("do not substitute a distant computer", normalized_readme)
            self.assertIn("Do not retry an interrupted or uncertain stream", readme)
            self.assertIn("service starts at user login", readme)
            self.assertIn("closing the app leaves the controller running", readme)
            self.assertIn("keyctl starts the installed service", readme)
            self.assertEqual(version, "1.2.3\n")

    def test_macos_release_contains_programs_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "project"
            scripts = project / "scripts"
            scripts.mkdir(parents=True)
            (scripts / "install_unix_controller.sh").write_text("installer\n")
            app = self.mac_app(root)
            output = root / "keyferry-macos-arm64.zip"

            MODULE.package(
                "macos",
                app,
                None,
                None,
                None,
                output,
                "1.2.3",
                project,
                self.registry(root),
            )

            with zipfile.ZipFile(output) as archive:
                names = set(archive.namelist())
                readme = archive.read("README.txt").decode()
            self.assertIn("Keyferry.app/Contents/MacOS/keyferry", names)
            self.assertNotIn("installation", "\n".join(names))
            self.assertNotIn("gateway.json", names)
            self.assertIn("--controller ./Keyferry.app --mode Plan", readme)
            self.assertIn("keyctl stream DEVICE-UUID --input", readme)
            self.assertIn("keyctl --help", readme)
            self.assertIn("keyctl status DEVICE-UUID", readme)
            self.assertIn("keyctl screen-power DEVICE-UUID off", readme)
            self.assertIn("service starts at user login", readme)

    def test_platform_installers_supervise_the_same_installation_daemon(self):
        project = Path(__file__).resolve().parents[1]
        windows = (project / "scripts" / "install_windows_controller.ps1").read_text()
        macos = (project / "scripts" / "install_unix_controller.sh").read_text()
        self.assertIn("--installation", windows)
        self.assertIn("[string[]]$LanInterface", windows)
        self.assertIn("$expectedArguments += \" $lanArguments\"", windows)
        self.assertIn("New-ScheduledTaskAction", windows)
        self.assertIn("$installedCli", windows)
        self.assertIn("--installation", macos)
        self.assertIn("--lan-interface", macos)
        self.assertIn("lan_interfaces=${lan_interfaces:-none}", macos)
        self.assertIn("launchctl bootstrap", macos)
        self.assertIn("$installed_cli", macos)
        self.assertIn("apply_succeeded=false", macos)
        self.assertIn(".Keyferry.app.rollback.", macos)
        self.assertIn("launch_agent_backup", macos)
        self.assertIn("old_app_displaced", macos)
        self.assertIn("new_app_published", macos)
        self.assertIn('exec "$source_pairing" with-install-lock', macos)
        self.assertIn('set -- apply-installation-update --existing "$installed_installation"', macos)
        self.assertIn('"$installed_pairing" "$@"', macos)
        self.assertIn("StandardOutPath", macos)
        self.assertIn("command -v lsof", macos)
        self.assertIn("\"$lsof_command\" -nP -a -p \"$daemon_pid\"", macos)
        self.assertIn("/opt/homebrew/bin/tailscale", macos)
        self.assertIn('-iTCP:18043', macos)
        self.assertIn('-iTCP:18044', macos)
        self.assertIn("refusing to replace a linked application", macos)
        self.assertNotIn('open -gj "$installed_app"', macos)
        self.assertNotIn('open "$installed_app"', macos)
        self.assertNotIn("GatewayCredential", windows)
        self.assertNotIn("gateway.json", macos)

    def test_windows_installer_retires_legacy_gateway_and_verifies_its_own_daemon(self):
        project = Path(__file__).resolve().parents[1]
        windows = (project / "scripts" / "install_windows_controller.ps1").read_text()
        self.assertIn("$legacyTaskName = 'Keyferry Gateway'", windows)
        self.assertIn("Stop-ScheduledTask -TaskName $legacyTaskName", windows)
        self.assertIn("Unregister-ScheduledTask -TaskName $legacyTaskName", windows)
        self.assertIn("$process.ExecutablePath -ine $installedDaemon", windows)
        self.assertIn("$process.CommandLine.Contains($expectedArguments)", windows)
        self.assertIn("Get-NetIPAddress -InterfaceAlias $name", windows)
        self.assertIn("-LocalPort 7443", windows)
        self.assertIn("Get-AccountSid $task.Principal.UserId", windows)
        # Owner-only roots are set as a whole protected DACL, never relaxed by rollback, and
        # refuse links or junctions that would escape the reset.
        self.assertIn('Set-AccessRules $Path "D:PAI(A;OICI;FA;;;$sid)"', windows)
        self.assertIn("[IO.FileAttributes]::ReparsePoint", windows)
        self.assertNotIn("AccessSddlBefore", windows)
        self.assertNotIn("/inheritance:r", windows)
        self.assertIn("[IO.FileSystemAclExtensions]::SetAccessControl", windows)
        self.assertNotIn("Set-Acl", windows)
        self.assertIn("$_.LocalPort -eq 18043 -or $_.LocalPort -eq 18044", windows)
        self.assertIn("Start-ScheduledTask -TaskName $legacyTaskName", windows)

    def test_installers_define_independent_supervised_login_services(self):
        project = Path(__file__).resolve().parents[1]
        windows = (project / "scripts" / "install_windows_controller.ps1").read_text()
        macos = (project / "scripts" / "install_unix_controller.sh").read_text()
        self.assertIn("New-ScheduledTaskTrigger -AtLogOn -User $currentAccount", windows)
        self.assertIn("-Trigger $trigger", windows)
        self.assertIn("-RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)", windows)
        self.assertIn("-MultipleInstances IgnoreNew -Hidden", windows)
        self.assertNotIn("verificationStartedDaemon", windows)
        self.assertIn("Start-ScheduledTask -TaskName $taskName", windows)
        self.assertIn("plutil -insert RunAtLoad -bool true", macos)
        self.assertIn("plutil -insert KeepAlive -bool true", macos)
        self.assertIn("plutil -insert ThrottleInterval -integer 5", macos)
        self.assertNotIn("verification_started", macos)
        self.assertNotIn("stop_verification_daemon", macos)
        self.assertNotIn("kickstart -k", macos)

    def test_desktop_close_and_cmd_q_have_no_service_stop_hook(self):
        project = Path(__file__).resolve().parents[1]
        app = (project / "apps/keyferry/src/main.rs").read_text()
        self.assertNotIn("stop_local_service", app)
        self.assertNotIn("manager.stop", app)
        self.assertNotIn("StopServiceOnExit", app)
        self.assertIn("manager.start(run)", app)
        daemon = (project / "apps/keyferryd/src/main.rs").read_text()
        self.assertLess(daemon.index(".lock_instance("), daemon.index("PairedRuntimeConfig::load"))
        helper = (project / "apps/keyferryd/src/ble/macos.rs").read_text()
        self.assertIn(".kill_on_drop(true)", helper)

    def test_macos_package_gate_is_bounded_and_checks_the_native_bundle(self):
        project = Path(__file__).resolve().parents[1]
        gate = (project / "scripts" / "check_macos_package.sh").read_text()
        self.assertIn("python3 scripts/build_governor.py --budget", gate)
        self.assertIn('rustup show active-toolchain', gate)
        self.assertNotIn('rust_toolchain=1.92.0', gate)
        self.assertIn('rustup which --toolchain "$rust_toolchain" rustc', gate)
        self.assertIn('rustup which --toolchain "$rust_toolchain" rustdoc', gate)
        self.assertIn('rustup run "$rust_toolchain" cargo', gate)
        self.assertIn("run_cargo test --locked --release", gate)
        self.assertIn("-p keyferryd", gate)
        self.assertIn("-p keyferry-local-management", gate)
        self.assertIn("-p keyferry-pairing", gate)
        self.assertIn("run_cargo build --locked --release", gate)
        self.assertIn("-p keyctl", gate)
        self.assertIn("cargo_target_dir=${CARGO_TARGET_DIR:-target}", gate)
        self.assertIn("cleanup_status=$?", gate)
        self.assertIn("codesign --verify --deep --strict", gate)
        self.assertIn("NSBluetoothAlwaysUsageDescription", gate)
        self.assertIn("keyferry-ble-bridge", gate)
        self.assertIn("create-owner-kit --output", gate)
        self.assertIn("issue-installation", gate)
        self.assertIn("--mode Plan", gate)
        self.assertNotIn("--mode Apply", gate)

    def test_windows_package_gate_is_bounded_private_and_non_installing(self):
        project = Path(__file__).resolve().parents[1]
        gate = (project / "scripts" / "check_windows_package.ps1").read_text()
        self.assertIn("build_governor.py') --budget", gate)
        self.assertIn("RandomNumberGenerator]::Create()", gate)
        self.assertNotIn("RandomNumberGenerator]::Fill", gate)
        self.assertIn("cargo test --locked --release -p keyferryd", gate)
        self.assertIn("AreAccessRulesProtected", gate)
        self.assertIn("package_controller_release.py", gate)
        self.assertIn("check_windows_icon.py", gate)
        self.assertIn("-CliExecutable $cli", gate)
        self.assertIn("-Mode Plan", gate)
        self.assertIn("-LanInterface 'Ethernet 2'", gate)
        self.assertNotIn("-Mode Apply", gate)

    def test_owner_installation_helper_keeps_passphrase_out_of_arguments(self):
        project = Path(__file__).resolve().parents[1]
        helper = (project / "scripts" / "issue_owner_installation.ps1").read_text()
        self.assertIn("Read-Host 'Create owner-kit passphrase' -AsSecureString", helper)
        self.assertIn("Read-Host 'Owner-kit passphrase' -AsSecureString", helper)
        self.assertIn("Invoke-PairingWithSecret", helper)
        self.assertIn("Assert-ValidOwnerPassphrase", helper)
        self.assertIn("$byteCount -eq 0 -or $byteCount -gt 1024", helper)
        self.assertIn("$inputText | & $pairing @Arguments", helper)
        self.assertIn('$inputText = $SecretLines -join "`n"', helper)
        self.assertNotIn('($SecretLines -join "`n") + "`n"', helper)
        self.assertIn("build_governor.py') --budget", helper)
        self.assertNotIn("if (-not (Test-Path -LiteralPath $pairing", helper)
        self.assertNotIn("--passphrase", helper)
        self.assertNotIn("Write-Host $passphrase", helper)

    def test_firmware_build_runner_caps_and_allows_lower_concurrency(self):
        project = Path(__file__).resolve().parents[1]
        helper = (project / "scripts" / "build_first_hil.ps1").read_text()
        self.assertIn("[ValidateRange(0, 256)]", helper)
        self.assertIn("[int]$Jobs = 0", helper)
        self.assertIn("build_governor.py') --budget", helper)
        self.assertIn("if ($Jobs -gt $buildJobCeiling)", helper)
        self.assertIn("if ($Jobs -eq 0) { $buildJobCeiling } else { $Jobs }", helper)
        self.assertIn("$env:IDF_PY_BUILD_JOBS = $buildJobs", helper)
        self.assertIn("materialize_private_config.py", helper)

    def test_refuses_to_overwrite_an_existing_release(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "project"
            scripts = project / "scripts"
            scripts.mkdir(parents=True)
            (scripts / "install_windows_controller.ps1").write_text("installer\n")
            controller = root / "controller.exe"
            daemon = root / "daemon.exe"
            pairing = root / "pairing.exe"
            cli = root / "keyctl.exe"
            controller.write_bytes(b"controller")
            daemon.write_bytes(b"daemon")
            pairing.write_bytes(b"pairing")
            cli.write_bytes(b"cli")
            output = root / "keyferry-windows-x64.zip"
            output.write_bytes(b"existing")

            with self.assertRaisesRegex(FileExistsError, "refusing to overwrite"):
                MODULE.package(
                    "windows",
                    controller,
                    daemon,
                    pairing,
                    cli,
                    output,
                    "1.2.3",
                    project,
                    self.registry(root),
                )
            self.assertEqual(output.read_bytes(), b"existing")


if __name__ == "__main__":
    unittest.main()
