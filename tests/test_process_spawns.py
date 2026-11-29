from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from scripts import check_process_spawns
from scripts.check_process_spawns import production_code


class SpawnPolicyScannerTests(unittest.TestCase):
    def test_production_after_test_module_is_still_scanned(self):
        source = '#[cfg(test)] mod tests { fn test() { Command::new("fake"); } }\nfn live() { Command::new("live"); }'
        code = production_code(source)
        self.assertEqual(code.count("Command::new("), 1)

    def test_literals_comments_and_continued_strings_do_not_hide_production(self):
        source = 'const TEXT: &str = "continued\\\nstring"; // Command::new("comment")\nfn live() { Command::new("live"); }'
        self.assertEqual(production_code(source).count("Command::new("), 1)

    def test_raw_strings_and_brace_chars_cannot_confuse_test_boundary(self):
        source = '''#[cfg(test)] mod tests { fn test() { let text = r#"{ \" }"#; let brace = '}'; Command::new("test"); } }
fn live() { Command::new("live"); }'''
        self.assertEqual(production_code(source).count("Command::new("), 1)

    def test_cli_fixture_uses_shared_spawn_helper_in_qualified_test_module(self):
        name = "apps/example/src/main.rs"
        source = '''#[cfg(all(test, not(example_daemon_tests)))]
mod tests {{
    fn caller_group() {{ {constructor}("/bin/ps").output().unwrap(); }}
}}
'''
        with TemporaryDirectory() as directory:
            root = Path(directory)
            fixture = root / name
            fixture.parent.mkdir(parents=True)
            with (
                patch.object(check_process_spawns, "ROOT", root),
                patch.object(check_process_spawns.subprocess, "check_output", return_value=name),
                patch("builtins.print"),
            ):
                fixture.write_text(source.format(constructor="keyferry_core::process::command"), encoding="utf-8")
                check_process_spawns.main()

                fixture.write_text(source.format(constructor="Command::new"), encoding="utf-8")
                with self.assertRaisesRegex(SystemExit, "raw Command constructor"):
                    check_process_spawns.main()
