import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SSID = "TAILTEC_WIFI_SSID"
PASSWORD = "TAILTEC_WIFI_PASSWORD"
ADMIN_DIGEST = "TAILTEC_ADMIN_TOKEN_SHA256"
BUILD_SCRIPT = Path(__file__).resolve().parents[1] / "firmware" / "build.rs"
SUFFIXES = ("", "_2", "_3", "_4")


class HeadlessXiaoBuildTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.project = Path(work.name)
        shutil.copyfile(BUILD_SCRIPT, self.project / "build.rs")
        (self.project / "Cargo.toml").write_text(
            '[package]\nname = "profile-build-check"\nversion = "0.1.0"\nedition = "2024"\n'
            '[features]\ndefault = ["heltec"]\nheltec = []\nheadless-xiao = []\n'
        )
        source = self.project / "src"
        source.mkdir()
        shutil.copy(BUILD_SCRIPT.parent / "src" / "embedded_profiles.rs", source)
        (source / "main.rs").write_text(
            '#[cfg(feature = "headless-xiao")]\n'
            'mod embedded_profiles;\n'
            'fn main() {\n'
            '    #[cfg(feature = "headless-xiao")]\n'
            '    {\n'
            '        let expected = ["", "_2", "_3", "_4"].into_iter().filter_map(|suffix| {\n'
            f'            let ssid = std::env::var(format!("{SSID}{{suffix}}")).ok()?;\n'
            f'            let password = std::env::var(format!("{PASSWORD}{{suffix}}")).ok()?;\n'
            '            Some((ssid, password))\n'
            '        });\n'
            '        assert!(embedded_profiles::iter()\n'
            '            .map(|(ssid, password)| (ssid.to_owned(), password.to_owned()))\n'
            '            .eq(expected));\n'
            '    }\n'
            '}\n'
        )

    def build(self, ssid, password, *, optional=None, headless=True, admin_digest=None):
        env = os.environ.copy()
        if admin_digest is None:
            env.pop(ADMIN_DIGEST, None)
        else:
            env[ADMIN_DIGEST] = admin_digest
        profiles = {"": (ssid, password)} | (optional or {})
        for suffix in SUFFIXES:
            profile = profiles.get(suffix, (None, None))
            for name, value in zip((SSID, PASSWORD), profile):
                if value is None:
                    env.pop(name + suffix, None)
                else:
                    env[name + suffix] = value
        env["CARGO_TARGET_DIR"] = str(self.project / "target")
        command = ["cargo", "+stable", "run", "--quiet", "--offline"]
        if headless:
            command.extend(("--no-default-features", "--features", "headless-xiao"))
        return subprocess.run(command, cwd=self.project, env=env, capture_output=True, text=True)

    def test_heltec_builds_without_credentials(self):
        self.assertEqual(self.build(None, None, headless=False).returncode, 0)

    def test_changing_either_input_updates_the_compiled_profile(self):
        first_ssid = "é" * 16
        changed_ssid = "界" * 10
        first_password = "p" * 8
        changed_password = "a" * 64
        for ssid, password in (
            (first_ssid, first_password),
            (changed_ssid, first_password),
            (changed_ssid, changed_password),
        ):
            self.assertEqual(self.build(ssid, password).returncode, 0)

    def test_missing_and_invalid_values_fail_without_echoing_credentials(self):
        ssid = "s" * 18
        password = "p" * 15
        self.assertEqual(self.build(ssid, password).returncode, 0)
        for name, invalid in (
            (SSID, None), (SSID, ""), (SSID, "é" * 17),
            (PASSWORD, None), (PASSWORD, ""), (PASSWORD, "q" * 7),
            (PASSWORD, "q" * 64), (PASSWORD, "a" * 65),
        ):
            with self.subTest(variable=name, size=None if invalid is None else len(invalid)):
                supplied = (invalid, password) if name == SSID else (ssid, invalid)
                result = self.build(*supplied)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(name, result.stderr)
                for value in filter(None, supplied):
                    self.assertTrue(value not in result.stdout and value not in result.stderr)

    def test_builds_optional_profiles_in_order_and_rebuilds_when_changed(self):
        third = ("t" * 10, "u" * 10)
        full = {"_2": ("v" * 10, "w" * 10), "_3": third, "_4": ("x" * 10, "y" * 10)}
        for optional in ({"_3": third}, full, full | {"_4": ("x" * 10, "z" * 10)}, {}):
            self.assertEqual(self.build("s", "p" * 8, optional=optional).returncode, 0)

    def test_admin_digest_is_optional_and_validated_without_echo(self):
        for digest in (None, "0123456789abcdef" * 4):
            self.assertEqual(self.build("s", "p" * 8, admin_digest=digest).returncode, 0)
        self.assertEqual(self.build(None, None, admin_digest="0123456789abcdef" * 4).returncode, 0)
        for digest in ("invalid-digest", "g" * 64):
            result = self.build("s", "p" * 8, admin_digest=digest)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(ADMIN_DIGEST, result.stderr)
            self.assertNotIn(digest, result.stderr)

    def test_partial_optional_profiles_report_the_missing_variable(self):
        ssid = "u" * 12
        password = "v" * 12
        for missing, pair in ((SSID, (None, password)), (PASSWORD, (ssid, None))):
            with self.subTest(variable=missing):
                result = self.build("s", "p" * 8, optional={"_3": pair})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(missing + "_3", result.stderr)
                self.assertTrue(ssid not in result.stderr and password not in result.stderr)

    @unittest.skipUnless(os.supports_bytes_environ, "requires a byte-valued process environment")
    def test_non_utf8_values_are_rejected(self):
        invalid = os.fsdecode(b"\xff" * 8)
        for name, ssid, password in (
            (SSID, invalid, "p" * 8),
            (PASSWORD, "s", invalid),
        ):
            with self.subTest(variable=name):
                result = self.build(ssid, password)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(name, result.stderr)


if __name__ == "__main__":
    unittest.main()
