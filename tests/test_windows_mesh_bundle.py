import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
import zipfile

spec = importlib.util.spec_from_file_location("mesh_bundle", Path(__file__).resolve().parents[1] / "packaging/windows/build_mesh_bundle.py")
bundle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bundle)


class WindowsMeshBundleTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.desktop = self.root / "desktop.exe"
        self.desktop.write_bytes(b"MZ" + bytes(58) + b"\x40\x00\x00\x00" + b"PE\x00\x00\x64\x86")
        self.msi = self.root / "fixture.msi"
        self.msi.write_bytes(b"offline fixture")
        self.checksum = hashlib.sha256(self.msi.read_bytes()).hexdigest()
        self.profile = self.root / "profile.json"
        self.profile.write_text('{"Server":"https://manager.example.invalid","Control":"https://coord.example.invalid:8443/"}')
        self.helper = self.root / "helper.ps1"
        self.helper.write_text("# lab helper")
        self.entry = self.root / "entry.ps1"
        self.entry.write_text("# lab entry")
        self.output = self.root / "staged.zip"
        self.commit = "f" * 40

    def build(self):
        return bundle.build_bundle(self.desktop, self.msi, self.checksum, self.profile, self.helper, self.entry, self.output, self.commit)

    def test_roundtrip_and_no_overwrite(self):
        original = self.build()
        self.assertEqual(bundle.verify_bundle(self.output, self.commit), original)
        with self.assertRaises(FileExistsError):
            self.build()
        with self.assertRaises(ValueError):
            bundle.verify_bundle(self.output, "a" * 40)

    def test_tampering_with_payload_fails(self):
        self.build()
        with zipfile.ZipFile(self.output) as original:
            entries = {name: original.read(name) for name in original.namelist()}
        entries[bundle.PROFILE] += b" "
        with zipfile.ZipFile(self.output, "w") as modified:
            for name, payload in entries.items():
                modified.writestr(name, payload)
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            bundle.verify_bundle(self.output, self.commit)

    def test_wrong_msi_or_non_windows_desktop(self):
        self.checksum = "0" * 64
        with self.assertRaisesRegex(ValueError, "MSI checksum"):
            self.build()
        self.desktop.write_bytes(b"not an executable")
        with self.assertRaisesRegex(ValueError, "AMD64 PE"):
            self.build()
        self.assertFalse(self.output.exists())

    def test_no_secrets_or_non_origin_urls_in_profile(self):
        for profile in (
            '{"Server":"https://x.invalid/path","Control":"https://y.invalid"}',
            '{"Server":"https://x.invalid","Control":"http://y.invalid"}',
            '{"Server":"https://u:p@x.invalid","Control":"https://y.invalid"}',
            '{"Server":"https://x.invalid","Server":"https://z.invalid","Control":"https://y.invalid"}',
            '{"Server":"https://x.invalid","Control":"https://y.invalid","Code":"123456"}',
        ):
            with self.subTest(profile=profile):
                self.profile.write_text(profile)
                with self.assertRaises(ValueError):
                    self.build()
                self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
