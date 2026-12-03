import importlib.util
import io
from pathlib import Path
import subprocess
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("export_witness", Path(__file__).with_name("verify-native-export.py"))
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)


def frame(root, space, raw):
    path = root / ("subspace_" + space)
    with path.open("wb") as out:
        subprocess.run([w.LZ4, "-z", "-c", "-"], input=raw, stdout=out,
                       stderr=subprocess.DEVNULL, check=True, timeout=10)
    path.chmod(0o600)


def sample(space, version=1):
    return bytes((123, ord(space))) + version.to_bytes(4, "little") + b"\x01k\x01v"


class NativeExportTests(unittest.TestCase):
    def test_native_record_format(self):
        version, count, digest = w.records(io.BytesIO(sample("a")), "a")
        self.assertEqual((version, count, len(digest)), (1, 1, 64))

    def test_invalid_records(self):
        for raw in (sample("b"), sample("a")[:-1], sample("a")[:6] + b"\x80\x00",
                    sample("a")[:6] + b"\xff" * 6, sample("a")[:6] + b"\x00"):
            with self.subTest(raw=raw), self.assertRaises(w.InvalidExport):
                w.records(io.BytesIO(raw), "a")

    def test_complete_real_lz4_archive_and_negative_cases(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for space in w.SPACES:
                frame(root, space, sample(space))
            receipt = w.inspect_export(root)
            self.assertEqual(receipt["subspace_count"], 23)
            self.assertFalse(receipt["storage_restore_verified"])
            self.assertFalse(receipt["production_ready"])
            path = root / "subspace_a"
            path.unlink()
            with self.assertRaisesRegex(w.InvalidExport, "SUBSPACE_SET_MISMATCH"):
                w.inspect_export(root)
            frame(root, "a", sample("a", 2))
            with self.assertRaisesRegex(w.InvalidExport, "MIXED_SCHEMA_VERSION"):
                w.inspect_export(root)
            path.unlink()
            path.symlink_to(root / "subspace_b")
            with self.assertRaises(OSError):
                w.inspect_export(root)
            path.unlink()
            frame(root, "a", sample("a")[:-1])
            with self.assertRaisesRegex(w.InvalidExport, "TRUNCATED_RECORD"):
                w.inspect_export(root)
            frame(root, "a", sample("a"))
            path.chmod(0o644)
            with self.assertRaisesRegex(w.InvalidExport, "UNSAFE_EXPORT_FILE"):
                w.inspect_export(root)


if __name__ == "__main__":
    unittest.main()
