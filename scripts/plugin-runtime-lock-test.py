"""Exercise the real frozen source/candidate and negative preflight cases."""
import argparse
import copy
import importlib.util
import json
import shutil
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("resource_lock", Path(__file__).with_name("plugin-runtime-lock.py"))
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


class ResourceLockTests(unittest.TestCase):
    def setUp(self):
        self.lock = check.parse_json((check.ROOT / check.LOCK).read_bytes())

    def verify(self, lock=None, candidate=None, node=None):
        return check.verify(check.ROOT, ARGS.cloud_root, candidate or ARGS.candidate_dir,
                            node, self.lock if lock is None else lock)

    def test_actual_canonical_resources(self):
        self.assertIsNone(self.verify())

    def test_duplicate_json_keys(self):
        with self.assertRaises(ValueError):
            check.parse_json(b'{"schema_version":1,"schema_version":1}')

    def test_changed_pin_target_and_readiness_rejected(self):
        for key, value in [("runtime_ready", True), ("target", "aarch64-pc-windows-msvc"),
                           ("schema_version", True), ("status", "ready")]:
            with self.subTest(key=key):
                changed = copy.deepcopy(self.lock)
                changed[key] = value
                with self.assertRaises(ValueError):
                    self.verify(changed)
        for key, value in [("sha256", "0"*64), ("max_bytes", 256*1024*1024),
                           ("url", "https://example.invalid/node.exe"), ("bytes", 93944647), ("bytes", True)]:
            with self.subTest(node=key):
                changed = copy.deepcopy(self.lock)
                changed["node"][key] = value
                with self.assertRaises(ValueError):
                    self.verify(changed)
        for key, value in [("sha256", "0"*64), ("url", "https://example.invalid/node.zip"),
                           ("filename", "../node.zip"), ("max_bytes", 1)]:
            changed = copy.deepcopy(self.lock)
            changed["node"]["distribution"][key] = value
            with self.assertRaises(ValueError):
                self.verify(changed)
        changed = copy.deepcopy(self.lock)
        changed["cloud"]["revision"] = "0"*40
        with self.assertRaises(ValueError):
            self.verify(changed)

    def test_host_and_cloud_inventory_refused(self):
        for mutate in [
            lambda m: m["host_scripts"][0].update(path="../broker.mjs"),
            lambda m: m["host_scripts"][0].update(sha256="0"*64),
            lambda m: m["cloud"]["payload_files"].pop(),
            lambda m: m["cloud"]["payload_files"][0].update(path="../LICENSE"),
            lambda m: m["cloud"]["payload_files"][0].update(sha256="0"*64),
            lambda m: m["cloud"]["payload"].update(sha256="0"*64),
            lambda m: m["cloud"]["packager"].update(sha256="0"*64),
            lambda m: m["cloud"]["source_archive"].update(bytes=1),
        ]:
            changed = copy.deepcopy(self.lock)
            mutate(changed)
            with self.assertRaises(ValueError):
                self.verify(changed)

    def test_candidate_tamper_missing_and_extra_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)/"candidate"
            shutil.copytree(ARGS.candidate_dir, target)
            mf = target/"manifest.json"
            original = mf.read_bytes()
            mf.write_bytes(bytes([original[0]^1])+original[1:])
            with self.assertRaises(ValueError):
                self.verify(candidate=target)
            mf.unlink()
            with self.assertRaises(ValueError):
                self.verify(candidate=target)
            mf.write_bytes(original)
            extra = target/"extra.txt"
            extra.write_text("extra")
            with self.assertRaises(ValueError):
                self.verify(candidate=target)
            extra.unlink()
            payload = target/"cloud-payload.zip"
            raw = payload.read_bytes()
            payload.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
            with self.assertRaises(ValueError):
                self.verify(candidate=target)

    def test_wrong_or_missing_node_never_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp)/"node.exe"
            fake.write_bytes(b"not the approved Node executable")
            with self.assertRaises(ValueError):
                self.verify(node=fake)
            fake.unlink()
            with self.assertRaises(OSError):
                self.verify(node=fake)

    def test_native_and_builder_pin_drift_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            for rel in (check.INSTALL, check.CANDIDATE_BUILDER):
                dest = repo/rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(check.ROOT/rel,dest)
            target = repo/check.INSTALL
            original = target.read_text(encoding="utf-8")
            target.write_text(original.replace(self.lock["node"]["sha256"], "0"*64),encoding="utf-8")
            with self.assertRaises(ValueError):
                check.validate_lock(repo,self.lock)
            target.write_text(original,encoding="utf-8")
            target = repo/check.CANDIDATE_BUILDER
            target.write_text(target.read_text(encoding="utf-8").replace(
                self.lock["cloud"]["payload"]["sha256"],"0"*64),encoding="utf-8")
            with self.assertRaises(ValueError):
                check.validate_lock(repo,self.lock)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cloud-root", required=True, type=Path)
    parser.add_argument("--candidate-dir", required=True, type=Path)
    ARGS = parser.parse_args()
    unittest.main(argv=[__file__], verbosity=2)
