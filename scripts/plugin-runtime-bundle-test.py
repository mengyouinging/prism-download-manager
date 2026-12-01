"""04B-04-03C bundle policy tests against a real 04B-03B resource tree.

No installer or Windows Node is executed by these tests. Listing/packager
integration cases are explicit test doubles; CI additionally inspects the
actual feature NSIS installer.
"""
import argparse
import copy
import importlib.util
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

spec = importlib.util.spec_from_file_location("runtime_bundle", Path(__file__).with_name("plugin-runtime-bundle.py"))
bundle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bundle)
builder = bundle.builder


class RuntimeBundleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def stage_copy(self):
        result = self.root / "stage"
        shutil.copytree(ARGS.stage, result)
        return result

    def test_actual_accepted_resource_tree_and_map(self):
        expected = bundle.preflight(ARGS.stage)
        self.assertEqual(set(expected), set(bundle.FILES))
        self.assertEqual(len(expected["host/node.exe"]), 93944648)
        self.assertEqual(len(expected["licenses/node/LICENSE"]), 160555)
        self.assertEqual(len(expected["resource-manifest.json"]), 1655)
        self.assertFalse(bundle.check.parse_json(expected["resource-manifest.json"])["runtime_ready"])
        config = bundle.verify_config()
        self.assertEqual(len(config["bundle"]["resources"]), 11)
        for n in bundle.FILES:
            self.assertEqual(config["bundle"]["resources"]["../../" + bundle.STAGE_REL + "/" + n],
                             bundle.PREFIX + "/" + n)

    def test_missing_extra_and_wrong_size_stage_rejected(self):
        stage = self.stage_copy()
        node = stage / "host/node.exe"
        size = node.stat().st_size
        with node.open("r+b") as f:
            f.truncate(size - 1)
        with self.assertRaisesRegex(ValueError, "Resource size mismatch"):
            bundle.verify_resources(stage)
        shutil.copyfile(ARGS.stage / "host/node.exe", node)
        license_path = stage / "licenses/node/LICENSE"
        license_path.unlink()
        with self.assertRaises(OSError):
            bundle.verify_resources(stage)
        shutil.copyfile(ARGS.stage / "licenses/node/LICENSE", license_path)
        for extra in ("host/npm.cmd", "host/extra-directory"):
            extra_path = stage / extra
            if extra.endswith("directory"):
                extra_path.mkdir()
            else:
                extra_path.write_bytes(b"unapproved")
            with self.assertRaises(ValueError):
                bundle.verify_resources(stage)
            if extra_path.is_dir():
                extra_path.rmdir()
            else:
                extra_path.unlink()

    def test_same_size_tamper_and_self_reported_manifest_rejected(self):
        stage = self.stage_copy()
        node = stage / "host/node.exe"
        with node.open("r+b") as f:
            old = f.read(1)
            f.seek(0)
            f.write(bytes([old[0] ^ 1]))
        with self.assertRaisesRegex(ValueError, "Resource digest mismatch"):
            bundle.verify_resources(stage)
        # Even a self-consistent new manifest cannot authorize modified bytes.
        mf = stage / "resource-manifest.json"
        data = bundle.check.parse_json(mf.read_bytes())
        next(p for p in data["files"] if p["path"] == "host/node.exe")["sha256"] = \
            bundle.check.digest(node.read_bytes())
        mf.write_bytes((json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8"))
        with self.assertRaisesRegex(ValueError, "Resource digest mismatch: resource-manifest.json"):
            bundle.verify_resources(stage)

    def test_license_and_readiness_pin_rejected(self):
        stage = self.stage_copy()
        for name in ("licenses/node/LICENSE", "licenses/cloud/LICENSE"):
            target = stage / name
            original = target.read_bytes()
            target.write_bytes(bytes([original[0] ^ 1]) + original[1:])
            with self.assertRaises(ValueError):
                bundle.verify_resources(stage)
            target.write_bytes(original)
        mf = stage / "resource-manifest.json"
        mf.write_bytes(mf.read_bytes().replace(b'"runtime_ready": false', b'"runtime_ready": true '))
        with self.assertRaises(ValueError):
            bundle.verify_resources(stage)

    def test_config_exact_paths_and_scope(self):
        config = self.root / "overlay.json"
        expected = bundle.verify_config()
        base = self.root / "tauri.conf.json"
        shutil.copyfile(bundle.BASE_CONFIG, base)
        key = "../../" + bundle.STAGE_REL + "/host/node.exe"
        for mutate in (
            lambda v: v["bundle"]["resources"].pop(key),
            lambda v: v["bundle"]["resources"].update({key: "../node.exe"}),
            lambda v: v["bundle"]["resources"].update({"../../target/**/*": bundle.PREFIX}),
            lambda v: v["bundle"]["resources"].pop("../../extension/build/chromium/"),
            lambda v: v["bundle"].update(createUpdaterArtifacts=True),
            lambda v: v["bundle"].update(targets=["msi"]),
            lambda v: v.update(app={"security": {"csp": None}}),
            lambda v: v["build"].update(beforeBuildCommand="npm run build"),
        ):
            altered = copy.deepcopy(expected)
            mutate(altered)
            config.write_text(json.dumps(altered), encoding="utf-8")
            with self.assertRaises(ValueError):
                bundle.verify_config(config, base)
        config.write_text(json.dumps(expected), encoding="utf-8")
        (self.root / "tauri.windows.conf.json").write_text("{}", encoding="utf-8")
        with self.assertRaises(ValueError):
            bundle.verify_config(config, base)

    def test_nsis_listing_requires_exact_unique_paths(self):
        paths = [bundle.PREFIX + "/" + n for n in bundle.FILES]
        text = "\n\n".join("Path = " + n.replace("/", "\\") + "\nSize = 1" for n in paths)
        parsed = bundle.listing_paths(text)
        self.assertEqual(bundle.verify_listing(parsed + ["prism.exe", "$PLUGINSDIR/System.dll"]), set(paths))
        for altered in (
            paths[1:], paths + [paths[0]], paths + [paths[0].upper()],
            paths + [bundle.PREFIX + "/extra.exe"], paths + ["plugin-runtime/other/extra"],
            paths + ["another/node.exe"], paths + ["npm.cmd"], paths + ["../outside"],
            paths + ["/absolute"], paths + ["C:/absolute"], paths + [bundle.PREFIX + "/node.exe:stream"],
        ):
            with self.subTest(paths=altered[-1]):
                with self.assertRaises(ValueError):
                    bundle.verify_listing(altered)

    def test_extracted_namespace_checked_with_real_bytes(self):
        expected = bundle.verify_resources(ARGS.stage)
        install = self.root / "extracted"
        root = install / bundle.PREFIX
        root.parent.mkdir(parents=True)
        shutil.copytree(ARGS.stage, root)
        bundle.verify_extracted(install, expected)
        extra = install / bundle.NAMESPACE / "other-version"
        extra.mkdir()
        with self.assertRaises(ValueError):
            bundle.verify_extracted(install, expected)
        extra.rmdir()
        (root / "cloud/manifest.json").unlink()
        with self.assertRaises(ValueError):
            bundle.verify_extracted(install, expected)

        installer = self.root / "Prism_x64-setup.exe"
        installer.write_bytes(b"synthetic NSIS inspection test only")
        sevenzip = self.root / "7z.exe"
        sevenzip.write_bytes(b"test double; never executed")
        paths = [bundle.PREFIX + "/" + n for n in bundle.FILES]

        def extract_double(command, **kwargs):
            if command[1] == "l":
                return mock.Mock(stdout="\n".join("Path = " + n for n in paths))
            self.assertEqual(command[1], "x")
            out = Path(next(arg[2:] for arg in command if arg.startswith("-o")))
            target = out / bundle.PREFIX
            target.parent.mkdir(parents=True)
            shutil.copytree(ARGS.stage, target)
            return mock.Mock(returncode=0)

        with mock.patch.object(bundle.subprocess, "run", side_effect=extract_double):
            receipt = bundle.verify_installer(installer, sevenzip, expected)
        self.assertEqual(receipt["installer"], bundle.installer_identity(installer))
        self.assertEqual(receipt["status"], "verified-nsis-payload-only")
        self.assertEqual(len(receipt["files"]), 8)
        self.assertFalse(receipt["runtime_ready"])
        receipt_path = self.root / "receipt.json"
        bundle.emit_receipt(receipt_path, receipt)
        self.assertEqual(bundle.check.parse_json(receipt_path.read_bytes()), receipt)
        with self.assertRaises(ValueError):
            bundle.emit_receipt(receipt_path, receipt)

        def changed_installer(command, **kwargs):
            result = extract_double(command, **kwargs)
            if command[1] == "x":
                installer.write_bytes(b"changed after listing")
            return result

        with mock.patch.object(bundle.subprocess, "run", side_effect=changed_installer):
            with self.assertRaisesRegex(ValueError, "Installer changed during inspection"):
                bundle.verify_installer(installer, sevenzip, expected)

    def test_invalid_stage_blocks_packager_before_subprocess(self):
        stage = self.stage_copy()
        (stage / "resource-manifest.json").unlink()
        fake7z = self.root / "7z.exe"
        fake7z.write_bytes(b"test double; never executed")
        with mock.patch.object(bundle.sys, "platform", "win32"), \
             mock.patch.object(bundle, "STAGE", stage), \
             mock.patch.object(bundle, "INSTALLERS", self.root / "installers"), \
             mock.patch.object(bundle, "RECEIPT", self.root / "evidence.json"), \
             mock.patch.dict(os.environ, {"TAURI_CONFIG": ""}, clear=False), \
             mock.patch.object(bundle.subprocess, "run") as invoke:
            # Test under the same environment as the intended clean feature CI.
            os.environ.pop("TAURI_CONFIG")
            with self.assertRaises(OSError):
                bundle.package(self.root / "node.zip", None, self.root / "cloud.zip", fake7z)
            invoke.assert_not_called()
        self.assertFalse((self.root / "evidence.json").exists())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--stage", required=True, type=Path)
    ARGS = parser.parse_args()
    unittest.main(argv=[__file__], verbosity=2)
