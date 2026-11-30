"""Build-only tests. Synthetic Node bytes exercise rejection paths, never admission.

The Cloud input and host scripts in the integration fixture are the real
frozen sources. The real Node distribution is separately required by CI.
"""
import argparse
import copy
import importlib.util
import shutil
import stat
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path
from unittest import mock

spec = importlib.util.spec_from_file_location("runtime_build", Path(__file__).with_name("plugin-runtime-build.py"))
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)
check = build.check


class RuntimeBuildTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.lock = build.load_lock()
        self.exe = b"synthetic fixture - never an executable"
        self.license = b"synthetic fixture - not a distribution license\n"
        self.archive = self.root / "fixture.zip"
        self.node = copy.deepcopy(self.lock["node"])
        self.node["bytes"] = len(self.exe)
        self.node["sha256"] = check.digest(self.exe)
        self.prefix = self.node["distribution"]["filename"][:-4] + "/"

    def distribution(self, exe=None, license_raw=None, extra=(), omit_license=False):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(self.archive, "w") as z:
                z.writestr(self.prefix + "node.exe", self.exe if exe is None else exe)
                if not omit_license:
                    z.writestr(self.prefix + "LICENSE", self.license if license_raw is None else license_raw)
                for name, raw in extra:
                    z.writestr(name, raw)
        self.node["distribution"]["sha256"] = check.digest(self.archive.read_bytes())

    def fixture_resources(self):
        self.distribution()
        node = build.node_resources(self.archive, self.node)
        with mock.patch.object(build, "node_resources", return_value=node):
            return build.prepare_resources(self.lock, self.archive, ARGS.cloud_root, ARGS.cloud_archive)

    def test_distribution_pin_and_selective_members(self):
        self.distribution(extra=[(self.prefix + "npm.cmd", b"not delivered"),
                                 ("../never-extract", b"not delivered")])
        self.assertEqual(build.node_resources(self.archive, self.node),
                         {"host/node.exe": self.exe, "licenses/node/LICENSE": self.license})
        with self.assertRaises(ValueError):
            build.node_resources(self.archive, self.lock["node"])
        self.archive.write_bytes(self.archive.read_bytes() + b"x")
        with self.assertRaises(ValueError):
            build.node_resources(self.archive, self.node)

    def test_wrong_size_and_same_size_wrong_digest(self):
        for exe in (self.exe + b"x", b"x" * len(self.exe)):
            self.distribution(exe=exe)
            with self.assertRaises(ValueError):
                build.node_resources(self.archive, self.node)

    def test_license_required_and_unambiguous(self):
        for kwargs in ({"omit_license": True}, {"license_raw": b""},
                       {"extra": [(self.prefix + "license", b"alias")]},
                       {"extra": [(self.prefix + "LICENSE", b"duplicate")]},
                       {"extra": [(self.prefix + "NODE.EXE", b"alias")]}):
            with self.subTest(kwargs=kwargs):
                self.distribution(**kwargs)
                with self.assertRaises(ValueError):
                    build.node_resources(self.archive, self.node)
        info = zipfile.ZipInfo(self.prefix + "LICENSE")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        self.distribution(omit_license=True, extra=[(info, b"link")])
        with self.assertRaises(ValueError):
            build.node_resources(self.archive, self.node)

    def test_real_cloud_and_host_reproducible_with_fixture_node(self):
        first = build.expected_tree(self.lock, self.fixture_resources())
        second = build.expected_tree(self.lock, self.fixture_resources())
        self.assertEqual(first, second)
        for key in ("manifest", "payload"):
            pin = self.lock["cloud"][key]
            self.assertEqual(check.digest(first["cloud/" + pin["path"]]), pin["sha256"])
        for pin in self.lock["host_scripts"]:
            self.assertEqual(check.digest(first[pin["path"]]), pin["sha256"])
        self.assertFalse(check.parse_json(first[build.MANIFEST])["runtime_ready"])
        self.assertEqual(len(check.parse_json(first[build.MANIFEST])["files"]), 7)
        for name in ("first", "second"):
            build.stage(self.root/name, first)
            build.verify_tree(self.root/name, second)

    def test_missing_extra_tampered_output_rejected(self):
        expected = build.expected_tree(self.lock, self.fixture_resources())
        output = self.root / "out"
        for change in ("missing", "extra", "directory", "node-size", "node-digest",
                       "manifest", "license", "broker", "cloud"):
            with self.subTest(change=change):
                build.stage(output, expected)
                if change == "missing":
                    (output/"host/node.exe").unlink()
                elif change == "extra":
                    (output/"host/extra.exe").write_bytes(b"extra")
                elif change == "directory":
                    (output/"extra").mkdir()
                else:
                    name = {"node-size":"host/node.exe", "node-digest":"host/node.exe",
                            "manifest":build.MANIFEST, "license":"licenses/node/LICENSE",
                            "broker":"host/plugin-broker.mjs", "cloud":"cloud/cloud-payload.zip"}[change]
                    raw = (output/name).read_bytes()
                    (output/name).write_bytes(raw+b"x" if change == "node-size" else
                                              bytes([raw[0]^1])+raw[1:])
                with self.assertRaises(ValueError):
                    build.verify_tree(output, expected)
                shutil.rmtree(output)

    def test_existing_output_and_failed_verification_never_published(self):
        expected = build.expected_tree(self.lock, self.fixture_resources())
        output = self.root/"out"
        output.mkdir()
        (output/"keep").write_bytes(b"keep")
        with self.assertRaises(ValueError):
            build.stage(output, expected)
        self.assertEqual((output/"keep").read_bytes(), b"keep")
        shutil.rmtree(output)
        with mock.patch.object(build, "verify_tree", side_effect=ValueError("injected failure")):
            with self.assertRaises(ValueError):
                build.stage(output, expected)
        self.assertFalse(output.exists())
        self.assertEqual(list(self.root.glob(".prism-runtime-build-*")), [])

    def test_frozen_cloud_and_packager_rejection(self):
        sources = build.cloud_sources(self.lock, ARGS.cloud_root, ARGS.cloud_archive)
        self.assertEqual(check.digest(sources["scripts/package.py"]), check.CLOUD_PACKAGER_SHA)
        # Exercise checkout-mode inventory and byte checks with real frozen
        # files; only Git metadata is mocked here. CI supplies actual Git HEAD.
        checkout = self.root / "checkout"
        checkout.mkdir()
        for name, raw in sources.items():
            build.put(checkout / name, raw)
        with mock.patch.object(build.subprocess, "check_output",
                               side_effect=[str(checkout), self.lock["cloud"]["revision"]]):
            self.assertEqual(build.cloud_sources(self.lock, root=checkout), sources)
        with mock.patch.object(build.subprocess, "check_output",
                               side_effect=[str(checkout), "0"*40]):
            with self.assertRaises(ValueError):
                build.cloud_sources(self.lock, root=checkout)
        packager = checkout / "scripts/package.py"
        packager.write_bytes(packager.read_bytes() + b"# tamper")
        with mock.patch.object(build.subprocess, "check_output",
                               side_effect=[str(checkout), self.lock["cloud"]["revision"]]):
            with self.assertRaises(ValueError):
                build.cloud_sources(self.lock, root=checkout)
        wrong = self.root/"wrong.zip"
        wrong.write_bytes(b"wrong")
        with self.assertRaises(ValueError):
            build.cloud_sources(self.lock, archive=wrong)
        changed = copy.deepcopy(self.lock)
        changed["cloud"]["revision"] = "0"*40
        with self.assertRaises(ValueError):
            check.validate_lock(check.ROOT, changed)
        # Mismatched packager bytes must fail before any Cloud code executes.
        for key in ("sha256", "bytes"):
            changed = copy.deepcopy(self.lock)
            changed["cloud"]["packager"][key] = "0"*64 if key == "sha256" else 1
            with self.assertRaises(ValueError):
                check.validate_lock(check.ROOT, changed)

    def test_fetch_redirect_and_bad_download_never_published(self):
        with self.assertRaises(ValueError):
            build.NoRedirect().redirect_request(None, None, 302, "", {}, "https://example.invalid/")
        out = self.root/"download.zip"
        from io import BytesIO
        response = BytesIO(b"not approved")
        response.status = 200
        response.geturl = lambda: self.node["distribution"]["url"]
        opener = mock.Mock()
        opener.open.return_value = response
        with mock.patch.object(build.urllib.request, "build_opener", return_value=opener):
            with self.assertRaises(ValueError):
                build.fetch_node(out, self.node)
        self.assertFalse(out.exists())
        self.assertEqual(list(self.root.glob(".prism-node-download-*")), [])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--cloud-root", type=Path)
    mode.add_argument("--cloud-archive", type=Path)
    ARGS = parser.parse_args()
    unittest.main(argv=[__file__], verbosity=2)
