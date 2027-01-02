from __future__ import annotations

import json
import plistlib
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

SCRIPT_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import hopper_audit_privacy_imports as audit
from _workspace import Workspace
from tests.test_apple import BASE, SITE, mapped, thin
from tests.test_hopper_tools import (
    FakeBasicBlock,
    FakeDocument,
    FakeProcedure,
    FakeSection,
    FakeSegment,
)

HAS_CLANG = shutil.which("clang") is not None and Path("/usr/bin/xcrun").exists()

SYNTHETIC_AUDIT_C = r"""
#include <CommonCrypto/CommonDigest.h>
#include <CoreGraphics/CoreGraphics.h>
#include <IOKit/IOKitLib.h>
#include <Security/Security.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <zlib.h>

__attribute__((noinline))
int audit_probe_all(int mode) {
    int score = 0;
    if (mode > 0) {
        const char *env = getenv("AUDIT_TEST_VAR");
        if (env) {
            score += 1;
        }
        CFTypeRef out = NULL;
        OSStatus status = SecItemCopyMatching(NULL, &out);
        score += (status == 0 ? 2 : 0);
    }
    size_t sz = 0;
    sysctlbyname("hw.machine", NULL, &sz, NULL, 0);

    CFMutableDictionaryRef matching = IOServiceMatching("IOPlatformExpertDevice");
    if (matching) {
        CFRelease(matching);
    }

    CFArrayRef wins = CGWindowListCopyWindowInfo(kCGWindowListOptionOnScreenOnly, kCGNullWindowID);
    if (wins) {
        CFRelease(wins);
    }

    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256("payload", 7, digest);
    score += digest[0];

    z_stream strm;
    memset(&strm, 0, sizeof(strm));
    if (deflateInit2_(&strm, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 15, 8, Z_DEFAULT_STRATEGY,
                      ZLIB_VERSION, (int)sizeof(z_stream)) == Z_OK) {
        deflateEnd(&strm);
    }
    return score;
}

#ifndef AS_LIBRARY
int main(int argc, char **argv) {
    return audit_probe_all(argc);
}
#endif
"""


class PrivacyAuditUnitTests(unittest.TestCase):
    def test_catalog_contains_all_required_frameworks_and_symbols(self):
        required_frameworks = {
            "Security",
            "IOKit",
            "CoreGraphics",
            "AVFoundation",
            "SystemConfiguration",
            "LocalAuthentication",
            "CoreLocation",
        }
        self.assertTrue(required_frameworks.issubset(audit.PRIVACY_FRAMEWORKS.keys()))

        expected_by_cat = {
            "keychain_credentials": {
                "SecItemCopyMatching",
                "SecItemAdd",
                "SecItemUpdate",
                "SecKeychainFindGenericPassword",
                "SecKeychainFindInternetPassword",
                "LAContext",
            },
            "hardware_fingerprinting": {
                "sysctl",
                "sysctlbyname",
                "IORegistryEntryCreateCFProperty",
                "IOServiceMatching",
                "IOServiceGetMatchingService",
                "IOPlatformExpertDevice",
                "host_info",
                "uname",
                "gethostname",
            },
            "input_hid_screen_capture": {
                "IOHIDManagerCreate",
                "IOHIDManagerOpen",
                "CGEventTapCreate",
                "CGWindowListCopyWindowInfo",
                "CGDisplayCreateImage",
            },
            "process_env_proxy_evasion": {
                "proc_listpids",
                "proc_pidpath",
                "proc_pidinfo",
                "getenv",
                "NSProcessInfo",
            },
            "crypto_opaque_packing": {
                "CCCrypt",
                "CCCryptorCreate",
                "CC_SHA256",
                "EVP_EncryptInit_ex",
                "deflateInit2_",
                "ZSTD_compress",
            },
        }
        for cat_id, symbols in expected_by_cat.items():
            self.assertIn(cat_id, audit.AUDIT_CATALOG)
            self.assertTrue(symbols.issubset(audit.AUDIT_CATALOG[cat_id]["symbols"].keys()))

    def test_symbol_normalization_and_matching(self):
        cases = [
            ("_SecItemCopyMatching", "SecItemCopyMatching", "keychain_credentials", "import"),
            ("_getenv$UNIX2003", "getenv", "process_env_proxy_evasion", "import"),
            ("_OBJC_CLASS_$_LAContext", "LAContext", "keychain_credentials", "objc_class"),
            ("OBJC_METACLASS_$_NSProcessInfo", "NSProcessInfo", "process_env_proxy_evasion", "objc_class"),
            ("imp___stubs__CGEventTapCreate", "CGEventTapCreate", "input_hid_screen_capture", "import"),
            ("j__sysctlbyname", "sysctlbyname", "hardware_fingerprinting", "import"),
            ("_ZSTD_compress", "ZSTD_compress", "crypto_opaque_packing", "import"),
        ]
        for raw, expected_sym, expected_cat, expected_kind in cases:
            with self.subTest(raw=raw):
                hit = audit.match_catalog_symbol(raw)
                self.assertIsNotNone(hit)
                sym, cat, _, _, kind = hit
                self.assertEqual(sym, expected_sym)
                self.assertEqual(cat, expected_cat)
                self.assertEqual(kind, expected_kind)

        for non_match in ("", "_printf", "_objc_msgSend", "_$sSSN", "_malloc"):
            self.assertIsNone(audit.match_catalog_symbol(non_match))

    def test_otool_libraries_and_framework_classification(self):
        sample = """/tmp/sample:
\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1351.0.0)
\t/System/Library/Frameworks/Security.framework/Versions/A/Security (compatibility version 1.0.0, current version 61123.0.0)
\t/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit (compatibility version 1.0.0, current version 275.0.0, weak)
\t/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation (compatibility version 300.0.0, current version 2420.0.0)
\t/System/Library/Frameworks/CoreLocation.framework/Versions/A/CoreLocation (compatibility version 1.0.0, current version 2900.0.0)
"""
        libs = audit.parse_otool_libraries(sample)
        self.assertEqual(len(libs), 5)
        frameworks = audit.classify_privacy_frameworks(libs)
        names = [fw["name"] for fw in frameworks]
        self.assertEqual(names, ["CoreLocation", "Security", "IOKit"])
        by_name = {fw["name"]: fw for fw in frameworks}
        self.assertFalse(by_name["Security"]["weak"])
        self.assertTrue(by_name["IOKit"]["weak"])
        self.assertEqual(by_name["CoreLocation"]["severity"], "high")

    def test_parse_header_libraries_fallback(self):
        def dylib_cmd(cmd_id: int, path_str: str) -> bytes:
            raw = path_str.encode("utf-8") + b"\0"
            pad = (-len(raw)) % 8
            size = 24 + len(raw) + pad
            return struct.pack("<IIIIII", cmd_id, size, 24, 0, 0, 0) + raw + b"\0" * pad

        c1 = dylib_cmd(0xC, "/System/Library/Frameworks/Security.framework/Versions/A/Security")
        c2 = dylib_cmd(0x80000018, "/System/Library/Frameworks/AVFoundation.framework/Versions/A/AVFoundation")
        cmds = c1 + c2
        header = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 2, len(cmds), 0, 0) + cmds
        libs = audit.parse_header_libraries(header)
        self.assertEqual(len(libs), 2)
        self.assertFalse(libs[0]["weak"])
        self.assertTrue(libs[1]["weak"])
        fws = audit.classify_privacy_frameworks(libs)
        self.assertEqual([f["name"] for f in fws], ["AVFoundation", "Security"])

    def test_check_outputs_rejects_clobbering_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "prog"
            binary.write_bytes(b"data")
            with self.assertRaises(ValueError):
                audit.check_outputs(binary, binary)

    def test_parse_otool_indirect_symbols_and_dyld_fixups(self):
        otool_iv = """sample:
Indirect symbols for (__TEXT,__auth_stubs) 3 entries
address            index name
0x0000000100003f00     1 _SecItemCopyMatching
0x0000000100003f10     2 _getenv
0x0000000100003f20 LOCAL
Indirect symbols for (__DATA_CONST,__auth_got) 2 entries
address            index name
0x0000000100004000     1 _SecItemCopyMatching
0x0000000100004008     3 _OBJC_CLASS_$_LAContext
"""
        stubs, gots = audit.parse_otool_indirect_symbols(otool_iv)
        self.assertEqual(
            stubs,
            {0x100003F00: "_SecItemCopyMatching", 0x100003F10: "_getenv"},
        )
        self.assertEqual(
            gots,
            {0x100004000: "_SecItemCopyMatching", 0x100004008: "_OBJC_CLASS_$_LAContext"},
        )

        fixups = """sample [arm64e]:
    -fixups:
        segment         section          address             type   target
        __DATA_CONST    __auth_got       0x100004000         auth-bind  Security/_SecItemCopyMatching
        __DATA_CONST    __auth_got       0x100004008         bind  LocalAuthentication/_OBJC_CLASS_$_LAContext
        __DATA_CONST    __const          0x100004010         rebase  0x100008000
"""
        sym_to_lib, slot_to_binding = audit.parse_dyld_fixup_libraries(fixups)
        self.assertEqual(sym_to_lib["_SecItemCopyMatching"], "Security")
        self.assertEqual(sym_to_lib["_OBJC_CLASS_$_LAContext"], "LocalAuthentication")
        self.assertNotIn(0x100004010, slot_to_binding)

    def test_parse_objdump_callers_fallback(self):
        disasm = """
0000000100001000 <_fetch_token>:
100001010:	04 00 00 94	bl	0x100001020 ; symbol stub for: _SecItemCopyMatching
100001018:	08 00 00 14	b	0x100001038 ; symbol stub for: _getenv
"""
        found = audit.parse_objdump_callers(disasm, {"_SecItemCopyMatching", "_getenv"})
        self.assertEqual(len(found["SecItemCopyMatching"]), 1)
        self.assertEqual(found["SecItemCopyMatching"][0]["call_site"], "0x100001010")
        self.assertEqual(found["SecItemCopyMatching"][0]["enclosing_symbol"], "_fetch_token")
        self.assertEqual(found["SecItemCopyMatching"][0]["bytes"], "04000094")
        self.assertEqual(found["getenv"][0]["mnemonic"], "b")

    def test_entitlements_parsing_and_privacy_classification(self):
        plist_bytes = b"\xfa\xde\x71\x71\x00\x00\x01\x00" + plistlib.dumps(
            {
                "com.apple.security.app-sandbox": True,
                "com.apple.security.device.camera": True,
                "com.apple.security.cs.disable-library-validation": True,
                "keychain-access-groups": ["TEAM123456.com.example.app"],
                "com.example.unrelated": "ignored",
            }
        )
        parsed = audit.parse_entitlements_xml(plist_bytes)
        self.assertEqual(parsed["com.apple.security.device.camera"], True)
        highlights = audit.summarize_privacy_entitlements(parsed)
        keys = [h["key"] for h in highlights]
        self.assertIn("com.apple.security.app-sandbox", keys)
        self.assertIn("com.apple.security.device.camera", keys)
        self.assertIn("com.apple.security.cs.disable-library-validation", keys)
        self.assertIn("keychain-access-groups", keys)
        self.assertNotIn("com.example.unrelated", keys)

        meta = audit.parse_codesign_metadata(
            "Executable=/tmp/foo\nIdentifier=com.example.app\nTeamIdentifier=ABCDE12345\nSignature=adhoc\n"
        )
        self.assertEqual(meta["identifier"], "com.example.app")
        self.assertEqual(meta["team_id"], "ABCDE12345")
        self.assertEqual(meta["signature_type"], "adhoc")

    def test_markdown_sanitizes_untrusted_text(self):
        report = audit._finalize_report(
            mode="cli",
            analysis_state="offline",
            binary_name="evil`\n## Injected\n[link](x)",
            binary_display="evil",
            file_type="executable",
            image={
                "format": "Mach-O",
                "architecture": "arm64",
                "cpu_type": 0x0100000C,
                "cpu_subtype": 0,
                "uuid": "01010101-0101-0101-0101-010101010101",
                "sha256": "0" * 64,
                "slice_offset": 0,
                "slice_size": 528,
                "preferred_base": "0x100000000",
                "image_base": "0x100000000",
            },
            entitlements={
                "status": "signed",
                "identifier": "id`\n## BadHeading",
                "team_id": None,
                "entitlements": {},
                "privacy_entitlements": [],
            },
            linked_libraries=[],
            privacy_frameworks=[],
            total_imported_symbols=0,
            categories=audit._empty_categories(),
            explained_caller_count=0,
            warnings=[],
        )
        md = audit.render_markdown(report)
        self.assertNotIn("\n## Injected", md)
        self.assertNotIn("\n## BadHeading", md)

    def test_save_to_investigation_dir_plain_and_workspace(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            binary = root / "sample"
            binary.write_bytes(thin())
            image, _ = audit.select_image(binary, "arm64")
            report = audit._finalize_report(
                mode="cli",
                analysis_state="offline",
                binary_name=binary.name,
                binary_display=str(binary),
                file_type="executable",
                image=image,
                entitlements={
                    "status": "unsigned",
                    "identifier": None,
                    "team_id": None,
                    "entitlements": {},
                    "privacy_entitlements": [],
                },
                linked_libraries=[],
                privacy_frameworks=[],
                total_imported_symbols=0,
                categories=audit._empty_categories(),
                explained_caller_count=0,
                warnings=[],
            )

            # Plain investigation directory writes directly into root.
            plain_dir = root / "plain_inv"
            j_path, m_path = audit.save_to_investigation_dir(plain_dir, binary, report)
            self.assertEqual(j_path.parent, plain_dir)
            self.assertEqual(json.loads(j_path.read_text())["kind"], "privacy_import_audit")
            self.assertIn("# Privacy & Anti-Analysis Import Audit", m_path.read_text())

            # Hopper workspace writes under audits/ and keeps Workspace.records() valid.
            ws_dir = root / "ws"
            ws = Workspace.create(ws_dir, [image])
            ws_json, ws_md = audit.save_to_investigation_dir(ws_dir, binary, report)
            self.assertEqual(ws_json.parent, ws_dir / "audits")
            self.assertTrue(ws_md.is_file())
            self.assertEqual(list(ws.records()), [])

            # Symlink target must be rejected.
            sym_dir = root / "sym_inv"
            sym_dir.symlink_to(plain_dir)
            with self.assertRaises(ValueError):
                audit.save_to_investigation_dir(sym_dir, binary, report)


class HopperMenuModeTests(unittest.TestCase):
    def _build_hopper_doc(self, path: Path, *, bg_active: bool = False):
        data = thin()
        path.write_bytes(data)
        doc = mapped(path, data)
        doc._background_active = bg_active
        text_seg = doc.getSegmentsList()[0]
        stub_addr = BASE + 0x208
        ext_addr = BASE + 0x9000

        text_sec = FakeSection("__text", SITE, 8, 0)
        stub_sec = FakeSection("__stubs", stub_addr, 8, 0)
        text_seg._sections = [text_sec, stub_sec]
        text_seg.getSectionAtAddress = lambda addr: (
            stub_sec if stub_addr <= addr < stub_addr + 8 else text_sec
        )
        text_seg._labels[SITE] = "_check_keychain"
        text_seg._labels[stub_addr] = "imp___stubs__SecItemCopyMatching"
        text_seg._strings.append((BASE + 0x210, "IOPlatformExpertDevice"))
        text_seg.getStringsList = lambda: list(text_seg._strings)
        text_seg.getReferencesOfAddress = lambda addr: [SITE] if addr == stub_addr else []

        ext_seg = FakeSegment(
            "External Symbols",
            ext_addr,
            0x100,
            0,
            labels={ext_addr: "_SecItemCopyMatching", ext_addr + 8: "_getenv"},
        )
        ext_seg.getSectionAtAddress = lambda addr: None
        ext_seg.getReferencesOfAddress = lambda addr: [stub_addr] if addr == ext_addr else []

        doc._segments.append(ext_seg)
        return doc, SITE, stub_addr

    def test_audit_hopper_document_and_menu_actions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            binary = root / "app"
            doc, call_site, stub_addr = self._build_hopper_doc(binary, bg_active=False)

            report = audit.audit_hopper_document(doc)
            self.assertEqual(report["mode"], "hopper")
            self.assertEqual(report["analysis_state"], "ready")
            kc = report["categories"]["keychain_credentials"]["matches"]
            self.assertEqual([m["symbol"] for m in kc], ["SecItemCopyMatching"])
            self.assertEqual(kc[0]["stub_addresses"], [hex(stub_addr)])
            self.assertEqual(kc[0]["callers"][0]["call_site"], hex(call_site))
            self.assertEqual(kc[0]["callers"][0]["enclosing_symbol"], "_check_keychain")

            hw = report["categories"]["hardware_fingerprinting"]["matches"]
            self.assertEqual([m["symbol"] for m in hw], ["IOPlatformExpertDevice"])
            self.assertEqual(hw[0]["match_kind"], "cstring_indicator")

            # Test standalone installed copy running inside simulated Hopper via runpy.
            from tools.install_hopper import install

            scripts_dir = root / "Scripts"
            with patch("builtins.print"):
                install(scripts_dir)
            installed_script = scripts_dir / "Audit Privacy Imports.py"
            self.assertTrue(installed_script.is_file())

            # 1) Save Markdown report via Hopper dialog.
            out_md = root / "hopper_audit.md"
            api = Mock()
            api.getCurrentDocument.return_value = doc
            api.message.return_value = 1  # Save report…
            api.askFile.return_value = str(out_md)
            runpy.run_path(str(installed_script), init_globals={"Document": api})
            self.assertTrue(out_md.is_file())
            self.assertIn("SecItemCopyMatching", out_md.read_text())
            self.assertTrue(doc.logs)

            # 2) Go to caller… navigation via Hopper dialog.
            api.reset_mock()
            api.getCurrentDocument.return_value = doc
            api.message.return_value = 2  # Go to caller…
            api.ask.return_value = "1"
            doc.setCurrentAddress = Mock()
            runpy.run_path(str(installed_script), init_globals={"Document": api})
            doc.setCurrentAddress.assert_called_once_with(call_site)

    def test_hopper_incomplete_analysis_emits_warning(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "app"
            doc, _, _ = self._build_hopper_doc(binary, bg_active=True)
            report = audit.audit_hopper_document(doc)
            self.assertEqual(report["analysis_state"], "incomplete")
            self.assertTrue(any("still analyzing" in w for w in report["warnings"]))


@unittest.skipUnless(HAS_CLANG, "Requires Apple Command Line Tools (clang/xcrun)")
class CompiledMachOIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls._tmp.name)
        src = cls.root / "probe.c"
        src.write_text(SYNTHETIC_AUDIT_C, encoding="utf-8")

        common_flags = [
            "-arch",
            "arm64",
            "-O1",
            "-framework",
            "Security",
            "-framework",
            "IOKit",
            "-framework",
            "CoreGraphics",
            "-framework",
            "CoreFoundation",
            "-lz",
        ]

        cls.exe_path = cls.root / "SyntheticAuditExe"
        subprocess.run(
            ["xcrun", "clang", *common_flags, str(src), "-o", str(cls.exe_path)],
            check=True,
            capture_output=True,
            text=True,
        )

        cls.dylib_path = cls.root / "libSyntheticAudit.dylib"
        subprocess.run(
            [
                "xcrun",
                "clang",
                "-dynamiclib",
                "-DAS_LIBRARY",
                *common_flags,
                str(src),
                "-o",
                str(cls.dylib_path),
            ],
            check=True,
            capture_output=True,
            text=True,
        )

        cls.node_path = cls.root / "synthetic_addon.node"
        subprocess.run(
            [
                "xcrun",
                "clang",
                "-bundle",
                "-DAS_LIBRARY",
                *common_flags,
                str(src),
                "-o",
                str(cls.node_path),
            ],
            check=True,
            capture_output=True,
            text=True,
        )

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_compiled_executable_full_audit_and_explain_callers(self):
        out_json = self.root / "exe_audit.json"
        out_md = self.root / "exe_audit.md"
        inv_dir = self.root / "investigation"
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT_DIR / "hopper_audit_privacy_imports.py"),
                str(self.exe_path),
                "--arch",
                "arm64",
                "--out-json",
                str(out_json),
                "--out-md",
                str(out_md),
                "--investigation-dir",
                str(inv_dir),
                "--explain-callers",
                "--max-callers",
                "4",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        report = json.loads(out_json.read_text(encoding="utf-8"))

        self.assertEqual(report["tool"], "hopper_audit_privacy_imports.py")
        self.assertEqual(report["binary"]["file_type"], "executable")
        self.assertEqual(report["image"]["architecture"], "arm64")
        self.assertEqual(len(report["image"]["sha256"]), 64)

        fw_names = {fw["name"] for fw in report["privacy_frameworks"]}
        self.assertTrue({"Security", "IOKit", "CoreGraphics"}.issubset(fw_names))

        # Every one of the 5 defensive categories should have matches.
        self.assertEqual(report["summary"]["matched_category_count"], 5)
        self.assertEqual(report["summary"]["highest_severity"], "high")
        self.assertGreaterEqual(report["summary"]["total_caller_sites"], 6)
        self.assertGreaterEqual(report["summary"]["explained_caller_count"], 1)
        self.assertLessEqual(report["summary"]["explained_caller_count"], 4)

        kc_matches = {m["symbol"]: m for m in report["categories"]["keychain_credentials"]["matches"]}
        self.assertIn("SecItemCopyMatching", kc_matches)
        sec_callers = kc_matches["SecItemCopyMatching"]["callers"]
        self.assertEqual(len(sec_callers), 1)
        self.assertEqual(sec_callers[0]["enclosing_symbol"], "_audit_probe_all")
        self.assertIn("call_explanation", sec_callers[0])
        self.assertNotIn("error", sec_callers[0]["call_explanation"])
        self.assertIn("branch_explanation", sec_callers[0])

        hw_matches = {
            m["symbol"]: m for m in report["categories"]["hardware_fingerprinting"]["matches"]
        }
        self.assertIn("sysctlbyname", hw_matches)
        self.assertIn("IOServiceMatching", hw_matches)
        self.assertIn("IOPlatformExpertDevice", hw_matches)
        self.assertEqual(hw_matches["IOPlatformExpertDevice"]["match_kind"], "cstring_indicator")

        # Markdown & investigation directory artifacts exist and contain expected sections.
        md_text = out_md.read_text(encoding="utf-8")
        self.assertIn("SecItemCopyMatching", md_text)
        self.assertIn("IOPlatformExpertDevice", md_text)
        self.assertIn("hopper_explain_call.py", md_text)
        self.assertTrue((inv_dir / "SyntheticAuditExe.arm64.privacy_audit.json").is_file())
        self.assertTrue((inv_dir / "SyntheticAuditExe.arm64.privacy_audit.md").is_file())

        # Determinism check: running twice produces byte-identical JSON.
        second = audit.audit_binary(self.exe_path, arch="arm64", explain_callers=True, max_callers=4)
        self.assertEqual(json.dumps(report, sort_keys=True), json.dumps(second, sort_keys=True))

    def test_signed_binary_with_entitlements_reports_privacy_entitlements(self):
        signed_copy = self.root / "SignedAuditExe"
        shutil.copy2(self.exe_path, signed_copy)
        ent_plist = self.root / "entitlements.plist"
        ent_plist.write_bytes(
            plistlib.dumps(
                {
                    "com.apple.security.app-sandbox": True,
                    "com.apple.security.device.camera": True,
                    "com.apple.security.cs.disable-library-validation": True,
                }
            )
        )
        subprocess.run(
            [
                "/usr/bin/codesign",
                "--force",
                "--sign",
                "-",
                "--entitlements",
                str(ent_plist),
                str(signed_copy),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        report = audit.audit_binary(signed_copy, arch="arm64")
        self.assertIn(report["entitlements"]["status"], ("adhoc", "signed"))
        ent_keys = {item["key"] for item in report["entitlements"]["privacy_entitlements"]}
        self.assertTrue(
            {
                "com.apple.security.app-sandbox",
                "com.apple.security.device.camera",
                "com.apple.security.cs.disable-library-validation",
            }.issubset(ent_keys)
        )
        md = audit.render_markdown(report)
        self.assertIn("com.apple.security.device.camera", md)

    def test_compiled_dylib_and_node_addon_audit(self):
        for path, expected_type in ((self.dylib_path, "dylib"), (self.node_path, "bundle")):
            with self.subTest(path=path.name):
                report = audit.audit_binary(path, arch="arm64")
                self.assertEqual(report["binary"]["file_type"], expected_type)
                self.assertEqual(report["summary"]["matched_category_count"], 5)
                self.assertGreaterEqual(report["summary"]["total_caller_sites"], 6)
                self.assertTrue(report["next_commands"])

    def test_preview_universal_both_slices_clean(self):
        preview = SCRIPT_DIR / "examples" / "PreviewUniversal"
        for arch in ("arm64", "arm64e"):
            with self.subTest(arch=arch):
                report = audit.audit_binary(preview, arch=arch)
                self.assertEqual(report["image"]["architecture"], arch)
                self.assertEqual(report["privacy_frameworks"], [])
                self.assertEqual(report["summary"]["matched_symbol_count"], 0)
                self.assertEqual(report["summary"]["highest_severity"], "none")


if __name__ == "__main__":
    unittest.main()
