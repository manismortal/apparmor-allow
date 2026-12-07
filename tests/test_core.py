"""Unit tests for apparmor_allow core and helper validation."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from apparmor_allow.core import (
    DenialEvent,
    build_discovered_tool,
    detect_binary_kind,
    extract_exec_path,
    generate_userns_allow_profile,
    group_denials,
    is_path_covered_by_existing_profile,
    is_valid_profile_filename,
    parse_denial_line,
    parse_desktop_file,
    sanitize_profile_name,
    suggest_local_rule,
)
from apparmor_allow.helper import cmd_apply_profiles_batch, validate_name


class TestDenialParsing(unittest.TestCase):
    def test_parse_userns_denial(self) -> None:
        line = (
            'Dec 07 10:21:26 tanvir-MS-7E28 kernel: audit: type=1400 audit(1796617286.563:236): '
            'apparmor="DENIED" operation="capable" class="cap" profile="unprivileged_userns" '
            'pid=18996 comm="freellmapi-desk" capability=21  capname="sys_admin"'
        )
        ev = parse_denial_line(line)
        self.assertIsNotNone(ev)
        assert ev is not None
        self.assertEqual(ev.timestamp, "Dec 07 10:21:26")
        self.assertEqual(ev.profile, "unprivileged_userns")
        self.assertEqual(ev.comm, "freellmapi-desk")
        self.assertEqual(ev.capname, "sys_admin")
        self.assertTrue(ev.is_userns_restriction)
        self.assertEqual(ev.category_label, "User Namespace")

    def test_parse_mount_denial(self) -> None:
        line = (
            'Dec 07 10:02:16 tanvir-MS-7E28 kernel: audit: type=1400 audit(1796616136.112:212): '
            'apparmor="DENIED" operation="mount" class="mount" info="failed mntpnt match" '
            'error=-13 profile="fusermount3" name="/" pid=8186 comm="fusermount3" flags="rw, rprivate"'
        )
        ev = parse_denial_line(line)
        self.assertIsNotNone(ev)
        assert ev is not None
        self.assertFalse(ev.is_userns_restriction)
        self.assertEqual(ev.profile, "fusermount3")
        self.assertEqual(ev.cls, "mount")
        self.assertEqual(ev.name, "/")
        self.assertEqual(ev.flags, "rw, rprivate")

    def test_group_denials_deduplicates(self) -> None:
        line1 = (
            'Dec 07 10:20:25 host kernel: audit: type=1400 audit(1.0:1): '
            'apparmor="DENIED" operation="capable" class="cap" profile="unprivileged_userns" '
            'pid=100 comm="app" capname="sys_admin"'
        )
        line2 = (
            'Dec 07 10:21:25 host kernel: audit: type=1400 audit(2.0:2): '
            'apparmor="DENIED" operation="capable" class="cap" profile="unprivileged_userns" '
            'pid=101 comm="app" capname="sys_admin"'
        )
        e1 = parse_denial_line(line1)
        e2 = parse_denial_line(line2)
        assert e1 and e2
        grouped = group_denials([e2, e1])
        self.assertEqual(len(grouped), 1)
        self.assertEqual(grouped[0].count, 2)


class TestProfilesAndRules(unittest.TestCase):
    def test_sanitize_and_validate_profile_name(self) -> None:
        self.assertEqual(sanitize_profile_name("/opt/FreeLLMAPI/freellmapi-desktop"), "freellmapi-desktop")
        self.assertEqual(sanitize_profile_name("/home/u/Applications/Strata-0.2.28.AppImage"), "Strata-0.2.28")
        self.assertTrue(is_valid_profile_filename("freellmapi-desktop"))
        self.assertFalse(is_valid_profile_filename("../etc/passwd"))
        self.assertFalse(is_valid_profile_filename(".hidden"))

    def test_helper_validate_name_blocks_traversal(self) -> None:
        with self.assertRaises(ValueError):
            validate_name("../passwd")
        with self.assertRaises(ValueError):
            validate_name("abi")
        with self.assertRaises(ValueError):
            validate_name("a/b")
        self.assertEqual(validate_name("my-app").name, "my-app")

    def test_generate_profiles(self) -> None:
        exact = generate_userns_allow_profile(
            "freellmapi-desktop", "/opt/FreeLLMAPI/freellmapi-desktop", match_mode="exact", abi="5.0"
        )
        self.assertIn("abi <abi/5.0>,", exact)
        self.assertIn("profile freellmapi-desktop /opt/FreeLLMAPI/freellmapi-desktop flags=(unconfined)", exact)
        self.assertIn("userns,", exact)
        self.assertIn("include if exists <local/freellmapi-desktop>", exact)

        appimg = generate_userns_allow_profile(
            "strata", "/home/tanvir/Applications/Strata-0.2.28.AppImage", match_mode="appimage", abi="5.0"
        )
        self.assertIn("{/home/tanvir/Applications/Strata-0.2.28.AppImage,/tmp/.mount_Strata*/**}", appimg)

        comp = generate_userns_allow_profile(
            "my-app", "/opt/My App/bin", match_mode="exact", abi="5.0", template="complain_minimal"
        )
        self.assertIn('profile my-app "/opt/My App/bin" flags=(complain)', comp)
        self.assertIn("include <abstractions/base>", comp)

    def test_suggest_local_rule(self) -> None:
        cap_ev = DenialEvent("t", "DENIED", "capable", "cap", "fusermount3", "1", "fusermount3", capname="dac_override")
        self.assertEqual(suggest_local_rule(cap_ev), "capability dac_override,")

        file_ev = DenialEvent(
            "t", "DENIED", "open", "file", "foo", "1", "foo", name="/var/lib/foo/data", denied_mask="rw"
        )
        self.assertEqual(suggest_local_rule(file_ev), "/var/lib/foo/data rw,")

    def test_desktop_parsing(self) -> None:
        self.assertEqual(extract_exec_path('"/opt/My App/run" %U'), "/opt/My App/run")
        self.assertEqual(extract_exec_path("env FOO=1 /opt/app/bin --flag"), "/opt/app/bin")
        with tempfile.NamedTemporaryFile("w", suffix=".desktop", delete=False) as tmp:
            tmp.write("[Desktop Entry]\nType=Application\nName=TestApp\nExec=/opt/Test/test %F\n")
            tmp_path = tmp.name
        try:
            parsed = parse_desktop_file(tmp_path)
            self.assertIsNotNone(parsed)
            assert parsed is not None
            self.assertEqual(parsed["Name"], "TestApp")
            self.assertEqual(parsed["exec_path"], "/opt/Test/test")
        finally:
            Path(tmp_path).unlink(missing_ok=True)


class TestAiCliDiscovery(unittest.TestCase):
    def test_detect_binary_kind_script_and_appimage(self) -> None:
        with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as tmp:
            tmp.write("#!/usr/bin/env node\nconsole.log('hi')\n")
            script_path = tmp.name
        try:
            kind, interp = detect_binary_kind(script_path)
            self.assertEqual(kind, "script")
            self.assertEqual(interp, "node")
        finally:
            Path(script_path).unlink(missing_ok=True)

        kind2, interp2 = detect_binary_kind("/tmp/MyTool.AppImage")
        self.assertEqual(kind2, "appimage")
        self.assertIsNone(interp2)

    def test_is_path_covered_by_existing_profile(self) -> None:
        attachments = [
            ("code", "/usr/share/code{/bin,}/code"),
            ("freellmapi", "/opt/FreeLLMAPI/**"),
            ("strata", "{/home/u/Applications/Strata.AppImage,/tmp/.mount_Strata*/**}"),
            ("agy", "/home/u/.local/bin/agy"),
        ]
        self.assertEqual(
            is_path_covered_by_existing_profile("/opt/FreeLLMAPI/freellmapi-desktop", attachments),
            "freellmapi",
        )
        self.assertEqual(
            is_path_covered_by_existing_profile("/home/u/Applications/Strata.AppImage", attachments),
            "strata",
        )
        self.assertEqual(
            is_path_covered_by_existing_profile("/home/u/.local/bin/agy", attachments),
            "agy",
        )
        self.assertIsNone(is_path_covered_by_existing_profile("/usr/local/bin/claude", attachments))

    def test_build_discovered_tool_ai_classification(self) -> None:
        with tempfile.NamedTemporaryFile("wb", prefix="claude", delete=False) as tmp:
            tmp.write(b"\x7fELF" + b"\x00" * 32)
            fake_bin = tmp.name
        try:
            tool = build_discovered_tool(fake_bin, desktop_name="Claude Code", attachments=[])
            self.assertIsNotNone(tool)
            assert tool is not None
            self.assertEqual(tool.category, "ai")
            self.assertEqual(tool.binary_kind, "elf")
            self.assertFalse(tool.already_allowed)
        finally:
            Path(fake_bin).unlink(missing_ok=True)

    def test_batch_helper_empty_rejected(self) -> None:
        res = cmd_apply_profiles_batch({"profiles": []})
        self.assertFalse(res["ok"])


if __name__ == "__main__":
    unittest.main()
