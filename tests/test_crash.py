"""Synthetic crash reports against small binaries. No real crash report is stored here."""

import base64
import contextlib
import io
import json
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

import hopper_crash as crash
import hopper_mcp as mcp
import hopper_review as review
import hopper_toolkit as h
import investigations as app
from tests.test_value_flow import BASE, NOP, RET, SITE, program

LOAD = 0
MAIN = 3
WORDS = [
    0xB9401808,  # read_node: ldr w8, [x0, #24]
    NOP,
    RET,
    0x94000000 | -3 & 0x3FFFFFF,  # main: bl read_node
    NOP,
    0xD63F0100,  # blr x8
    NOP,
    0xD4200020,  # brk #1
    RET,
]
UUID = "01010101-0101-0101-0101-010101010101"
RUN = 0x104000000
CACHE = 0x180000000
SECRET = "SECRET-do-not-store"
SYSTEM = {
    "AppKit": "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",
    "CoreFoundation": "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation",
    "libobjc.A.dylib": "/usr/lib/libobjc.A.dylib",
    "libsystem_kernel.dylib": "/usr/lib/system/libsystem_kernel.dylib",
}


def at(index):
    """The image offset of one word of the program."""
    return SITE - BASE + 4 * index


def image(name, index, path, build, arch="arm64e"):
    base = RUN if index == 0 else CACHE + index * 0x1000000
    row = {"source": "P", "arch": arch, "base": base, "size": 0x100000, "uuid": build, "path": path}
    return {**row, "name": name}


IMAGES = [
    image("Shop", 0, f"/Users/{SECRET}/Shop.app/Contents/MacOS/Shop", UUID, "arm64"),
    *(
        image(name, i, path, f"{i:08x}-0000-0000-0000-000000000000")
        for i, (name, path) in enumerate(SYSTEM.items(), 1)
    ),
    {"size": 0, "source": "A", "base": 0, "uuid": "00000000-0000-0000-0000-000000000000"},
]
NAMES = ["Shop", *SYSTEM, None]


def frame(name, offset, symbol=None, location=0, **extra):
    row = {"imageOffset": offset, "imageIndex": NAMES.index(name), **extra}
    return row if symbol is None else {**row, "symbol": symbol, "symbolLocation": location}


def crash_report(frames, **body):
    """The one-line header and the body, as macOS writes them, with private fields filled in."""
    header = {
        "app_name": "Shop",
        "timestamp": SECRET,
        "app_version": "1.2",
        "build_version": "45",
        "slice_uuid": UUID,
        "bug_type": "309",
        "os_version": "macOS 27.3 (26C62)",
        "incident_id": SECRET,
        "name": "Shop",
    }
    registers = [{"value": 0}, *({"value": i} for i in range(1, 29))]
    state = {
        "x": registers,
        "flavor": "ARM_THREAD_STATE64",
        **{k: {"value": 4096} for k in ("lr", "cpsr", "fp", "sp", "pc", "far")},
        "esr": {"value": 1, "description": "(Data Abort) byte read Translation fault"},
    }
    thread = {
        "triggered": True,
        "id": 77,
        "queue": "com.apple.main-thread",
        "threadState": state,
        "frames": frames,
    }
    values = {
        "uptime": 5,
        "version": 2,
        "userID": 501501,
        "modelCode": SECRET,
        "osVersion": {"train": "macOS 27.3", "build": "26C62", "releaseType": "User"},
        "captureTime": SECRET,
        "incident": SECRET,
        "pid": 987654,
        "cpuType": "ARM-64",
        "procName": "Shop",
        "procPath": IMAGES[0]["path"],
        "parentProc": SECRET,
        "parentPid": 987655,
        "responsibleProc": SECRET,
        "coalitionName": SECRET,
        "crashReporterKey": SECRET,
        "bootSessionUUID": SECRET,
        "codeSigningID": SECRET,
        "codeSigningTeamID": SECRET,
        "exception": {"rawCodes": [1, 24], "type": "EXC_BAD_ACCESS", "signal": "SIGSEGV"},
        "termination": {
            "code": 11,
            "namespace": "SIGNAL",
            "indicator": "Segmentation fault: 11",
            "byProc": SECRET,
            "byPid": 987656,
        },
        "faultingThread": 1,
        "threads": [{"id": 76, "frames": [frame("AppKit", 4, SECRET, 1)]}, thread],
        "usedImages": IMAGES,
        "sharedCache": {"base": CACHE, "size": 0x40000000, "uuid": SECRET},
        "bug_type": "309",
        **body,
    }
    return header, values


def data(report):
    header, body = report
    return (json.dumps(header) + "\n" + json.dumps(body, indent=2)).encode()


def bad_access(**body):
    code = base64.b64encode(struct.pack("<2I", *WORDS[:2])).decode()
    frames = [
        frame("Shop", at(LOAD), "read_node"),
        frame("Shop", at(MAIN + 1), "main", 4),
        frame("libsystem_kernel.dylib", 64, "start", 64),
    ]
    return crash_report(frames, **{"instructionByteStream": {"atPC": code}, **body})


def exception(symbols=True, **body):
    """The case that hides the cause: AppKit traps after it caught the exception."""
    rows = [
        ("CoreFoundation", 176, "__exceptionPreprocess + 176"),
        ("libobjc.A.dylib", 88, "objc_exception_throw + 88"),
        ("CoreFoundation", 0x4000, "+[NSConstantArray new] + 0"),
        ("Shop", at(MAIN + 1), "-[Cart total] + 4" if symbols else f"Shop + {at(MAIN + 1)}"),
        ("AppKit", 500, "-[NSApplication run] + 20"),
    ]
    text = "\n".join(
        f"{i}   {name:<35} {IMAGES[NAMES.index(name)]['base'] + offset:#018x} {symbol}"
        for i, (name, offset, symbol) in enumerate(rows)
    )
    frames = [
        frame("AppKit", 1000, "+[NSApplication _crashOnException:]", 268),
        frame("AppKit", 2000, "-[NSApplication run]", 900),
        frame("Shop", at(6), "main" if symbols else None, 12),
    ]
    trap = {"rawCodes": [1, 6674663776], "type": "EXC_BREAKPOINT", "signal": "SIGTRAP"}
    return crash_report(frames, **{"exception": trap, "asiBacktraces": [text], **body})


class Case(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.binary = self.folder / "Shop"
        self.binary.write_bytes(program(WORDS, (LOAD, MAIN)))
        self.root = self.folder / "Review"

    def explain(self, report):
        return crash.explain(data(report), self.binary)

    def texts(self, report, status):
        return [f["text"] for f in report["findings"] if f["status"] == status]


class Explanations(Case):
    def test_exception_leads_with_the_throwing_frames(self):
        r = self.explain(exception())
        self.assertEqual(r["build"], "same")
        self.assertEqual(r["recorded"]["exception_backtrace"]["from"], "asiBacktraces")
        self.assertIn("Exception thrown from", r["findings"][0]["text"])
        self.assertIn("-[Cart total] + 4 in Shop (exception frame 3)", r["findings"][1]["text"])
        # The title and the cited address name the throw, never the trap.
        self.assertEqual(r["summary"], "EXC_BREAKPOINT · thrown via -[Cart total] + 4")
        self.assertEqual(r["site"], hex(SITE + 4 * MAIN))
        self.assertEqual(r["bytes"], WORDS[MAIN].to_bytes(4, "little").hex())
        stop = self.texts(r, "inferred")
        self.assertEqual(len(stop), 1)
        self.assertIn("stopped on purpose in +[NSApplication _crashOnException:]", stop[0])
        self.assertIn("does not show the cause", stop[0])
        self.assertIn("does not include the name or reason", self.texts(r, "unknown")[0])
        self.assertIn("do not prove the cause", r["warnings"][-1])

    def test_exception_message(self):
        for text in (
            "*** Terminating app due to uncaught exception 'NSRangeException', reason: 'index 5'",
            "Crashing on exception: index 5 beyond bounds",
        ):
            r = self.explain(exception(asi={"CoreFoundation": [text]}))
            self.assertIn(f"Message from CoreFoundation: {text}", self.texts(r, "recorded"))
            self.assertEqual(self.texts(r, "unknown"), [])

    def test_name_after_a_call_that_never_returns(self):
        # +[NSConstantArray new] + 0 is the next function, not the one that threw.
        r = self.explain(exception())
        self.assertIn("the function before +[NSConstantArray new]", r["findings"][0]["text"])
        self.assertIn("belongs to the function before it", str(r["warnings"]))
        # A crashed thread that still holds the same frame names the real one.
        report = exception()
        name = "-[NSConstantArray objectAtIndexedSubscript:]"
        report[1]["threads"][1]["frames"].insert(1, frame("CoreFoundation", 0x4000, name, 532))
        self.assertIn(f"thrown from {name} + 532", self.explain(report)["findings"][0]["text"])

    def test_last_exception_backtrace_comes_first(self):
        rows = [
            frame("CoreFoundation", 176, "__exceptionPreprocess", 176),
            frame("libobjc.A.dylib", 88, "objc_exception_throw", 88),
            frame("Shop", at(6), "-[Cart add:]", 12),
        ]
        r = self.explain(exception(lastExceptionBacktrace=rows))
        self.assertEqual(r["recorded"]["exception_backtrace"]["from"], "lastExceptionBacktrace")
        self.assertEqual(r["site"], hex(SITE + 4 * 5))
        self.assertEqual(r["confirmed"][0]["instruction"], "blr x8")
        self.assertIn("thrown from -[Cart add:] + 12 in Shop", r["findings"][0]["text"])

    def test_backtrace_without_a_throw_is_not_an_exception(self):
        text = f"0   Shop   {RUN + at(6):#x} log_state + 4"
        r = self.explain(bad_access(asiBacktraces=[text]))
        self.assertEqual(r["summary"], "EXC_BAD_ACCESS · read_node + 0")
        self.assertNotIn("Exception thrown", str(r["findings"]))

    def test_bad_access(self):
        r = self.explain(bad_access())
        top, call = r["confirmed"]
        # Frame 0 holds the PC. Frame 1 holds a return address, so cite the call before it.
        self.assertEqual((top["address"], top["role"]), (hex(SITE), "pc"))
        self.assertEqual((call["address"], call["role"]), (hex(SITE + 4 * MAIN), "call"))
        self.assertEqual(call["instruction"], "bl " + hex(SITE))
        self.assertEqual(call["function"], hex(SITE + 4 * MAIN))
        self.assertIn("x0 = 0x0 plus 24 gives 0x18", self.texts(r, "inferred")[0])
        self.assertIn("may hold a null pointer", self.texts(r, "candidate")[0])
        self.assertNotIn("different", str(r["warnings"]))
        self.assertEqual([row["image"] for row in r["unchecked"]], ["libsystem_kernel.dylib"])
        self.assertIn("shared cache", r["unchecked"][0]["reason"])

    def test_registers_that_do_not_fit_are_not_explained(self):
        r = self.explain(bad_access(exception={"rawCodes": [1, 4096], "type": "EXC_BAD_ACCESS"}))
        self.assertEqual(self.texts(r, "inferred") + self.texts(r, "candidate"), [])
        self.assertIn("does not lead to the recorded address 0x1000", self.texts(r, "unknown")[0])

    def test_code_in_memory_differs(self):
        patched = base64.b64encode(bytes(8)).decode()
        r = self.explain(bad_access(instructionByteStream={"atPC": patched}))
        self.assertIn("The code in memory was different", str(r["warnings"]))

    def test_trap_and_jump(self):
        trap = {"rawCodes": [1, RUN + at(7)], "type": "EXC_BREAKPOINT", "signal": "SIGTRAP"}
        r = self.explain(crash_report([frame("Shop", at(7), "main", 16)], exception=trap))
        self.assertEqual(r["confirmed"][0]["instruction"], "brk #0x1")
        self.assertIn("does not say which check", self.texts(r, "candidate")[0])
        frames = [frame(None, 64), frame("Shop", at(6), "main", 12)]
        jump = {"rawCodes": [1, 64], "type": "EXC_BAD_ACCESS", "signal": "SIGSEGV"}
        r = self.explain(crash_report(frames, exception=jump))
        self.assertIn("tried to run code at 0x40", self.texts(r, "inferred")[0])
        self.assertEqual(r["confirmed"][0]["instruction"], "blr x8")
        self.assertNotIn("need their own binary", str(r["warnings"]))

    def test_exception_without_a_backtrace(self):
        r = self.explain(exception(asiBacktraces=None))
        self.assertIn("no exception backtrace", str(r["warnings"]))
        self.assertIn("does not include the name or reason", self.texts(r, "unknown")[0])
        self.assertIn("The stop was reached from main + 12", r["findings"][0]["text"])
        self.assertNotIn("Exception thrown", str(r["findings"]))

    def test_other_images_need_their_own_binary(self):
        rows = deepcopy(IMAGES)
        rows[4].update(name="Cart", path="/Applications/Shop.app/Frameworks/Cart", base=0x105000000)
        frames = [frame("Shop", at(LOAD), "read_node"), {**frame("Shop", 64, "add", 8), "imageIndex": 4}]
        r = self.explain(crash_report(frames, usedImages=rows))
        self.assertIn("Frames in Cart need their own binary", str(r["warnings"]))
        self.assertEqual(r["unchecked"][0]["reason"], "Not in the selected binary.")

    def test_long_summary_says_it_was_cut(self):
        r = self.explain(bad_access(asi={"Shop": [f"note {i}" for i in range(16)]}))
        findings, limitations = mcp.summarize(r, mcp.steps(r))
        self.assertEqual((len(r["findings"]) > 20, len(findings)), (True, 20))
        self.assertIn("Summary truncated", limitations[-1])

    def test_abort_points_to_the_caller(self):
        frames = [
            frame("libsystem_kernel.dylib", 8, "__pthread_kill", 8),
            frame("libsystem_kernel.dylib", 900, "abort", 148),
            frame("Shop", at(6), "check", 12),
        ]
        stop = {"rawCodes": [0, 0], "type": "EXC_CRASH", "signal": "SIGABRT"}
        r = self.explain(crash_report(frames, exception=stop))
        self.assertIn("The stop was reached from check + 12 in Shop", r["findings"][0]["text"])
        self.assertIn("stopped on purpose in __pthread_kill", self.texts(r, "inferred")[0])
        # A function in the app may use the same name. It is not the system's abort.
        r = self.explain(crash_report([frame("Shop", at(LOAD), "abort", 4)], exception=stop))
        self.assertEqual(self.texts(r, "inferred"), [])

    def test_exact_addresses(self):
        frames = [
            frame("Shop", at(LOAD), "inlined", 0, inline=True, sourceFile="/a/b/Cart.c", sourceLine=9),
            frame("Shop", at(LOAD), "read_node"),
            frame("Shop", at(MAIN + 1), "handler", 4),
            frame("libsystem_kernel.dylib", 56, "_sigtramp", 56),
            frame("Shop", at(5), "main", 8),
        ]
        r = self.explain(crash_report(frames))
        self.assertEqual([f["exact"] for f in r["recorded"]["frames"]], [True, True, False, False, True])
        self.assertEqual(r["recorded"]["frames"][0]["file"], "Cart.c:9")
        roles = [(row["address"], row["role"], len(row["frames"])) for row in r["confirmed"]]
        self.assertEqual(
            roles,
            [(hex(SITE), "pc", 2), (hex(SITE + 12), "call", 1), (hex(SITE + 20), "pc", 1)],
        )

    def test_signal_handler_that_aborts(self):
        # The handler only stops the process. The interrupted load is where it went wrong.
        frames = [
            frame("libsystem_kernel.dylib", 8, "__pthread_kill", 8),
            frame("Shop", at(6), "on_signal", 12),
            frame("libsystem_kernel.dylib", 56, "_sigtramp", 56),
            frame("Shop", at(LOAD), "read_node"),
            frame("Shop", at(MAIN + 1), "main", 4),
        ]
        r = self.explain(crash_report(frames))
        self.assertEqual(r["summary"], "EXC_BAD_ACCESS · read_node + 0")
        self.assertEqual((r["site"], r["confirmed"][0]["role"]), (hex(SITE), "pc"))
        self.assertIn("A signal handler interrupted read_node + 0", r["findings"][0]["text"])
        # The registers belong to the top frame, not to the interrupted one.
        self.assertNotIn("x0 = ", str(r["findings"]))
        self.assertEqual(crash.check(self.binary, r)["status"], "verified")

    def test_missing_symbols(self):
        r = self.explain(exception(symbols=False))
        text = f"Shop + {at(MAIN + 1):#x}, which has no symbol (exception frame 3)"
        self.assertIn(text, r["findings"][1]["text"])
        self.assertIsNone(r["recorded"]["exception_backtrace"]["frames"][3]["symbol"])
        # The binary still names the function by its start.
        self.assertEqual(r["confirmed"][0]["function"], hex(SITE + 4 * MAIN))
        self.assertEqual(r["confirmed"][0]["address"], hex(SITE + 4 * MAIN))

    def test_offset_outside_code(self):
        for offset in (0, 8, at(MAIN) + 2, 1 << 40):
            with self.subTest(offset=offset):
                r = self.explain(crash_report([frame("Shop", offset, "main", 1)]))
                self.assertEqual(r["confirmed"], [])
                self.assertIn("No instruction at this offset", r["unchecked"][0]["reason"])

    def test_not_a_call(self):
        r = self.explain(crash_report([*bad_access()[1]["threads"][1]["frames"][:1], frame("Shop", at(2), "main", 8)]))
        self.assertEqual(r["confirmed"][1]["role"], "not a call")
        self.assertIn("not a call. That frame may be wrong", str(r["warnings"]))


class Builds(Case):
    def other_build(self):
        report = bad_access()
        report[1]["usedImages"] = deepcopy(IMAGES)
        report[1]["usedImages"][0]["uuid"] = "02" * 16
        return report

    def test_different_build(self):
        r = self.explain(self.other_build())
        self.assertEqual((r["build"], r["site"], r["bytes"]), ("different", None, None))
        self.assertTrue(r["summary"].startswith("Different build"))
        self.assertIn("No addresses were mapped", r["warnings"][0])
        self.assertIn(UUID, r["warnings"][0])
        self.assertEqual(r["confirmed"], [])
        self.assertEqual(list(review.evidence(r)), [])
        self.assertNotIn(hex(SITE), json.dumps(r))
        # What macOS recorded stays readable.
        self.assertIn("read_node + 0", self.texts(r, "recorded")[0])

    def test_architecture_must_match_too(self):
        report = bad_access()
        report[1]["usedImages"] = deepcopy(IMAGES)
        report[1]["usedImages"][0]["arch"] = "arm64e"
        self.assertEqual(self.explain(report)["build"], "different")

    def test_names_never_match(self):
        self.binary = self.binary.rename(self.folder / "Renamed copy")
        self.assertEqual(self.explain(bad_access())["build"], "same")

    def test_different_build_in_a_workspace(self):
        path = self.folder / "Shop.ips"
        path.write_bytes(data(self.other_build()))
        mcp.initialize(self.root, [self.binary])
        request = {"workspace": self.root, "binary": self.binary}
        shown = app.execute({**request, "operation": "crash", "paths": [path]})
        row = shown["reports"][0]
        self.assertEqual((row["site"], row["count"], row["kind"]), ("", 0, "crash"))
        request["report"] = rid = row["id"]
        self.assertEqual(app.execute({**request, "operation": "detail"})["steps"], [])
        self.assertEqual(app.execute({**request, "operation": "verify"})["status"], "different build")
        live = mcp.Session(self.root, [self.binary])
        reply = live.inspect(rid, detail="evidence")
        self.assertEqual((reply["site"], reply["steps"], reply["crash_build"]), (None, [], "different"))
        self.assertEqual(live.verify(rid)["status"], "different build")
        with self.assertRaisesRegex(ValueError, "no address"):
            live.analyze("call")
        self.assertIn("no address", (self.root / "index.html").read_text())
        review.graph(live.load(rid)[1], "graphml")
        saved = review.verify(self.binary, [self.root / "reports"])
        self.assertEqual(saved[0]["status"], "different build")

    def test_unlinked_or_missing_slice(self):
        self.binary.write_bytes(b"not a binary at all, only text" * 4)
        with self.assertRaises(ValueError):
            self.explain(bad_access())


class RoundTrip(Case):
    def setUp(self):
        super().setUp()
        mcp.initialize(self.root, [self.binary])
        self.file = self.folder / "Shop.ips"
        self.file.write_bytes(data(exception()))

    def call(self, op, **kwargs):
        return app.execute({"operation": op, "workspace": str(self.root), **kwargs})

    def test_import_summary_verify(self):
        json_file = self.folder / "crash.json"
        h.write_json(json_file, crash.explain(self.file.read_bytes(), self.binary))
        self.call("import", paths=[str(json_file)])
        shown = self.call("crash", paths=[str(self.file)], binary=str(self.binary))
        # The same crash report gives the same saved report.
        self.assertEqual(len(shown["reports"]), 1)
        row = shown["reports"][0]
        self.assertEqual((row["kind"], row["site"]), ("crash", hex(SITE + 4 * MAIN)))
        self.assertIn("-[Cart total]", row["headline"])
        rid = row["id"]
        detail = self.call("detail", report=rid)
        self.assertEqual(detail["findings"][0]["status"], "recorded")
        self.assertEqual(detail["findings"][0]["refs"], [])
        confirmed = [f for f in detail["findings"] if f["status"] == "confirmed"]
        self.assertEqual(confirmed[0]["refs"], [1])
        # Every step has bytes. Facts recorded by macOS travel separately.
        for step in detail["steps"]:
            self.assertRegex(step["bytes"], r"^0x[0-9a-f]{8}$")
        self.assertEqual(detail["crash"]["exception"], "EXC_BREAKPOINT")
        checked = self.call("verify", report=rid, binary=str(self.binary))
        self.assertEqual(checked["status"], "verified")
        self.assertIn("were not checked", checked["message"])
        self.assertEqual(review.verify(self.binary, [json_file])[0]["status"], "verified")
        self.assertEqual(review.search([json_file], kind="crash", address=SITE + 4 * MAIN)[0]["kind"], "crash")
        self.call("export")
        page = (self.root / "index.html").read_text()
        self.assertIn("recorded: Exception thrown from", page)
        self.assertIn("confirmed: ", review.page([json_file]))

    def test_assistant(self):
        rid = self.call("crash", paths=[self.file], binary=self.binary)["selected"]
        saved = mcp.Session(self.root, [])
        reply = saved.inspect(detail="evidence")
        self.assertEqual((reply["report_id"], reply["crash_build"]), (rid, "same"))
        original = mcp.cited_steps(saved.ws.load(rid))
        for step in reply["steps"]:
            source = original[step["ref"] - 1]
            self.assertEqual(step["evidence_id"], source["evidence_id"])
            self.assertEqual(saved.evidence(evidence_id=step["evidence_id"])["citation"], step)
        self.assertEqual(
            {f["status"] for f in reply["findings"]}, {"recorded", "confirmed", "inferred", "unknown"}
        )
        self.assertEqual(saved.search("cart total")["total"], 1)
        # The cited call can be explained in the same binary.
        live = mcp.Session(self.root, [self.binary])
        self.assertEqual(live.verify()["status"], "verified")
        self.assertEqual(live.analyze("function")["site"], hex(SITE + 4 * MAIN))

    def test_pasted_text(self):
        header, body = exception()
        line = "-" * 11
        text = (
            f"{line}\nTranslated Report (Full Report Below)\n{line}\n\nProcess: Shop [1]\n\n"
            f"{line}\nFull Report\n{line}\n\n{json.dumps(header)}\n{json.dumps(body, indent=2)}\n\n"
            f"Model: {SECRET}, 24 GB\n"
        )
        shown = self.call("crash", text=text, binary=self.binary)
        report = mcp.Workspace(self.root).load(shown["selected"])
        self.assertNotIn(SECRET, json.dumps(report))
        plain = crash.explain(self.file.read_bytes(), self.binary)
        self.assertEqual({**report, "source": None}, {**plain, "source": None})
        with self.assertRaisesRegex(ValueError, "Full Report section"):
            self.call("crash", text=text.partition("Full Report\n")[0], binary=self.binary)

    def test_changed_binary_or_report(self):
        rid = self.call("crash", paths=[self.file], binary=self.binary)["selected"]
        report = mcp.Workspace(self.root).load(rid)
        report["confirmed"][0]["bytes"] = "00000000"
        self.assertEqual(crash.check(self.binary, report)["status"], "changed")
        with self.assertRaisesRegex(ValueError, "changed"):
            crash.verify(self.binary, report)
        self.binary.write_bytes(program([*WORDS[:-1], NOP], (LOAD, MAIN)))
        checked = self.call("verify", report=rid, binary=self.binary)
        self.assertEqual(checked["status"], "stale")

    def test_unregistered_binary(self):
        other = self.folder / "Other"
        other.write_bytes(program([RET]))
        with self.assertRaisesRegex(ValueError, "Image mismatch.*new investigation"):
            self.call("crash", paths=[self.file], binary=other)
        self.assertEqual(self.call("open")["reports"], [])

    def test_new_investigation(self):
        root = self.folder / "New"
        request = {"operation": "crash", "workspace": str(root), "binary": self.binary, "create": True}
        bad = self.folder / "bad.ips"
        bad.write_text("not a crash report")
        # An unreadable report must not leave an empty investigation behind.
        with self.assertRaises(ValueError):
            app.execute({**request, "paths": [bad]})
        self.assertFalse(root.exists())
        shown = app.execute({**request, "paths": [self.file]})
        self.assertEqual((shown["imageCount"], len(shown["reports"])), (1, 1))
        # An existing folder is never reused.
        with self.assertRaises(OSError):
            app.execute({**request, "paths": [self.file]})

    def view(self, report, **kwargs):
        self.file.write_bytes(data(report))
        rid = self.call("crash", paths=[self.file], binary=self.binary)["selected"]
        return self.call("detail", report=rid)["crash"]

    def test_app_view_of_an_exception(self):
        text = "*** Terminating app due to uncaught exception 'NSRangeException'"
        shown = self.view(exception(asi={"CoreFoundation": [text]}))
        self.assertTrue(shown["matched"])
        self.assertEqual(shown["stopped"], "+[NSApplication _crashOnException:]")
        self.assertEqual(shown["messages"], [{"image": "CoreFoundation", "text": text}])
        self.assertEqual((shown["release"], shown["system"]), ("1.2 (45)", "macOS 27.3 (26C62)"))
        self.assertEqual([b["name"] for b in shown["backtraces"]], ["exception", "thread"])
        frames = shown["backtraces"][0]["frames"]
        self.assertEqual([f["index"] for f in frames if f["threw"]], [2])
        self.assertEqual([f["index"] for f in frames if f["lead"]], [3])
        # Every frame is either confirmed with an address or says why it is not.
        for backtrace in shown["backtraces"]:
            for row in backtrace["frames"]:
                self.assertNotEqual("address" in row, "reason" in row)
        self.assertEqual((frames[3]["address"], frames[3]["role"]), (hex(SITE + 4 * MAIN), "call"))
        self.assertIn("the function before", frames[2]["label"])
        self.assertFalse(any(f["lead"] or f["threw"] for f in shown["backtraces"][1]["frames"]))
        self.assertNotIn(SECRET, json.dumps(shown))

    def test_app_view_of_a_bad_access(self):
        fault = "KERN_INVALID_ADDRESS at 0x0000000000000018"
        trap = {"type": "EXC_BAD_ACCESS", "signal": "SIGSEGV", "subtype": fault, "rawCodes": [1, 24]}
        shown = self.view(bad_access(exception=trap))
        self.assertIsNone(shown["stopped"])
        self.assertEqual((shown["signal"], shown["subtype"]), ("SIGSEGV", fault))
        self.assertEqual([b["name"] for b in shown["backtraces"]], ["thread"])
        first = shown["backtraces"][0]["frames"][0]
        self.assertEqual((first["lead"], first["threw"], first["role"]), (True, False, "pc"))
        self.assertEqual(shown["registers"][0], {"name": "x0", "value": "0x0", "note": None})

    def test_app_view_of_a_signal_handler(self):
        frames = [
            frame("libsystem_kernel.dylib", 8, "__pthread_kill", 8),
            frame("Shop", at(6), "on_signal", 12),
            frame("libsystem_kernel.dylib", 56, "_sigtramp", 56),
            frame("Shop", at(LOAD), "read_node"),
        ]
        shown = self.view(crash_report(frames))["backtraces"][0]["frames"]
        self.assertEqual([f["index"] for f in shown if f["lead"]], [3])
        self.assertEqual([f["index"] for f in shown if f["interrupted"]], [3])

    def test_app_view_of_a_different_build(self):
        shown = self.view(Builds.other_build(self))
        self.assertFalse(shown["matched"])
        self.assertEqual(shown["ran"]["uuid"], "02020202-0202-0202-0202-020202020202")
        self.assertFalse(any("address" in f for b in shown["backtraces"] for f in b["frames"]))

    def test_compare(self):
        first = self.call("crash", paths=[self.file], binary=self.binary)["selected"]
        self.file.write_bytes(data(bad_access()))
        second = self.call("crash", paths=[self.file], binary=self.binary)["selected"]
        delta = self.call("compare", report=first, other=second)
        self.assertTrue(delta["changed"])
        titles = [row["title"] for row in delta["removed"]]
        self.assertIn("Exception EXC_BREAKPOINT", titles)
        self.assertIn("Frame -[Cart total]", titles)
        with self.assertRaises(ValueError):
            review.compare(mcp.Workspace(self.root).load(first), {"tool": "hopper_object.py"})

    def test_command_line(self):
        output = self.folder / "out.json"
        shown = io.StringIO()
        args = ["hopper_crash.py", str(self.file), str(self.binary), "--out-json", str(output)]
        with patch.object(sys, "argv", args), contextlib.redirect_stdout(shown):
            crash.main()
        self.assertIn("Explain This Crash  EXC_BREAKPOINT", shown.getvalue())
        self.assertEqual(review.read(output)["kind"], "crash")
        run = subprocess.run(
            [sys.executable, "-B", crash.__file__, "-", str(self.binary)],
            input=self.file.read_bytes(),
            capture_output=True,
            check=True,
        )
        self.assertEqual(run.stdout.decode(), shown.getvalue())
        args[-1] = str(self.binary)
        with patch.object(sys, "argv", args), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                crash.main()
        self.assertEqual(self.binary.read_bytes(), program(WORDS, (LOAD, MAIN)))


class Untrusted(Case):
    def test_private_fields_are_left_out(self):
        for report in (exception(), bad_access()):
            text = json.dumps(self.explain(report))
            self.assertNotIn(SECRET, text)
            for value in ("501501", "987654", "987655", "987656", "/Users", "/System"):
                self.assertNotIn(value, text)

    def test_paths_in_retained_text(self):
        path = "/Users/PRIVATE_MARKER/Build/Widget"
        header, body = bad_access(asi={"Shop": [path]})
        thread = body["threads"][body["faultingThread"]]
        thread.update(name=path, queue="worker " + path)
        thread["frames"][0]["symbol"] = "run " + path
        thread["threadState"]["x"][0].update(symbol=path, description=path)
        header["incident_id"] = "PRIVATE_INCIDENT"
        text = json.dumps(self.explain((header, body)), ensure_ascii=False)
        self.assertNotIn("PRIVATE_MARKER", text)
        self.assertNotIn("PRIVATE_INCIDENT", text)
        self.assertIn("…/Widget", text)
        self.assertEqual(crash.words("-[Widget render:]"), "-[Widget render:]")

    def test_paths_in_messages(self):
        for text, shown in (
            ("open /Users/ann/My Files/a.txt failed", "open …/a.txt failed"),
            ("no file at '/Users/ann/a.txt'", "no file at '…/a.txt'"),
            ("home is /Users/ann", "home is …"),
            ("home is /Users/ann.", "home is …"),
            ("disk /Volumes/Ann Backup", "disk …"),
            ("see file:///Users/ann/a.txt", "see file://…/a.txt"),
            ("~/Library/Mail/x", "…/x"),
            ("Library not loaded: @rpath/a.dylib\nfrom: /Users/ann/b", "Library not loaded: @rpath/a.dylib from: …/b"),
            ("ratio 1/2 and a/b", "ratio 1/2 and a/b"),
        ):
            with self.subTest(text=text):
                self.assertEqual(crash.message(text), shown)
        r = self.explain(bad_access(asi={"dyld": ["missing /Users/ann/Library/x"]}))
        self.assertNotIn("ann", json.dumps(r["recorded"]["messages"]))

    def test_hidden_characters(self):
        report = bad_access(asi={"Shop\u202e": ["a\u202eb\x1b[31m\ud800c\u0000d"]})
        header, body = report
        raw = (json.dumps(header) + "\n" + json.dumps(body)).encode()
        row = crash.explain(raw, self.binary)["recorded"]["messages"][0]
        self.assertEqual(row, {"image": "Shop", "text": "a b [31m c d"})

    def test_wrong_files(self):
        header, body = bad_access()
        for raw in (
            b"",
            b"\xff\xfe",
            b"plain text",
            b"{}",
            b"{}\n[]",
            b"[]\n{}",
            json.dumps(header).encode(),
            data(({**header, "bug_type": "298"}, body)),
            data((header, {**body, "bug_type": "115"})),
            data((header, {**body, "threads": []})),
            data((header, {**body, "faultingThread": 0})),
            data((header, {**body, "faultingThread": 9})),
            data(bad_access())[:-40],
            b'{"bug_type":"309"}\n' + b"[" * 200000,
            b'{"bug_type":"309"}\n{"pid":' + b"9" * 5000 + b"}",
        ):
            with self.subTest(raw=raw[:40]), self.assertRaises(ValueError):
                crash.explain(raw, self.binary)

    def test_limits(self):
        row = frame("Shop", at(LOAD))
        for name, value in (
            ("threads", [{}] * (crash.MAX_THREADS + 1)),
            ("usedImages", [IMAGES[0]] * (crash.MAX_IMAGES + 1)),
            ("lastExceptionBacktrace", [row] * (crash.MAX_FRAMES + 1)),
            ("asi", {"Shop": ["text"] * (crash.MAX_MESSAGES + 1)}),
            ("asiBacktraces", ["text"] * (crash.MAX_MESSAGES + 1)),
        ):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.explain(bad_access(**{name: value}))
        with self.assertRaisesRegex(ValueError, "frames"):
            self.explain(crash_report([row] * (crash.MAX_FRAMES + 1)))
        with self.assertRaisesRegex(ValueError, "8 MiB"):
            crash.explain(b" " * (crash.MAX_BYTES + 1), self.binary)
        # The largest accepted backtrace still fits a workspace and stays readable.
        r = self.explain(crash_report([frame("Shop", at(6), "main", 12)] * crash.MAX_FRAMES))
        mcp.initialize(self.root, [self.binary]).share(r)
        self.assertEqual(len(r["confirmed"]), 2)

    def test_unreadable_backtrace_text(self):
        # The long line would take minutes if matching backtracked over the spaces.
        for text in ("0 Shop somewhere", "0 0x10 main + 4", "0 Shop 0x10 + 4", "0" + " " * 500000 + "x"):
            r = self.explain(bad_access(asiBacktraces=[text]))
            self.assertIsNone(r["recorded"]["exception_backtrace"])
            self.assertIn("Unreadable backtrace text", str(r["warnings"]))
        text = f"0   My Shop Helper   {RUN + at(6):#x} std::run(int, char const*) + 4"
        rows = self.explain(bad_access(asiBacktraces=[text]))["recorded"]["exception_backtrace"]
        self.assertEqual(rows["frames"][0]["symbol"], "std::run(int, char const*)")

    def test_every_field(self):
        """Replace each value in turn. The result is an explanation or a ValueError."""

        def places(node, path=()):
            items = node.items() if isinstance(node, dict) else enumerate(node)
            for key, value in items:
                yield (*path, key)
                if isinstance(value, (dict, list)):
                    yield from places(value, (*path, key))

        values = [None, True, -1, 1 << 70, 1.5, "", "0x1", [], {}, [None], {"a": 1}, ["\ud800"]]
        accepted = 0
        rows = [frame("CoreFoundation", 176, "objc_exception_throw", 1), frame("Shop", at(6))]
        for report in (exception(), bad_access(lastExceptionBacktrace=rows)):
            for path in places(report):
                for value in values:
                    changed = deepcopy(report)
                    node = changed
                    for key in path[:-1]:
                        node = node[key]
                    try:
                        node[path[-1]] = value
                    except TypeError:
                        continue  # The header and body themselves are a fixed pair.
                    with self.subTest(path=path, value=value):
                        try:
                            r = self.explain(changed)
                        except ValueError:
                            continue
                        accepted += 1
                        self.assertEqual(json.loads(json.dumps(r)), r)
                        self.assertNotIn(SECRET, json.dumps(r))
        self.assertGreater(accepted, 500)


@unittest.skipUnless(
    sys.platform == "darwin" and Path("/usr/bin/xcrun").exists(),
    "Requires macOS with Apple command line tools",
)
class Compiled(Case):
    def test_local_program(self):
        source = Path(__file__).parent / "fixtures" / "Crash.c"
        for arch in ("arm64", "arm64e"):
            subprocess.run(
                ["/usr/bin/xcrun", "clang", "-arch", arch, "-O1", source, "-o", self.binary],
                check=True,
            )
            listing = subprocess.check_output(["/usr/bin/xcrun", "nm", "-n", self.binary], text=True)
            symbols = {n: int(a, 16) for a, n in re.findall(r"([0-9a-f]+) T _(\w+)", listing)}
            code = subprocess.check_output(["/usr/bin/xcrun", "otool", "-tv", self.binary], text=True)
            call = re.search(r"(?m)^([0-9a-f]+)\s+bl\s+(?:_read_node|0x0*%x)\b" % symbols["read_node"], code)
            site = int(call[1], 16)
            chosen = h.select_image(self.binary, arch)[0]
            base = int(chosen["preferred_base"], 16)
            frames = [
                frame("Shop", symbols["read_node"] - base, "read_node"),
                frame("Shop", site + 4 - base, "main", site + 4 - symbols["main"]),
            ]
            images = [{**IMAGES[0], "uuid": chosen["uuid"].lower(), "arch": arch}, *IMAGES[1:]]
            report = crash_report(frames, usedImages=images)
            root = self.folder / arch
            mcp.initialize(root, [self.binary])
            path = self.folder / "local.ips"
            path.write_bytes(data(report))
            request = {"workspace": root, "binary": self.binary}
            rid = app.execute({**request, "operation": "crash", "paths": [path]})["selected"]
            detail = app.execute({**request, "operation": "detail", "report": rid})
            self.assertEqual(
                [s["address"] for s in detail["steps"]], [hex(symbols["read_node"]), hex(site)]
            )
            self.assertIn("ldr 4 bytes per register at [x0, +24]", str(detail["findings"]))
            self.assertIn("x0 = 0x0 plus 24 gives 0x18", str(detail["findings"]))
            checked = app.execute({**request, "operation": "verify", "report": rid})
            self.assertEqual(checked["status"], "verified", checked)


if __name__ == "__main__":
    unittest.main()
