import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.hopper_core.live_cache import LiveCache
from tests.phase0.test_baseline import STATE, mcp, read


class SessionReuse(unittest.TestCase):
    def test_capacity_and_ownership(self):
        cache = LiveCache(21)
        for k in ("a", "b", "a"):
            cache.put(k, k, b'{"i":1}')
        cache.put("c", "c", b'{"i":1}')
        cache.read("b")["i"] = 9
        self.assertEqual(cache.read("b"), {"i": 1})
        cache.put("d", "d", b'{"i":1}')
        self.assertEqual((cache.peak, cache.evictions), (21, 1))
        self.assertIsNone(cache.lookup("a"))
        cache.put("d", "d", b" " * 22)
        self.assertNotIn("d", cache)
        cache = LiveCache()
        for i in range(17):
            cache.put(str(i), str(i), b"{}")
        self.assertEqual((cache.size, cache.evictions), (32, 1))

    @unittest.skipUnless(shutil.which("xcrun"), "Apple tools required")
    def test_freshness(self):
        with tempfile.TemporaryDirectory() as folder:
            binary = Path(folder) / "State"
            shutil.copyfile(STATE, binary)
            ws = mcp.initialize(Path(folder) / "ws", [binary])
            session = mcp.Session(ws.root, [binary], grants={"strings"})
            key = read("decision")["image"]["sha256"]

            def analyze():
                return session.analyze("decision", "0x1000014cc", key, detail="full")

            cold = analyze()
            self.assertEqual(analyze(), cold)
            self.assertEqual(session.cache.hits, 1)
            with patch.object(
                mcp.review, "verify_record", wraps=mcp.review.verify_record
            ) as verify:
                session.verify(cold["report_id"])
                verify.assert_called_once()
            session.grants = frozenset()
            self.assertNotIn("--rush", str(analyze()))
            ws.share(read("plain"))
            analyze()
            with patch.object(mcp.h.AnalysisBudget, "sites", 100):
                analyze()
            self.assertEqual(session.cache.misses, 4)
            data = bytearray(binary.read_bytes())
            image, _ = mcp.h.select_image(binary, "arm64e")
            data[image["slice_offset"] + 0x14CC] ^= 1
            binary.write_bytes(data)
            with self.assertRaisesRegex(ValueError, "Stale"):
                analyze()
