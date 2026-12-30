"""Check deadlines, cancellations, read isolation and lost replies."""

import asyncio
import importlib.util
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import _workspace
import hopper_mcp as mcp
import investigations as bridge
from src.hopper_core.operations import (
    DeadlineExceeded,
    Interrupted,
    RequestBudget,
    checkpoint,
    operation_scope,
)
from tests.phase0.test_baseline import STATE, read


class Lifetimes(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "case"
        self.ws = mcp.initialize(self.root, [STATE])
        self.first = self.ws.share(read("decision"))
        self.second = self.ws.share(read("plain"))

    def envelope(self, operation, **fields):
        return {
            "version": 1,
            "id": "1" * 32,
            "deadline_ms": int(time.time() * 1000) + 10000,
            "request": {"operation": operation, "workspace": str(self.root), **fields},
        }

    def test_negotiation_and_lost_reply(self):
        hello = self.envelope("hello")
        self.assertEqual(bridge.dispatch(hello)["result"]["versions"], [1])
        self.assertEqual(bridge.dispatch({**hello, "version": 2})["code"], "unsupported_protocol")
        with self.assertRaises(DeadlineExceeded):
            bridge.dispatch({**hello, "deadline_ms": 0})
        request = self.envelope("select", report=self.first)
        bridge.dispatch(request)
        committed = self.ws.generation
        self.ws.select(self.second)
        outcome = bridge.dispatch(
            {**self.envelope("outcome", previous=request["id"]), "id": "2" * 32}
        )
        self.assertEqual(outcome["result"], {"status": "committed", "generation": committed})
        self.assertEqual(bridge.dispatch(request)["code"], "invalid_request")
        self.assertEqual(self.ws.selected(), self.second)

    def test_checkpoints_either_side_of_publication(self):
        original = _workspace.durable_write
        for stage in ("generations", "manifest.json"):
            budget = RequestBudget(10)

            def stop(path, data, stage=stage, budget=budget):
                original(path, data)
                if stage in (path.parent.name, path.name):
                    budget.cancelled = True

            with operation_scope(budget), patch.object(_workspace, "durable_write", stop):
                if stage == "generations":
                    with self.assertRaises(Interrupted):
                        self.ws.share(read("call"))
                    self.assertIsNone(budget.committed)
                else:
                    self.ws.select(self.first)
                    checkpoint()
                    self.assertIsNotNone(budget.committed)
            self.assertEqual(self.ws.selected(), self.first if budget.committed else self.second)

    @unittest.skipUnless(importlib.util.find_spec("mcp"), "MCP SDK")
    def test_queue_and_active_cancellation(self):
        from mcp import Client

        session = mcp.Session(self.root, [STATE])
        entered = threading.Event()
        stopped = threading.Event()

        def slow(*args):
            entered.set()
            try:
                while not stopped.wait(0.01):
                    checkpoint()
            finally:
                stopped.set()

        async def run():
            async with Client(mcp.build_server(session, timeout=3, queue_limit=2)) as client:
                active = asyncio.create_task(client.call_tool("hrt_verify"))
                self.assertTrue(await asyncio.to_thread(entered.wait, 2))
                queued = asyncio.create_task(client.call_tool("hrt_search"))
                await asyncio.sleep(0.1)
                rejected = await client.call_tool("hrt_get_context")
                self.assertTrue(rejected.is_error)
                for task in (queued, active):
                    task.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await task
                    await asyncio.sleep(0.05)
                self.assertTrue(await asyncio.to_thread(stopped.wait, 2))
                result = await client.call_tool("hrt_get_context")
                self.assertEqual(result.structured_content["report_id"], self.second)

        with patch.object(session, "verify", slow), patch.object(session, "search") as search:
            try:
                asyncio.run(run())
            finally:
                stopped.set()
            search.assert_not_called()

    @unittest.skipUnless(importlib.util.find_spec("mcp"), "MCP SDK")
    def test_deadline_releases_queue(self):
        from mcp import Client

        session = mcp.Session(self.root, [STATE])

        async def run():
            async with Client(mcp.build_server(session, timeout=0.25)) as client:
                expired = await client.call_tool("hrt_verify")
                self.assertTrue(expired.is_error)
                reply = await client.call_tool("hrt_get_context")
                self.assertFalse(reply.is_error)

        with patch.object(session, "verify", side_effect=lambda *_: time.sleep(0.8)):
            asyncio.run(run())
