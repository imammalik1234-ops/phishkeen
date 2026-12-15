"""Live authority, issuance, expiration and private operator protocol regressions."""
import asyncio
from pathlib import Path
import socket
import stat
import struct
import tempfile
import time
import unittest
from unittest.mock import patch

from phishkeen_app.operator import Operator, request
from phishkeen_app.security import PairingError, Sessions
from phishkeen_contracts.validation import identifier


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="pk-auth-",dir="/tmp")))
        self.sessions = Sessions(self.root)

    def rejection(self, reason, callback):
        with self.assertRaises(PairingError) as caught: callback()
        self.assertEqual(caught.exception.reason,reason)

    def test_startup_has_no_credential_file_and_explicit_issuance_is_idempotent(self):
        self.assertEqual(self.sessions.pairing_status()["state"],"unissued")
        first=self.sessions.issue_code();deadline=self.sessions.code_deadline
        second=self.sessions.issue_code()
        self.assertTrue(first["code"]==second["code"])
        self.assertFalse(second["issued"])
        self.assertEqual(self.sessions.code_deadline,deadline)
        self.assertFalse(self.sessions.path.exists())
        self.assertNotIn("code",self.sessions.pairing_status())

    def test_expired_code_is_classified_and_renewed_without_restart(self):
        with patch("phishkeen_app.security.time.monotonic",return_value=1000): code=self.sessions.issue_code()["code"]
        with patch("phishkeen_app.security.time.monotonic",return_value=1550): cookie,token=self.sessions.bootstrap()
        with patch("phishkeen_app.security.time.monotonic",return_value=1601):
            self.rejection("CODE_EXPIRED",lambda:self.sessions.pair(cookie,token,code))
            fresh=self.sessions.issue_code()
            self.assertTrue(fresh["code"]!=code and fresh["issued"])
            self.assertEqual(fresh["expires_in_seconds"],600)
            self.sessions.pair(cookie,token,fresh["code"])

    def test_near_expiration_retrieval_renews_but_does_not_reset_throttling(self):
        with patch("phishkeen_app.security.time.monotonic",return_value=1000): first=self.sessions.issue_code()
        with patch("phishkeen_app.security.time.monotonic",return_value=1481):
            next_code=self.sessions.issue_code()
            self.assertTrue(first["code"]!=next_code["code"] and next_code["issued"])
            cookie,token=self.sessions.bootstrap()
            self.rejection("CODE_MISMATCH",lambda:self.sessions.pair(cookie,token,first["code"]))
            for _ in range(4): self.rejection("CODE_MISMATCH",lambda:self.sessions.pair(cookie,token,"wrong"))
            self.rejection("RATE_LIMITED",self.sessions.issue_code)
            self.rejection("RATE_LIMITED",lambda:self.sessions.pair(cookie,token,next_code["code"]))
        with patch("phishkeen_app.security.time.monotonic",return_value=1542):
            self.assertTrue(self.sessions.issue_code()["code"]==next_code["code"])
            self.sessions.pair(cookie,token,next_code["code"])

    def test_consumption_allows_new_operator_code_without_revoking_existing_session(self):
        first=self.sessions.issue_code()["code"]
        cookie,token=self.sessions.bootstrap()
        session=self.sessions.pair(cookie,token,first)
        cookie,token=self.sessions.bootstrap()
        self.rejection("CODE_CONSUMED",lambda:self.sessions.pair(cookie,token,first))
        new=self.sessions.issue_code()["code"]
        self.assertTrue(first!=new)
        self.sessions.pair(cookie,token,new)
        self.sessions.session(session)

    def test_capacity_failure_does_not_consume_code_or_nonce(self):
        code=self.sessions.issue_code()["code"];cookie,token=self.sessions.bootstrap()
        now=time.monotonic()
        self.sessions.records={str(i):{"csrf":"synthetic","used":now,"expires":now+3600} for i in range(64)}
        self.rejection("SESSION_CAPACITY",lambda:self.sessions.pair(cookie,token,code))
        self.rejection("SESSION_CAPACITY",self.sessions.issue_code)
        self.sessions.records.pop("0")
        self.sessions.pair(cookie,token,code)

    def test_restart_legacy_file_cleanup_and_all_old_authority_rejected(self):
        old=self.sessions.issue_code()["code"];cookie,token=self.sessions.bootstrap()
        self.sessions.path.write_text("synthetic-stale-file")
        restarted=Sessions(self.root)
        self.assertFalse(restarted.path.exists())
        self.assertEqual(restarted.pairing_status()["state"],"unissued")
        self.rejection("BOOTSTRAP_UNKNOWN",lambda:restarted.pair(cookie,token,old))
        cookie,token=restarted.bootstrap()
        self.rejection("CODE_NOT_ISSUED",lambda:restarted.pair(cookie,token,old))
        new=restarted.issue_code()["code"]
        self.assertTrue(new!=old)
        self.rejection("CODE_MISMATCH",lambda:restarted.pair(cookie,token,old))
        restarted.pair(cookie,token,new)

    def test_non_ascii_paste_is_rejected_as_authentication_failure(self):
        self.sessions.issue_code();cookie,token=self.sessions.bootstrap()
        self.rejection("TOKEN_MISMATCH",lambda:self.sessions.pair(cookie,"\u2603","wrong"))
        self.rejection("CODE_MISMATCH",lambda:self.sessions.pair(cookie,token,"\u2603"))


class OperatorTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="pk-operator-",dir="/tmp")
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.sessions=Sessions(self.root)
        self.operator=Operator(self.root/"pairing.sock",self.sessions,identifier("epoch"),"sha256:"+"a"*64)
        await self.operator.start()
        self.addAsyncCleanup(self.operator.close)

    async def call(self, operation):
        return await asyncio.to_thread(request,self.operator.path,operation)

    async def test_actual_private_socket_queries_live_authority_and_renews_consumed_code(self):
        self.assertEqual(stat.S_IMODE(self.operator.path.stat().st_mode),0o600)
        status=await self.call("status")
        self.assertEqual(status["data"]["state"],"unissued")
        self.assertNotIn("code",status["data"])
        first=(await self.call("code"))["data"]
        self.assertTrue(first["code"]==(await self.call("code"))["data"]["code"])
        cookie,token=self.sessions.bootstrap()
        self.sessions.pair(cookie,token,first["code"])
        self.assertTrue((await self.call("code"))["data"]["code"]!=first["code"])
        self.assertFalse(self.sessions.path.exists())

    async def test_malformed_oversized_unknown_and_duplicate_requests_close_without_response(self):
        for raw in (b'{"version":1,"operation":"arbitrary"}',b'{"version":1,"version":1,"operation":"code"}',
                    b'{"version":true,"operation":"code"}',b'{"version":1,"operation":"code","path":"/tmp"}',b'['):
            reader,writer=await asyncio.open_unix_connection(self.operator.path)
            writer.write(struct.pack("!I",len(raw))+raw);await writer.drain()
            self.assertEqual(await reader.read(),b'')
            writer.close();await writer.wait_closed()
        reader,writer=await asyncio.open_unix_connection(self.operator.path)
        writer.write(struct.pack("!I",129));await writer.drain()
        self.assertEqual(await reader.read(),b'')
        writer.close();await writer.wait_closed()
        self.assertTrue((await self.call("status"))["ok"])

    async def test_peer_uid_mismatch_is_denied(self):
        import os
        uid=os.getuid()
        with patch("phishkeen_app.operator.os.getuid",return_value=uid+1):
            with self.assertRaises((ValueError,ConnectionError)):
                await self.call("code")
        self.assertEqual(self.sessions.code_state,"unissued")

    async def test_rate_limited_operator_returns_no_credential(self):
        self.sessions.attempts=[time.monotonic()]*5
        response=await self.call("code")
        self.assertEqual(response,{"version":1,"ok":False,"reason":"RATE_LIMITED"})
