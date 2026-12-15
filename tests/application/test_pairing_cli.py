"""The operator CLI must not fall back to stale files or print rejected credentials."""
import copy
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"tools"))
import phishkeen
from phishkeen_contracts.validation import ContractError,identifier


class PairingCLITests(unittest.TestCase):
    def setUp(self):
        root=Path(self.enterContext(tempfile.TemporaryDirectory(prefix="pk-cli-",dir="/tmp")))
        self.image="sha256:"+"a"*64
        (root/"image.id").write_text(self.image)
        (root/"pairing.code").write_text("synthetic-stale-file")
        self.value={"application":"synthetic-container","image":self.image}
        self.container={"State":{"Running":True,"Pid":42,"StartedAt":"synthetic-start"},"Image":self.image}
        self.reply={"ok":True,"version":1,"epoch":identifier("epoch"),"image":self.image,
                    "data":{"code":"A"*32,"expires_in_seconds":600,"expires_at":"2030-01-01T00:00:00Z","issued":True}}
        self.enterContext(patch.object(phishkeen,"LOCAL",root))
        self.enterContext(patch.object(phishkeen,"record",return_value=self.value))
        self.inspect=self.enterContext(patch.object(phishkeen,"inspect",return_value=self.container))
        self.docker=self.enterContext(patch.object(phishkeen,"docker",side_effect=lambda *a,**k:json.dumps(self.reply)))

    def test_valid_live_reply_returns_metadata_without_printing(self):
        output=io.StringIO()
        with patch("sys.stdout",output): data=phishkeen.get_pairing_code()
        self.assertTrue(data["code"]==self.reply["data"]["code"])
        self.assertEqual(output.getvalue(),"")
        self.assertEqual(self.docker.call_args.args[-2:],("phishkeen_app.operator","code"))

    def test_live_operator_failure_never_reads_stale_file(self):
        self.docker.side_effect=OSError()
        with self.assertRaises(phishkeen.PairingCommandError) as error: phishkeen.get_pairing_code()
        self.assertIn("no code was returned",str(error.exception))

    def test_restart_during_retrieval_is_rejected(self):
        changed=copy.deepcopy(self.container);changed["State"]["Pid"]=43
        self.inspect.side_effect=[self.container,changed]
        with self.assertRaises(phishkeen.PairingCommandError) as error: phishkeen.get_pairing_code()
        self.assertIn("restarted",str(error.exception))

    def test_expired_near_expiry_malformed_and_wrong_image_replies_are_not_usable(self):
        original=copy.deepcopy(self.reply)
        for changed in ({"expires_in_seconds":0},{"expires_in_seconds":1},{"expires_in_seconds":601},{"code":"wrong"}):
            self.reply=copy.deepcopy(original);self.reply["data"].update(changed)
            with self.subTest(field=next(iter(changed))), self.assertRaises((ContractError,phishkeen.PairingCommandError)):
                phishkeen.get_pairing_code()
        self.reply=copy.deepcopy(original);self.reply["image"]="sha256:"+"b"*64
        with self.assertRaises(ContractError): phishkeen.get_pairing_code()

    def test_rate_limit_and_capacity_refusal_return_recovery_without_credentials(self):
        for reason in ("RATE_LIMITED","SESSION_CAPACITY"):
            self.reply={"ok":False,"version":1,"reason":reason}
            with self.subTest(reason=reason),self.assertRaises(phishkeen.PairingCommandError): phishkeen.get_pairing_code()
