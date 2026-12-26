import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from sites_device_pairing import prepare,load,payload,request
class PairingLocal(unittest.TestCase):
    def test_short_code(self):
        from sites_device_pairing import short_code
        self.assertEqual(short_code(dict(device_id="0189d6a0-1b2c-4d3e-8f90-0123456789ab",
            credential="0123456789abcdef"*4,code="fedcba9876543210"*2)), "E7JN-YEX9")
    def test_private_credentials_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"device.json"
            ident=prepare(p);state=load(p)
            self.assertEqual(ident,state["device_id"])
            self.assertEqual(p.stat().st_mode&0o777,0o600)
            self.assertEqual(len(state["credential"]),64)
            self.assertEqual(len(state["code"]),32)
            body=payload(state)
            self.assertEqual(body["credential_digest"],hashlib.sha256(("kassentra-device-v1:"+state["credential"]).encode()).hexdigest())
            self.assertEqual(body["code_digest"],hashlib.sha256(("kassentra-pairing-v1:"+state["code"]).encode()).hexdigest())
            self.assertNotIn(state["credential"],json.dumps(body))
            self.assertNotIn(state["code"],json.dumps(body))
            with self.assertRaises(FileExistsError):prepare(p)
            link=Path(d)/"link";link.symlink_to(p)
            with self.assertRaises(OSError):load(link)
            p.chmod(0o644)
            with self.assertRaises(PermissionError):load(p)
    def test_request_sends_digests_only_to_fixed_origin(self):
        state={"device_id":"11111111-1111-4111-8111-111111111111","credential":"a"*64,"code":"b"*32}
        with tempfile.TemporaryDirectory() as d, patch("sites_device_pairing.P.app_dirs",return_value=(Path(d),)), patch("sites_device_pairing.http.client.HTTPSConnection") as ctor:
            with self.assertRaises(SystemExit):request(state,"x"*32)  # C396: no built-in server
            (Path(d)/"server").write_text("https://idc.example\n")
            c=ctor.return_value;r=c.getresponse.return_value;r.status=202;r.read.return_value=b'{"pending":true}'
            request(state,"x"*32)
            self.assertEqual(ctor.call_args.args[0],"idc.example")
            args=c.request.call_args.args
            self.assertEqual(args[1],"/device-pair/request")
            self.assertEqual(json.loads(args[2]),payload(state))
            r.status=302
            with self.assertRaises(RuntimeError):request(state,"x"*32)
if __name__=="__main__":unittest.main()
