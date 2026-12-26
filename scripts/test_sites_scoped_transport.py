"""Credential/route binding for the C36 scoped HTTPS client; no network."""
import json
import unittest
from unittest.mock import patch, MagicMock
from sites_queue_transport import HTTPSQueue,FatalTransport
from sites_queue_bridge import POLL,RESULT
A="11111111-1111-4111-8111-111111111111"
class ScopedTransportTest(unittest.TestCase):
    def test_scoped_routes_and_fixed_identity(self):
        c=HTTPSQueue("https://qa.invalid","a"*64,"fixture-service",device_id=A)
        with patch("sites_queue_transport.http.client.HTTPSConnection") as ctor:
            conn=ctor.return_value
            r=conn.getresponse.return_value
            r.status=200;r.headers.get_content_type.return_value="application/json";r.read.return_value=b'{"job":null}'
            self.assertEqual(c(POLL,{}),{"job":None})
            args=conn.request.call_args.args
            self.assertEqual(args[1],"/device-agent/poll")
            self.assertEqual(args[3]["X-IDC-Operations"],"idc")
            self.assertEqual(json.loads(args[2]),{"device_id":A,"token":"a"*64})
            c(RESULT,{"id":"fixture","start":True})
            self.assertEqual(conn.request.call_args.args[1],"/device-agent/result")
            with self.assertRaises(FatalTransport):c(POLL,{"device_id":"other"})
            with self.assertRaises(FatalTransport):c(POLL,{"token":"other"})
    def test_legacy_route_unchanged(self):
        c=HTTPSQueue("https://qa.invalid","a"*64,"fixture-service")
        with patch("sites_queue_transport.http.client.HTTPSConnection") as ctor:
            conn=ctor.return_value;r=conn.getresponse.return_value
            r.status=200;r.headers.get_content_type.return_value="application/json";r.read.return_value=b'{"job":null}'
            c(POLL,{})
            self.assertEqual(conn.request.call_args.args[1],POLL)
            self.assertNotIn("device_id",json.loads(conn.request.call_args.args[2]))
    @patch("sites_queue_transport.time.time", new=lambda: 123450)
    def test_grant_deadline_bound_to_transport(self):
        c=HTTPSQueue("https://qa.invalid","a"*64,"fixture-service",device_id=A,grant_until=123456789)
        with patch("sites_queue_transport.http.client.HTTPSConnection") as ctor:
            conn=ctor.return_value;r=conn.getresponse.return_value
            r.status=200;r.headers.get_content_type.return_value="application/json";r.read.return_value=b'{"job":null}'
            c(POLL,{})
            self.assertEqual(json.loads(conn.request.call_args.args[2])["grant_until"],123456789)
            with self.assertRaises(FatalTransport):c(RESULT,{"grant_until":1})
        with self.assertRaises(ValueError):HTTPSQueue("https://qa.invalid","a"*64,"fixture-service",grant_until=123)
if __name__=="__main__":unittest.main()
