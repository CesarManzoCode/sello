import base64
import json

from django.test import SimpleTestCase

from sello_client import auth


class AuthTests(SimpleTestCase):
    def test_challenge_rfc7636_appendix_b(self):
        self.assertEqual(auth.challenge("dBjftJeZ4CVP-mJ92K9F-WtE3lhGN37x_nB8Eadn1n0"),
                         "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")

    def test_history_line_fields(self):
        claims = json.dumps({"session_id": "s1", "aal": "aal1"}).encode()
        access = "e30." + base64.urlsafe_b64encode(claims).rstrip(b"=").decode() + ".sig"
        res = auth.result(200, json.dumps({"access_token": access, "refresh_token": "r1"}).encode())
        t = auth.stamp()
        line = json.loads(json.dumps(auth.history_line(2, "c1", "code_exchange", "concurrente",
                                                       {"email": "u@sello.test", "code": "k"}, t, t, [3], res)))
        self.assertEqual(set(line), {"op", "client", "kind", "phase", "args", "t_invoke", "t_complete", "http", "result"})
        self.assertEqual(line["result"], {"ok": True, "status": 200, "error_code": "", "refresh_token": "r1",
                                          "session_id": "s1", "aal": "aal1"})
        self.assertEqual(line["http"], [3])
        self.assertRegex(line["t_invoke"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z$")
