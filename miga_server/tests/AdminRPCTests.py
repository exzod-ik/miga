import base64
import json
from pathlib import Path
import secrets
import tempfile

from AdminProofTests import encode, sign_test
from admin_grants import GrantError, GrantStore
from admin_proof import DeviceRequest
from admin_rpc import AdminRPC, RequestError
import unittest


class AdminRPCTests(unittest.TestCase):
    owner_seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    owner_device = encode(bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"))
    phone_seed = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    phone_device = encode(bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"))

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.restart()
        self.owner = self.rpc.store.initialize_first_device(self.owner_device, "Мой ПК")

    def restart(self):
        self.rpc = AdminRPC.create(GrantStore(self.directory, "vps-a"))

    def call(self, seed, device, operation, body, operation_id=None):
        request = DeviceRequest("vps-a", device, operation, operation_id or secrets.token_hex(16),
                                json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode())
        challenge = self.rpc.challenge(request)["challenge"]
        signature = sign_test(seed, request.transcript(challenge))
        return self.rpc.execute(request, challenge, encode(signature))

    def pc(self, operation, body, operation_id=None):
        return self.call(self.owner_seed, self.owner_device, operation, body, operation_id)

    def phone(self, operation, body):
        return self.call(self.phone_seed, self.phone_device, operation, body)

    def test_second_device_and_revoke_issuer(self):
        operation_id = "76" * 16
        invite = self.pc("invite_issue", {"actor": self.owner}, operation_id)
        self.restart()
        self.assertEqual(self.pc("invite_issue", {"actor": self.owner}, operation_id), invite)
        body = {"invitation": invite["id"], "token": invite["token"], "label": "Мой телефон"}
        waiting = self.phone("invite_submit", body)
        self.assertEqual(waiting["state"], "pending")
        with self.assertRaisesRegex(GrantError, "access_denied"):
            self.phone("grant_list", {"actor": self.owner})
        seen = self.pc("invite_pending", {"actor": self.owner, "invitation": invite["id"]})
        self.assertEqual([(r["code"], r["device"]) for r in seen], [(waiting["code"], self.phone_device)])
        approved = self.pc("invite_decide", {"actor": self.owner, "request": waiting["id"],
                                             "device": self.phone_device, "approve": True})
        self.assertEqual(self.phone("invite_status", {"request": waiting["id"]}), approved)
        actor = approved["grant_id"]
        self.assertEqual(len(self.phone("grant_list", {"actor": actor})), 2)
        with self.assertRaisesRegex(RequestError, "invalid_fields"):
            self.phone("invite_issue", {"actor": actor, "rights": "shell"})
        self.phone("invite_issue", {"actor": actor})
        self.phone("grant_revoke", {"actor": actor, "target": self.owner})
        with self.assertRaisesRegex(GrantError, "access_denied"):
            self.pc("grant_list", {"actor": self.owner})
        self.restart()
        self.assertEqual(len(self.phone("grant_list", {"actor": actor})), 1)
        with self.assertRaisesRegex(GrantError, "access_denied"):
            self.pc("invite_issue", {"actor": self.owner}, operation_id)

    def test_requester_cancel_and_cross_device_owner_discovery(self):
        invite = self.pc("invite_issue", {"actor": self.owner})
        body = {"invitation": invite["id"], "token": invite["token"], "label": "Phone"}
        waiting = self.phone("invite_submit", body)
        self.assertEqual(self.pc("invite_active", {"actor": self.owner}), [dict(invite, pending=1)])
        request = {"request": waiting["id"]}
        with self.assertRaisesRegex(GrantError, "request_not_found"):
            self.pc("invite_request_cancel", request)
        cancelled = self.phone("invite_request_cancel", request)
        self.assertEqual(cancelled["state"], "cancelled")
        self.assertEqual(self.phone("invite_request_cancel", request), cancelled)
        self.assertEqual(self.pc("invite_pending", {"actor": self.owner, "invitation": invite["id"]}), [])
        self.assertEqual(self.pc("invite_active", {"actor": self.owner}), [dict(invite, pending=0)])
        waiting = self.phone("invite_submit", body)
        self.assertNotEqual(waiting["id"], request["request"])
        approved = self.pc("invite_decide", {"actor": self.owner, "request": waiting["id"],
                                             "device": self.phone_device, "approve": True})
        self.assertEqual(self.phone("invite_request_cancel", {"request": waiting["id"]}), approved)
        phone_actor = approved["grant_id"]
        phone_invite = self.phone("invite_issue", {"actor": phone_actor})
        self.restart()
        self.assertEqual(self.phone("invite_active", {"actor": phone_actor}), [dict(phone_invite, pending=0)])
        self.assertEqual(self.pc("invite_active", {"actor": self.owner}), [dict(phone_invite, token=None, pending=0)])
        self.assertEqual(self.pc("invite_cancel", {"actor": self.owner, "invitation": phone_invite["id"]}), {"ok": True})
        self.assertEqual(self.phone("invite_active", {"actor": phone_actor}), [])


import hashlib
import http.client
import ssl
import subprocess
import threading

from admin_https import GrantHTTPS


class AdminHTTPSTests(AdminRPCTests):
    def setUp(self):
        super().setUp()
        cert = self.directory / "tls.pem"
        key = self.directory / "tls-key.pem"
        subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "ec",
                        "-pkeyopt", "ec_paramgen_curve:prime256v1", "-days", "1",
                        "-nodes", "-subj", "/CN=miga-qa", "-keyout", key, "-out", cert],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).digest()
        self.start_service(cert, key)

    def start_service(self, cert, key):
        self.server = GrantHTTPS(("127.0.0.1", 0), self.rpc, cert, key)
        self.port = self.server.server_port
        thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def restart(self):
        super().restart()
        if hasattr(self, "server"):
            # Simulate losing process memory while keeping the private SQLite state.
            self.server.rpc = self.rpc

    def post(self, path, fields):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with_connection = http.client.HTTPSConnection("127.0.0.1", self.port, context=context, timeout=4)
        try:
            with_connection.connect()
            certificate = with_connection.sock.getpeercert(binary_form=True)
            if hashlib.sha256(certificate).digest() != self.pin:
                raise ssl.SSLError("installation_pin_mismatch")
            with_connection.request("POST", path, json.dumps(fields), {"Content-Type": "application/json"})
            reply = with_connection.getresponse()
            data = json.loads(reply.read())
            if reply.status == 400:
                error = data["error"]
                if error in ("access_denied", "request_not_found"):
                    raise GrantError(error)
                raise RequestError(error)
            self.assertEqual(reply.status, 200)
            return data["result"]
        finally:
            with_connection.close()

    def call(self, seed, device, operation, body, operation_id=None):
        request = DeviceRequest("vps-a", device, operation, operation_id or secrets.token_hex(16),
                                json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode())
        fields = dict(installation=request.installation, device=device, operation=operation,
                      request_id=request.request_id, body=base64.b64encode(request.body).decode())
        challenge = self.post("/v1/challenge", fields)["challenge"]
        signature = sign_test(seed, request.transcript(challenge))
        return self.post("/v1/execute", dict(fields, challenge=challenge, signature=encode(signature)))

    def test_pinned_server_checked_before_sending_invitation(self):
        self.pin = bytes(32)
        with self.assertRaisesRegex(ssl.SSLError, "installation_pin_mismatch"):
            self.phone("invite_submit", {"invitation":"0" * 32, "token":"x" * 43, "label":"QA"})
        self.assertFalse(self.rpc.challenges.challenges)

    def test_real_cli_signed_second_device_and_operation_recovery(self):
        import os
        from admin_vpn_ops import VpnOperations

        binary = os.environ.get("MIGA_QA_ELF")
        if not binary:
            self.skipTest("Set MIGA_QA_ELF to the compatible production ELF")
        config = self.directory / "config.json"
        state = self.directory / "vpn-state"
        state.mkdir(mode=0o700)
        config.write_text(json.dumps(dict(protocol=2, host="192.0.2.1", state_directory=str(state),
                                          control_ports=[11000, 11100])), encoding="ascii")
        self.rpc = AdminRPC.create(self.rpc.store, VpnOperations(binary, config))
        self.server.rpc = self.rpc

        invite = self.pc("invite_issue", {"actor": self.owner})
        waiting = self.phone("invite_submit", {"invitation": invite["id"], "token": invite["token"], "label": "QA"})
        approved = self.pc("invite_decide", {"actor": self.owner, "request": waiting["id"],
                                             "device": self.phone_device, "approve": True})
        actor = approved["grant_id"]

        def call(operation, values, ident=None):
            return self.call(self.phone_seed, self.phone_device, operation, {"actor": actor, **values}, ident)

        issue = {"name": "QA VPN", "limit": 1}
        operation_id = "22" * 16
        first = call("client_add", issue, operation_id)
        self.assertEqual(first["state"], "succeeded")
        client = first["reply"]["id"]
        self.rpc = AdminRPC.create(GrantStore(self.directory, "vps-a"), VpnOperations(binary, config))
        self.server.rpc = self.rpc
        self.assertEqual(first, call("client_add", issue, operation_id))
        with self.assertRaisesRegex(RequestError, "operation_conflict"):
            call("client_add", {"name": "Other", "limit": 1}, operation_id)
        self.assertEqual(len(call("client_list", {"after": None})["reply"]["clients"]), 1)
        self.assertEqual(call("client_update", {"client": client, "name": "Renamed", "limit": 2})["state"], "succeeded")
        self.assertEqual(call("settings_set", {"max_sessions": 12})["state"], "succeeded")
        self.assertEqual(call("settings_get", {})["reply"]["max_sessions"], 12)
        self.assertEqual(call("client_disconnect", {"client": client})["state"], "succeeded")
        self.assertEqual(call("client_revoke", {"client": client})["state"], "succeeded")
        self.assertEqual(call("client_list", {"after": None})["reply"]["clients"], [])
        self.pc("grant_revoke", {"actor": self.owner, "target": actor})
        with self.assertRaisesRegex(GrantError, "access_denied"):
            call("client_add", issue, operation_id)

    def test_signed_mutations_reject_changed_targets_after_restart(self):
        actor = {"actor": self.owner}
        first = self.pc("invite_issue", actor)
        second = self.pc("invite_issue", actor)
        op = "88" * 16
        body = dict(actor, invitation=first["id"])
        self.assertEqual(self.pc("invite_cancel", body, op), {"ok": True})
        self.restart()
        self.assertEqual(self.pc("invite_cancel", body, op), {"ok": True})
        with self.assertRaisesRegex(RequestError, "operation_conflict"):
            self.pc("invite_cancel", dict(actor, invitation=second["id"]), op)
        with self.assertRaisesRegex(RequestError, "operation_conflict"):
            self.pc("invite_issue", actor, op)
        submitted = dict(invitation=second["id"], token=second["token"], label="QA")
        request = self.call(self.phone_seed, self.phone_device, "invite_submit", submitted, op)
        self.restart()
        self.assertEqual(self.call(self.phone_seed, self.phone_device, "invite_submit", submitted, op), request)
        with self.assertRaisesRegex(RequestError, "operation_conflict"):
            self.call(self.phone_seed, self.phone_device, "invite_submit", dict(submitted, label="Changed"), op)
        decision = dict(actor, request=request["id"], device=self.phone_device, approve=True)
        rid = "99" * 16
        approved = self.pc("invite_decide", decision, rid)
        self.assertEqual(self.pc("invite_decide", decision, rid), approved)
        with self.assertRaisesRegex(RequestError, "operation_conflict"):
            self.pc("invite_decide", dict(decision, approve=False), rid)
        revoke_id = "aa" * 16
        self.assertEqual(self.pc("grant_revoke", dict(actor, target=approved["grant_id"]), revoke_id), {"ok": True})
        self.restart()
        with self.assertRaisesRegex(RequestError, "operation_conflict"):
            self.pc("grant_revoke", dict(actor, target=self.owner), revoke_id)

if __name__ == "__main__":
    unittest.main()
