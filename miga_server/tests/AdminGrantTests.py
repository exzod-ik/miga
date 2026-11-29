import concurrent.futures
from pathlib import Path
import secrets
import sqlite3
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from admin_grants import GrantError, GrantStore


class GrantTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.now = 1_000
        self.store = GrantStore(self.tmp.name, "installation-a", lambda: self.now)
        self.owner = self.store.initialize_first_device("owner-key", "Р В Р’В Р РЋРЎв„ўР В Р’В Р РЋРІР‚СћР В Р’В Р Р†РІР‚С›РІР‚вЂњ Р В Р’В Р РЋРЎСџР В Р’В Р РЋРІвЂћСћ")

    def invite(self):
        return self.store.issue(self.owner, "owner-key", secrets.token_hex(16))

    def submit(self, invite, key):
        return self.store.submit(invite["id"], invite["token"], key, key)

    def test_competing_devices_and_idempotent_recovery(self):
        invite = self.invite()
        stranger = self.submit(invite, "stranger")
        phone = self.submit(invite, "phone")
        self.assertNotEqual(stranger["code"], phone["code"])
        self.assertEqual(self.submit(invite, "phone"), phone)
        with self.assertRaisesRegex(GrantError, "request_not_found"):
            self.store.decide(self.owner, "owner-key", phone["id"], "stranger", True)
        approved = self.store.decide(self.owner, "owner-key", phone["id"], "phone", True)
        self.now += 90000
        self.store = GrantStore(self.tmp.name, "installation-a", lambda: self.now)
        self.assertEqual(self.submit(invite, "phone"), approved)
        self.assertEqual(self.store.status(stranger["id"], "stranger")["state"], "superseded")
        with self.assertRaisesRegex(GrantError, "invitation_unavailable"):
            self.submit(invite, "stranger")

    def test_request_expiry_and_invitation_expiry(self):
        invite = self.invite()
        first = self.submit(invite, "phone")
        self.now = first["expires"]
        with self.assertRaisesRegex(GrantError, "request_unavailable"):
            self.store.decide(self.owner, "owner-key", first["id"], "phone", True)
        self.now = invite["expires"] - 1
        second = self.submit(invite, "phone")
        self.assertNotEqual(second["id"], first["id"])
        self.assertEqual(second["expires"], invite["expires"])
        self.now += 1
        with self.assertRaisesRegex(GrantError, "request_unavailable"):
            self.store.decide(self.owner, "owner-key", second["id"], "phone", True)

    def test_cancellation_and_installation_scope(self):
        invite = self.invite()
        phone = self.submit(invite, "phone")
        self.store.cancel(self.owner, "owner-key", invite["id"])
        self.assertEqual(self.store.status(phone["id"], "phone")["state"], "cancelled")
        with self.assertRaisesRegex(GrantError, "installation_changed"):
            GrantStore(self.tmp.name, "installation-b")

    def test_repeated_rejection_cancellation_and_revocation(self):
        invite = self.invite()
        phone = self.submit(invite, "phone")
        args = self.owner, "owner-key", phone["id"], "phone", False
        self.assertEqual(self.store.decide(*args), self.store.decide(*args))
        other = self.submit(invite, "phone")
        self.assertNotEqual(other["id"], phone["id"])
        self.store.cancel(self.owner, "owner-key", invite["id"])
        self.store.cancel(self.owner, "owner-key", invite["id"])
        self.assertEqual(self.store.status(other["id"], "phone")["state"], "cancelled")
        grant_invite = self.invite()
        phone = self.submit(grant_invite, "phone")
        grant = self.store.decide(self.owner, "owner-key", phone["id"], "phone", True)["grant_id"]
        self.store.revoke(self.owner, "owner-key", grant)
        self.store.revoke(self.owner, "owner-key", grant)

    def test_equal_rights_and_reciprocal_revoke_race(self):
        invite = self.invite()
        phone = self.submit(invite, "phone")
        grant = self.store.decide(self.owner, "owner-key", phone["id"], "phone", True)["grant_id"]
        self.assertEqual(self.store.issue(grant, "phone", "13" * 16)["installation"], "installation-a")
        barrier = threading.Barrier(2)
        def revoke(actor, device, target):
            barrier.wait()
            try:
                self.store.revoke(actor, device, target)
                return "done"
            except GrantError as err:
                return str(err)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            owner = pool.submit(revoke, self.owner, "owner-key", grant)
            phone = pool.submit(revoke, grant, "phone", self.owner)
            self.assertCountEqual([owner.result(), phone.result()], ["done", "access_denied"])

    def test_revoked_grant_stays_revoked_on_redeem(self):
        invite = self.invite()
        phone = self.submit(invite, "phone")
        grant = self.store.decide(self.owner, "owner-key", phone["id"], "phone", True)["grant_id"]
        self.store.revoke(self.owner, "owner-key", grant)
        self.assertEqual(self.submit(invite, "phone")["state"], "revoked")
        with self.assertRaisesRegex(GrantError, "access_denied"):
            self.store.list_grants(grant, "phone")

    def test_acceptance_before_and_after_revocation(self):
        invite = self.invite()
        phone = self.submit(invite, "phone")
        grant = self.store.decide(self.owner, "owner-key", phone["id"], "phone", True)["grant_id"]
        request = ("ab" * 16, "client_add", "01" * 32)
        self.assertEqual(self.store.accept_operation(grant, "phone", *request), (True, "accepted"))
        self.store = GrantStore(self.tmp.name, "installation-a", lambda: self.now)
        self.assertEqual(self.store.accept_operation(grant, "phone", *request), (False, "accepted"))
        with self.assertRaisesRegex(GrantError, "operation_conflict"):
            self.store.accept_operation(grant, "phone", request[0], request[1], "02" * 32)
        self.store.revoke(self.owner, "owner-key", grant)
        for operation_id in [request[0], "cd" * 16]:
            with self.assertRaisesRegex(GrantError, "access_denied"):
                self.store.accept_operation(grant, "phone", operation_id, request[1], request[2])
        self.store.complete_operation(grant, request[0], "rolled_back")
        with self.assertRaisesRegex(GrantError, "operation_not_pending"):
            self.store.complete_operation(grant, request[0], "succeeded")

    def test_invite_issuance_retry_requires_current_authority(self):
        operation_id = "ae" * 16
        first = self.store.issue(self.owner, "owner-key", operation_id)
        self.store = GrantStore(self.tmp.name, "installation-a", lambda: self.now)
        self.assertEqual(self.store.issue(self.owner, "owner-key", operation_id), first)
        with sqlite3.connect(self.store.path) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM invitations").fetchone()[0], 1)
        with self.assertRaisesRegex(GrantError, "operation_conflict"):
            self.store.accept_operation(self.owner, "owner-key", operation_id, "client_add", "00" * 32)
        other = self.store.issue(self.owner, "owner-key", "be" * 16)
        self.assertNotEqual(other["id"], first["id"])
        with sqlite3.connect(self.store.path) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM invitations").fetchone()[0], 2)
        phone = self.submit(first, "phone")
        grant = self.store.decide(self.owner, "owner-key", phone["id"], "phone", True)["grant_id"]
        self.store.revoke(grant, "phone", self.owner)
        with self.assertRaisesRegex(GrantError, "access_denied"):
            self.store.issue(self.owner, "owner-key", operation_id)


if __name__ == "__main__":
    unittest.main()
