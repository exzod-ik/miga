"""Durable state for one MIGA installation.

The caller must authenticate the principal and verify proof of device-key possession.
This module grants no access to SSH or system commands.
"""
import base64
from contextlib import contextmanager
import hashlib
import hmac
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import time


REMOVAL_RECEIPT_SECONDS = 24 * 60 * 60


class GrantError(Exception):
    pass


SCHEMA = """
CREATE TABLE IF NOT EXISTS installation(id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS grants(
    id TEXT PRIMARY KEY, device TEXT NOT NULL, label TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS active_device ON grants(device) WHERE revoked=0;
CREATE TABLE IF NOT EXISTS operations(
    actor TEXT NOT NULL REFERENCES grants(id), id TEXT NOT NULL, operation TEXT NOT NULL,
    body_sha256 TEXT NOT NULL, state TEXT NOT NULL, PRIMARY KEY(actor,id)
);
CREATE TABLE IF NOT EXISTS operation_results(
    actor TEXT NOT NULL, id TEXT NOT NULL, body TEXT NOT NULL,
    PRIMARY KEY(actor,id), FOREIGN KEY(actor,id) REFERENCES operations(actor,id)
);
CREATE TABLE IF NOT EXISTS removal_receipt_expiry(
    actor TEXT NOT NULL, id TEXT NOT NULL, expires INTEGER NOT NULL,
    PRIMARY KEY(actor,id), FOREIGN KEY(actor,id) REFERENCES operations(actor,id)
);
CREATE INDEX IF NOT EXISTS removal_operation ON operations(operation,state);
CREATE TABLE IF NOT EXISTS invitations(
    id TEXT PRIMARY KEY, secret BLOB NOT NULL, expires INTEGER NOT NULL,
    state TEXT NOT NULL DEFAULT 'open', approved_request TEXT REFERENCES requests(id)
);
CREATE TABLE IF NOT EXISTS invitation_key(key BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS invitation_issuance(
    actor TEXT NOT NULL, operation_id TEXT NOT NULL, invitation TEXT NOT NULL REFERENCES invitations(id),
    PRIMARY KEY(actor,operation_id), FOREIGN KEY(actor,operation_id) REFERENCES operations(actor,id)
);
CREATE TABLE IF NOT EXISTS submissions(
    device TEXT NOT NULL, id TEXT NOT NULL, body_sha256 TEXT NOT NULL,
    request TEXT NOT NULL REFERENCES requests(id), PRIMARY KEY(device,id)
);
CREATE TABLE IF NOT EXISTS requests(
    id TEXT PRIMARY KEY, invitation TEXT NOT NULL REFERENCES invitations(id),
    device TEXT NOT NULL, label TEXT NOT NULL, code TEXT NOT NULL, expires INTEGER NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending', grant_id TEXT REFERENCES grants(id),
    UNIQUE(invitation, code)
);
"""


class GrantStore:
    def __init__(self, directory, installation, clock=time.time):
        self.directory = Path(directory)
        self.installation = installation
        self.clock = clock
        if not installation:
            raise ValueError("Missing installation identity")
        info = self.directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise GrantError("unsafe_state_directory")
        self.path = self.directory / "admin-grants.sqlite3"
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise GrantError("unsafe_state_file")
        finally:
            os.close(fd)
        with self._connect() as db:
            db.executescript(SCHEMA)
        with self._transaction() as db:
            row = db.execute("SELECT id FROM installation").fetchone()
            if row is None:
                db.execute("INSERT INTO installation VALUES (?)", (installation,))
            elif row["id"] != installation:
                raise GrantError("installation_changed")
            db.execute("""INSERT OR IGNORE INTO removal_receipt_expiry
                SELECT actor,id,? FROM operations WHERE operation='server_remove'""",
                       (int(self.clock()) + REMOVAL_RECEIPT_SECONDS,))
            if db.execute("SELECT 1 FROM invitation_key").fetchone() is None:
                db.execute("INSERT INTO invitation_key VALUES (?)", (secrets.token_bytes(32),))

    @contextmanager
    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        try:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            yield db
        finally:
            db.close()

    @contextmanager
    def _transaction(self):
        with self._connect() as db, db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    @staticmethod
    def _require_live(db):
        if db.execute("""SELECT 1 FROM operations
                         WHERE operation='server_remove' AND state!='rolled_back' LIMIT 1""").fetchone():
            raise GrantError("installation_removed")

    def require_live(self):
        with self._connect() as db:
            self._require_live(db)

    @staticmethod
    def _authorized(db, actor, device, require_live=True):
        if require_live:
            GrantStore._require_live(db)
        row = db.execute("SELECT * FROM grants WHERE id=? AND device=? AND revoked=0", (actor, device)).fetchone()
        if row is None:
            raise GrantError("access_denied")
        return row

    @staticmethod
    def _new_grant(db, device, label):
        grant = secrets.token_hex(16)
        db.execute("INSERT INTO grants(id,device,label) VALUES (?,?,?)", (grant, device, label))
        return grant

    def initialize_first_device(self, device, label):
        """Local provisioning through an authenticated privileged installer only."""
        with self._transaction() as db:
            self._require_live(db)
            existing = db.execute("SELECT id,device,revoked FROM grants LIMIT 2").fetchall()
            if existing:
                if len(existing) == 1 and existing[0]["device"] == device and not existing[0]["revoked"]:
                    return existing[0]["id"]
                raise GrantError("already_initialized")
            return self._new_grant(db, device, label)

    def _invitation(self, db, invitation, expires):
        key = db.execute("SELECT key FROM invitation_key").fetchone()["key"]
        message = b"MIGA-ADMIN-INVITATION-1\n" + invitation.encode("ascii")
        token = base64.urlsafe_b64encode(hmac.digest(key, message, "sha256")).decode("ascii").rstrip("=")
        return dict(id=invitation, token=token, expires=expires, installation=self.installation)

    def issue(self, actor, device, operation_id, body_sha256=None):
        if not re.fullmatch(r"[0-9a-f]{32}", operation_id):
            raise GrantError("invalid_operation_context")
        with self._transaction() as db:
            self._authorized(db, actor, device)
            body_sha256 = body_sha256 or hashlib.sha256(b"").hexdigest()
            previous = db.execute("""SELECT op.operation, op.body_sha256, i.id, i.expires FROM operations op
                LEFT JOIN invitation_issuance x ON x.actor=op.actor AND x.operation_id=op.id
                LEFT JOIN invitations i ON i.id=x.invitation
                WHERE op.actor=? AND op.id=?""", (actor, operation_id)).fetchone()
            if previous and (previous["operation"] != "invite_issue" or previous["id"] is None or previous["body_sha256"] != body_sha256):
                raise GrantError("operation_conflict")
            invitation = previous["id"] if previous else secrets.token_hex(16)
            expires = previous["expires"] if previous else int(self.clock()) + 86400
            issued = self._invitation(db, invitation, expires)
            if not previous:
                db.execute("INSERT INTO invitations(id,secret,expires) VALUES (?,?,?)",
                           (invitation, hashlib.sha256(issued["token"].encode("ascii")).digest(), expires))
                db.execute("INSERT INTO operations VALUES (?,?, 'invite_issue', ?, 'succeeded')",
                           (actor, operation_id, body_sha256))
                db.execute("INSERT INTO invitation_issuance VALUES (?,?,?)", (actor, operation_id, invitation))
            return issued

    def active_invitations(self, actor, device):
        with self._transaction() as db:
            self._authorized(db, actor, device)
            now = int(self.clock())
            rows = db.execute("""SELECT i.id, i.expires, x.actor,
                (SELECT count(*) FROM requests r WHERE r.invitation=i.id AND r.state='pending' AND r.expires>?) AS pending
                FROM invitation_issuance x
                JOIN invitations i ON i.id=x.invitation
                WHERE i.state='open' AND i.expires>?
                ORDER BY x.rowid DESC LIMIT 128""", (now, now))
            invitations = []
            for row in rows:
                if row["actor"] == actor:
                    invitation = self._invitation(db, row["id"], row["expires"])
                else:
                    invitation = dict(id=row["id"], token=None, expires=row["expires"], installation=self.installation)
                invitation["pending"] = row["pending"]
                invitations.append(invitation)
            return invitations

    def submit(self, invitation, token, device, label, operation_id=None, body_sha256=None):
        """The transport has already verified proof for this exact invitation and device."""
        with self._transaction() as db:
            self._require_live(db)
            row = db.execute("SELECT * FROM invitations WHERE id=?", (invitation,)).fetchone()
            if row is None or not hmac.compare_digest(row["secret"], hashlib.sha256(token.encode("ascii")).digest()):
                raise GrantError("invalid_invitation")
            now = int(self.clock())
            if operation_id is not None:
                prior = db.execute("SELECT body_sha256,request FROM submissions WHERE device=? AND id=?",
                                   (device, operation_id)).fetchone()
                if prior:
                    if prior["body_sha256"] != body_sha256:
                        raise GrantError("operation_conflict")
                    return self._status(db, prior["request"], device, now)

            def record(request):
                if operation_id is not None:
                    db.execute("INSERT INTO submissions VALUES (?,?,?,?)",
                               (device, operation_id, body_sha256, request))
                return self._status(db, request, device, now)

            if row["state"] == "consumed":
                approved = db.execute("SELECT device FROM requests WHERE id=?", (row["approved_request"],)).fetchone()
                if approved["device"] != device:
                    raise GrantError("invitation_unavailable")
                return record(row["approved_request"])
            if row["state"] != "open" or row["expires"] <= now:
                raise GrantError("invitation_unavailable")
            previous = db.execute("""SELECT id FROM requests
                WHERE invitation=? AND device=? AND state='pending' AND expires>?""",
                                  (invitation, device, now)).fetchone()
            if previous:
                return record(previous["id"])
            if db.execute("SELECT count(*) FROM requests WHERE invitation=?", (invitation,)).fetchone()[0] >= 128:
                raise GrantError("request_limit")
            codes = {r[0] for r in db.execute("SELECT code FROM requests WHERE invitation=?", (invitation,))}
            code = f"{secrets.randbelow(100000000):08d}"
            while code in codes:
                code = f"{secrets.randbelow(100000000):08d}"
            request = secrets.token_hex(16)
            db.execute("INSERT INTO requests(id,invitation,device,label,code,expires) VALUES (?,?,?,?,?,?)",
                       (request, invitation, device, label, code, min(now + 600, row["expires"])))
            return record(request)

    @staticmethod
    def _status(db, request, device, now):
        row = db.execute("SELECT * FROM requests WHERE id=? AND device=?", (request, device)).fetchone()
        if row is None:
            raise GrantError("request_not_found")
        state = row["state"]
        if state == "pending" and row["expires"] <= now:
            state = "expired"
        if state == "approved":
            grant = db.execute("SELECT revoked FROM grants WHERE id=?", (row["grant_id"],)).fetchone()
            if grant["revoked"]:
                state = "revoked"
        return dict(id=request, code=row["code"], expires=row["expires"], state=state,
                    grant_id=row["grant_id"] if state == "approved" else None)

    def status(self, request, device):
        with self._transaction() as db:
            self._require_live(db)
            return self._status(db, request, device, int(self.clock()))

    def cancel_request(self, request, device):
        with self._transaction() as db:
            self._require_live(db)
            now = int(self.clock())
            db.execute("""UPDATE requests SET state='cancelled'
                WHERE id=? AND device=? AND state='pending' AND expires>?""", (request, device, now))
            return self._status(db, request, device, now)

    def pending(self, actor, device, invitation):
        with self._transaction() as db:
            self._authorized(db, actor, device)
            return [dict(r) for r in db.execute("""SELECT id,device,label,code,expires FROM requests
                WHERE invitation=? AND state='pending' AND expires>? ORDER BY id""",
                                               (invitation, int(self.clock())))]

    @staticmethod
    def _record_grant_mutation(db, actor, record, operation):
        if record is None:
            return
        operation_id, body_sha256 = record
        prior = db.execute("SELECT operation,body_sha256 FROM operations WHERE actor=? AND id=?",
                           (actor, operation_id)).fetchone()
        if prior:
            if (prior["operation"], prior["body_sha256"]) != (operation, body_sha256):
                raise GrantError("operation_conflict")
            return
        db.execute("INSERT INTO operations VALUES (?,?,?,?, 'succeeded')",
                   (actor, operation_id, operation, body_sha256))

    def decide(self, actor, device, request, expected_key, approve, record=None):
        with self._transaction() as db:
            self._authorized(db, actor, device)
            self._record_grant_mutation(db, actor, record, "invite_decide")
            r = db.execute("SELECT * FROM requests WHERE id=? AND device=?", (request, expected_key)).fetchone()
            if r is None:
                raise GrantError("request_not_found")
            if (r["state"] == "approved" and approve) or (r["state"] == "rejected" and not approve):
                return self._status(db, request, expected_key, int(self.clock()))
            now = int(self.clock())
            invitation = db.execute("SELECT * FROM invitations WHERE id=?", (r["invitation"],)).fetchone()
            if r["state"] != "pending" or now >= r["expires"] or invitation["state"] != "open" or now >= invitation["expires"]:
                raise GrantError("request_unavailable")
            if not approve:
                db.execute("UPDATE requests SET state='rejected' WHERE id=?", (request,))
                return self._status(db, request, expected_key, now)
            if db.execute("SELECT 1 FROM grants WHERE device=? AND revoked=0", (expected_key,)).fetchone():
                raise GrantError("device_already_authorized")
            grant = self._new_grant(db, expected_key, r["label"])
            db.execute("UPDATE requests SET state='approved',grant_id=? WHERE id=?", (grant, request))
            db.execute("UPDATE invitations SET state='consumed',approved_request=? WHERE id=?",
                       (request, r["invitation"]))
            db.execute("""UPDATE requests SET state='superseded'
                WHERE invitation=? AND id<>? AND state='pending'""", (r["invitation"], request))
            return self._status(db, request, expected_key, now)

    def cancel(self, actor, device, invitation, record=None):
        with self._transaction() as db:
            self._authorized(db, actor, device)
            self._record_grant_mutation(db, actor, record, "invite_cancel")
            row = db.execute("SELECT state FROM invitations WHERE id=?", (invitation,)).fetchone()
            if row is None or row["state"] == "consumed":
                raise GrantError("invitation_unavailable")
            if row["state"] == "cancelled":
                return
            db.execute("UPDATE invitations SET state='cancelled' WHERE id=?", (invitation,))
            db.execute("UPDATE requests SET state='cancelled' WHERE invitation=? AND state='pending'", (invitation,))

    def list_grants(self, actor, device):
        with self._transaction() as db:
            self._authorized(db, actor, device)
            return [dict(r) for r in db.execute("SELECT id,device,label FROM grants WHERE revoked=0 ORDER BY id")]

    def revoke(self, actor, device, target, record=None):
        with self._transaction() as db:
            self._authorized(db, actor, device)
            self._record_grant_mutation(db, actor, record, "grant_revoke")
            if target == actor:
                raise GrantError("cannot_revoke_current_device")
            if db.execute("UPDATE grants SET revoked=1 WHERE id=?", (target,)).rowcount != 1:
                raise GrantError("grant_not_found")

    def accept_operation(self, actor, device, operation_id, operation, body_sha256):
        """Record authorization before any external server mutation."""
        if (not re.fullmatch(r"[0-9a-f]{32}", operation_id)
                or operation == "invite_issue" or not re.fullmatch(r"[a-z_]{1,32}", operation)
                or not re.fullmatch(r"[0-9a-f]{64}", body_sha256)):
            raise GrantError("invalid_operation_context")
        with self._transaction() as db:
            self._authorized(db, actor, device)
            row = db.execute("SELECT operation,body_sha256,state FROM operations WHERE actor=? AND id=?",
                             (actor, operation_id)).fetchone()
            if row:
                if (row["operation"], row["body_sha256"]) != (operation, body_sha256):
                    raise GrantError("operation_conflict")
                return False, row["state"]
            db.execute("INSERT INTO operations VALUES (?,?,?,?,'accepted')",
                       (actor, operation_id, operation, body_sha256))
            if operation == "server_remove":
                db.execute("INSERT INTO removal_receipt_expiry VALUES (?,?,?)",
                           (actor, operation_id, int(self.clock()) + REMOVAL_RECEIPT_SECONDS))
            return True, "accepted"

    def operation_receipt(self, actor, device, operation_id, expected_operation=None):
        with self._transaction() as db:
            removal = expected_operation == "server_remove"
            self._authorized(db, actor, device, require_live=not removal)
            row = db.execute("""SELECT op.state, op.operation, result.body, deadline.expires FROM operations op
                LEFT JOIN operation_results result ON result.actor=op.actor AND result.id=op.id
                LEFT JOIN removal_receipt_expiry deadline ON deadline.actor=op.actor AND deadline.id=op.id
                WHERE op.actor=? AND op.id=?""", (actor, operation_id)).fetchone()
            if (row is None or (expected_operation is not None and row["operation"] != expected_operation)
                    or (removal and (row["expires"] is None or row["expires"] <= int(self.clock())))):
                raise GrantError("operation_not_found")
            return {"state": row["state"], "operation": row["operation"], "body": row["body"]}

    def recover_interrupted_operations(self):
        """Close orphaned operation IDs after the exclusive executor starts."""
        with self._transaction() as db:
            db.execute("""INSERT INTO operation_results(actor,id,body)
                SELECT actor,id,'{"status":"unknown","reason":"executor_restarted"}'
                FROM operations WHERE state='accepted'""")
            return db.execute("UPDATE operations SET state='unknown' WHERE state='accepted'").rowcount

    def complete_operation(self, actor, operation_id, state, response=None):
        """An internal executor reports the outcome even after the actor is revoked."""
        if state not in ("succeeded", "failed", "rolled_back", "unknown"):
            raise ValueError("Invalid terminal state")
        with self._transaction() as db:
            cursor = db.execute("UPDATE operations SET state=? WHERE actor=? AND id=? AND state='accepted'",
                                (state, actor, operation_id))
            if cursor.rowcount != 1:
                raise GrantError("operation_not_pending")
            if response is not None:
                db.execute("INSERT INTO operation_results VALUES (?,?,?)", (actor, operation_id, response))
