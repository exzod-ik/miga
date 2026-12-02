"""Authenticated grant RPC. The listener is responsible for pinned TLS and input limits."""
from dataclasses import dataclass
import hashlib
import json
import re

from admin_proof import ChallengeBook, DeviceRequest, ProofError, decode_fixed

ID = re.compile(r"[0-9a-f]{32}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")


class RequestError(Exception):
    pass


def parse_fields(raw, fields):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise RequestError("duplicate_field")
            result[key] = value
        return result

    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    except (ValueError, RecursionError) as err:
        raise RequestError("invalid_body") from err
    if not isinstance(data, dict) or set(data) != fields:
        raise RequestError("invalid_fields")
    return data


def identifier(value):
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise RequestError("invalid_id")
    return value


@dataclass(frozen=True)
class AdminRPC:
    store: object
    challenges: ChallengeBook
    vpn_operations: object = None
    host_operations: object = None

    @classmethod
    def create(cls, store, vpn_operations=None, host_operations=None):
        return cls(store, ChallengeBook(store.installation), vpn_operations, host_operations)

    def _body(self, req):
        fields = {
            "invite_issue": {"actor"},
            "invite_submit": {"invitation", "token", "label"},
            "invite_status": {"request"},
            "invite_request_cancel": {"request"},
            "invite_active": {"actor"},
            "invite_pending": {"actor", "invitation"},
            "invite_decide": {"actor", "request", "device", "approve"},
            "invite_cancel": {"actor", "invitation"},
            "grant_list": {"actor"},
            "grant_revoke": {"actor", "target"},
        }.get(req.operation)
        if fields is None:
            raise RequestError("unsupported_operation")
        body = parse_fields(req.body, fields)
        for key in fields & {"actor", "invitation", "request", "target"}:
            identifier(body[key])
        if req.operation == "invite_submit":
            if not isinstance(body["token"], str) or not TOKEN.fullmatch(body["token"]):
                raise RequestError("invalid_token")
            label = body["label"]
            if not isinstance(label, str) or not 1 <= len(label) <= 80 or not label.isprintable():
                raise RequestError("invalid_label")
        if req.operation == "invite_decide":
            decode_fixed(body["device"], 32)
            if not isinstance(body["approve"], bool):
                raise RequestError("invalid_decision")
        return body

    def challenge(self, req):
        challenge = self.challenges.issue(req)
        return {"challenge": challenge}

    def execute(self, req, challenge, signature):
        if not isinstance(req, DeviceRequest):
            raise ProofError("invalid_request_context")
        self.challenges.verify(req, challenge, signature)
        if self.host_operations is not None:
            from admin_host_ops import FIELDS
            if req.operation == "server_remove_receipt":
                return self.host_operations.execute(self.store, req)
            self.store.require_live()
            self.host_operations.identity.require(self.store.installation)
            if req.operation in FIELDS:
                return self.host_operations.execute(self.store, req)
        if self.vpn_operations is not None:
            from admin_vpn_ops import FIELDS
            if req.operation in FIELDS:
                return self.vpn_operations.execute(self.store, req)
        body = self._body(req)
        actor = body.get("actor")
        device = req.device
        store = self.store
        record = req.request_id, hashlib.sha256(req.body).hexdigest()
        if req.operation == "invite_issue":
            return store.issue(actor, device, *record)
        if req.operation == "invite_submit":
            return store.submit(body["invitation"], body["token"], device, body["label"], *record)
        if req.operation == "invite_status":
            return store.status(body["request"], device)
        if req.operation == "invite_request_cancel":
            return store.cancel_request(body["request"], device)
        if req.operation == "invite_active":
            return store.active_invitations(actor, device)
        if req.operation == "invite_pending":
            return store.pending(actor, device, body["invitation"])
        if req.operation == "invite_decide":
            return store.decide(actor, device, body["request"], body["device"], body["approve"], record)
        if req.operation == "invite_cancel":
            store.cancel(actor, device, body["invitation"], record)
            return {"ok": True}
        if req.operation == "grant_list":
            return store.list_grants(actor, device)
        store.revoke(actor, device, body["target"], record)
        return {"ok": True}
