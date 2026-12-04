"""Verify an administrative request before passing it to the grant store.

The TLS endpoint must authenticate the installation to the client. Verifying a
device signature here does not authorize a grant: that check belongs in the
same transaction as the operation.
"""
import base64
from collections import OrderedDict
from dataclasses import dataclass
import ctypes
from functools import lru_cache
import hashlib
import json
import re
import secrets
import threading
import time

DOMAIN = b"MIGA-ADMIN-REQUEST-1\n"
MAX_BODY = 16384
HEX_ID = re.compile(r"[0-9a-f]{32}")


class ProofError(Exception):
    pass


def decode_fixed(value, length):
    if not isinstance(value, str) or len(value) != (length * 8 + 5) // 6 or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ProofError("invalid_proof_encoding")
    try:
        decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except ValueError as e:
        raise ProofError("invalid_proof_encoding") from e
    if len(decoded) != length or base64.urlsafe_b64encode(decoded).decode().rstrip("=") != value:
        raise ProofError("invalid_proof_encoding")
    return decoded


@dataclass(frozen=True)
class DeviceRequest:
    installation: str
    device: str
    operation: str
    request_id: str
    body: bytes

    def transcript(self, challenge):
        # Body bytes are hashed/validated by the caller after proof. JSON is only
        # used for the fixed outer tuple; no floating point or map ordering.
        if not isinstance(self.body, bytes) or len(self.body) > MAX_BODY:
            raise ProofError("invalid_request_body")
        if not isinstance(self.request_id, str) or not isinstance(self.operation, str) or not HEX_ID.fullmatch(self.request_id) or not re.fullmatch(r"[a-z_]{1,32}", self.operation):
            raise ProofError("invalid_request_context")
        fields = (self.installation, self.device, self.operation, self.request_id, challenge)
        if not all(isinstance(field, str) and 0 < len(field) <= 128 for field in fields):
            raise ProofError("invalid_request_context")
        return DOMAIN + json.dumps(fields, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n" + hashlib.sha256(self.body).hexdigest().encode("ascii")


def verify_ed25519(public, signature, transcript):
    if len(public) != 32 or len(signature) != 64:
        raise ProofError("invalid_proof_encoding")
    lib = _crypto()
    key = lib.EVP_PKEY_new_raw_public_key(lib.OBJ_sn2nid(b"ED25519"), None, public, len(public))
    context = lib.EVP_MD_CTX_new()
    try:
        if not key or not context or lib.EVP_DigestVerifyInit(context, None, None, None, key) != 1:
            raise ProofError("proof_verifier_unavailable")
        if lib.EVP_DigestVerify(context, signature, len(signature), transcript, len(transcript)) != 1:
            raise ProofError("invalid_device_proof")
    finally:
        if context:
            lib.EVP_MD_CTX_free(context)
        if key:
            lib.EVP_PKEY_free(key)


@lru_cache(maxsize=1)
def _crypto():
    from ctypes.util import find_library
    path = find_library("crypto")
    if path is None:
        raise ProofError("proof_verifier_unavailable")
    try:
        lib = ctypes.CDLL(path)
        lib.OBJ_sn2nid.argtypes = [ctypes.c_char_p]
        lib.OBJ_sn2nid.restype = ctypes.c_int
        lib.EVP_PKEY_new_raw_public_key.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
        lib.EVP_PKEY_new_raw_public_key.restype = ctypes.c_void_p
        lib.EVP_PKEY_free.argtypes = [ctypes.c_void_p]
        lib.EVP_PKEY_free.restype = None
        lib.EVP_MD_CTX_new.argtypes = []
        lib.EVP_MD_CTX_new.restype = ctypes.c_void_p
        lib.EVP_MD_CTX_free.argtypes = [ctypes.c_void_p]
        lib.EVP_MD_CTX_free.restype = None
        lib.EVP_DigestVerifyInit.argtypes = [ctypes.c_void_p] * 5
        lib.EVP_DigestVerifyInit.restype = ctypes.c_int
        lib.EVP_DigestVerify.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t]
        lib.EVP_DigestVerify.restype = ctypes.c_int
    except (OSError, AttributeError, TypeError) as e:
        raise ProofError("proof_verifier_unavailable") from e
    return lib


class ChallengeBook:
    def __init__(self, installation, clock=time.monotonic, capacity=512):
        self.installation = installation
        self.clock = clock
        self.capacity = capacity
        self.challenges = OrderedDict()
        self.lock = threading.Lock()

    def issue(self, request):
        if request.installation != self.installation:
            raise ProofError("installation_mismatch")
        decode_fixed(request.device, 32)
        challenge = secrets.token_hex(32)
        transcript = request.transcript(challenge)
        with self.lock:
            now = self.clock()
            while self.challenges and next(iter(self.challenges.values()))[0] <= now:
                self.challenges.popitem(last=False)
            if len(self.challenges) >= self.capacity:
                raise ProofError("challenge_capacity")
            self.challenges[challenge] = (now + 30, transcript)
        return challenge

    def verify(self, request, challenge, signature):
        if request.installation != self.installation:
            raise ProofError("installation_mismatch")
        if not isinstance(challenge, str) or not re.fullmatch(r"[0-9a-f]{64}", challenge):
            raise ProofError("invalid_challenge")
        transcript = request.transcript(challenge)
        with self.lock:
            entry = self.challenges.get(challenge)
            if entry is None or entry[0] <= self.clock() or entry[1] != transcript:
                raise ProofError("challenge_unavailable")
        verify_ed25519(decode_fixed(request.device, 32), decode_fixed(signature, 64), transcript)
        with self.lock:
            if self.challenges.get(challenge) is not entry or entry[0] <= self.clock():
                raise ProofError("challenge_unavailable")
            del self.challenges[challenge]
