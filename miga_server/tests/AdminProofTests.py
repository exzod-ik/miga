import base64
from dataclasses import replace
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from admin_proof import ChallengeBook, DeviceRequest, ProofError


def encode(binary):
    return base64.urlsafe_b64encode(binary).decode("ascii").rstrip("=")


import ctypes
from admin_proof import _crypto

def sign_test(seed, message):
    lib = _crypto()
    lib.EVP_PKEY_new_raw_private_key.argtypes = lib.EVP_PKEY_new_raw_public_key.argtypes
    lib.EVP_PKEY_new_raw_private_key.restype = ctypes.c_void_p
    lib.EVP_DigestSignInit.argtypes = [ctypes.c_void_p] * 5
    lib.EVP_DigestSignInit.restype = ctypes.c_int
    lib.EVP_DigestSign.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t),
                                  ctypes.c_char_p, ctypes.c_size_t]
    lib.EVP_DigestSign.restype = ctypes.c_int
    key = lib.EVP_PKEY_new_raw_private_key(lib.OBJ_sn2nid(b"ED25519"), None, seed, len(seed))
    context = lib.EVP_MD_CTX_new()
    try:
        assert key and context and lib.EVP_DigestSignInit(context, None, None, None, key) == 1
        signature = ctypes.create_string_buffer(64)
        length = ctypes.c_size_t(len(signature))
        assert lib.EVP_DigestSign(context, signature, ctypes.byref(length), message, len(message)) == 1
        return signature.raw[:length.value]
    finally:
        lib.EVP_MD_CTX_free(context)
        lib.EVP_PKEY_free(key)

class ProofTests(unittest.TestCase):
    def setUp(self):
        self.seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        public = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        self.request = DeviceRequest("vps-a", encode(public), "submit", "12" * 16, b'{"invitation":"A"}')
        self.now = 10
        self.book = ChallengeBook("vps-a", clock=lambda: self.now, capacity=1)

    def sign(self, request, challenge):
        return encode(sign_test(self.seed, request.transcript(challenge)))

    def test_exact_request_and_no_replay(self):
        req = self.request
        challenge = self.book.issue(req)
        signature = self.sign(req, challenge)
        for forged in [replace(req, body=b'{"invitation":"B"}'), replace(req, device=encode(bytes(32))),
                       replace(req, operation="approve"), replace(req, installation="vps-b"),
                       replace(req, request_id="34" * 16)]:
            with self.assertRaises(ProofError):
                self.book.verify(forged, challenge, signature)
        with self.assertRaisesRegex(ProofError, "invalid_device_proof"):
            self.book.verify(req, challenge, encode(bytes(64)))
        self.book.verify(req, challenge, signature)
        with self.assertRaisesRegex(ProofError, "challenge_unavailable"):
            self.book.verify(req, challenge, signature)

    def test_expiry_capacity_and_process_restart(self):
        req = self.request
        challenge = self.book.issue(req)
        with self.assertRaisesRegex(ProofError, "challenge_capacity"):
            self.book.issue(req)
        self.now += 30
        signature = self.sign(req, challenge)
        with self.assertRaisesRegex(ProofError, "challenge_unavailable"):
            self.book.verify(req, challenge, signature)
        self.assertNotEqual(self.book.issue(req), challenge)
        with self.assertRaisesRegex(ProofError, "challenge_unavailable"):
            ChallengeBook("vps-a").verify(req, challenge, signature)


if __name__ == "__main__":
    unittest.main()
