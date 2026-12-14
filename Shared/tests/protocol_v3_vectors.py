from base64 import urlsafe_b64encode
from hashlib import blake2s, sha256
import hmac
from pathlib import Path
from struct import pack
import sys
from zlib import crc32

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305 as AEAD
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def sample(name):
    return sha256(b"synthetic/" + name.encode("ascii")).digest()


def b64(data):
    return urlsafe_b64encode(data).rstrip(b"=")


def mac(key, data):
    return hmac.digest(key, data, "sha256")


def derive(key, salt, info):
    return HKDF(SHA256(), 32, salt, info).derive(key)


def u16(n):
    return pack(">H", n)


def u32(n):
    return pack(">I", n)


def u64(n):
    return pack(">Q", n)


def attribute(kind, data):
    return u16(kind) + u16(len(data)) + data + bytes(-len(data) % 4)


def stun(kind, tx, attrs, key=None):
    prefix = u16(kind) + u16(len(attrs) + (36 if key else 0)) + cookie + tx + attrs
    return prefix + attribute(0x001c, mac(key, prefix)) if key else prefix


def address(kind, ip, port):
    return attribute(kind, b"\0\1" + u16(port ^ 0x2112) + u32(ip ^ 0x2112a442))


def identity(tx, payload, nonce):
    ephemeral = X25519PrivateKey.from_private_bytes(sample("user-" + tx.hex()))
    public = ephemeral.public_key().public_bytes_raw()
    key = derive(ephemeral.exchange(static.public_key()), server, b"miga/3/user/x25519" + public)
    aad = u16(len(realm)) + realm + nonce
    name = b64(public + AEAD(key).encrypt(tx, payload.ljust(96, b"\0"), aad))
    k = sha256(name + b":" + realm + b":" + password).digest()
    auth = attribute(6, name) + attribute(0x14, realm) + attribute(0x15, nonce)
    auth += attribute(0x8002, u16(2) + u16(0)) + attribute(0x1d, u16(2) + u16(0))
    return auth, k


def mix_key(chain, secret):
    prk = hmac.digest(chain, secret, blake2s)
    first = hmac.digest(prk, b"\1", blake2s)
    return first, hmac.digest(prk, first + b"\2", blake2s)


def noise(first, second):
    def digest(data):
        return blake2s(data).digest()

    def turn(chain, h, private, remote, plain):
        public = private.public_key().public_bytes_raw()
        h = digest(h + public)
        chain, key = mix_key(chain, private.exchange(remote))
        cipher = AEAD(key).encrypt(bytes(12), plain, h)
        return chain, digest(h + cipher), public + cipher

    chain = digest(b"Noise_NK_25519_ChaChaPoly_BLAKE2s")
    h = digest(digest(chain) + server)
    a = X25519PrivateKey.from_private_bytes(sample("initiator"))
    b = X25519PrivateKey.from_private_bytes(sample("responder"))
    chain, h, m1 = turn(chain, h, a, static.public_key(), first)
    _, h, m2 = turn(chain, h, b, a.public_key(), second)
    return m1, m2, h


def channel(payload):
    return u16(0x4123) + u16(len(payload)) + payload


def early(direction, salt, body):
    key = derive(personal, context, b"miga/3/early/" + direction + salt)
    header = channel(bytes(32 + len(body)))[:4]
    return header + salt + AEAD(key).encrypt(bytes(12), body, header + context + salt)


def protect(direction, sequence, plain):
    key = derive(root, transcript, b"miga/3/packet/" + direction)
    hp = derive(root, transcript, b"miga/3/hp/" + direction)
    header = channel(bytes(20 + len(plain)))[:4]
    pn = u32(sequence)
    aad = header + context + session + u64(1) + pn
    cipher = AEAD(key).encrypt(bytes(8) + pn, plain, aad)
    hidden = Cipher(algorithms.ChaCha20(hp, cipher[:16]), None).encryptor().update(pn)
    for bad in (aad[:-1] + bytes([aad[-1] ^ 1]), aad[:4] + bytes(32) + aad[36:]):
        try:
            AEAD(key).decrypt(bytes(8) + pn, cipher, bad)
        except InvalidTag:
            continue
        raise ValueError("accepted altered associated data")
    return header + hidden + cipher


cookie = bytes.fromhex("2112a442")
static = X25519PrivateKey.from_private_bytes(sample("static"))
server = static.public_key().public_bytes_raw()
personal, shared = sample("personal"), sample("shared")
client, session, attempt = [sample(label)[:16] for label in ("client", "session", "attempt")]
realm = b"turn.example.org"
password = b64(derive(personal, server, b"miga/turn/allocate/v1"))
peer = bytes.fromhex("c6336402") + u16(50000) + u16(3478)
iv = sample("nonce")[:12]
nonce = b"obMatJos2gAAA" + b64(iv + AEAD(sample("nonce-key")).encrypt(iv, u64(1000), peer))
tx0, tx, txb, txr = [sample(label)[:12] for label in ("initial", "allocate", "bind", "resume")]
transport = attribute(0x19, b"\x11\0\0\0")
initial = stun(3, tx0, transport)
challenge401 = stun(0x113, tx0, attribute(9, b"\0\0\4\1Unauthorized") + attribute(0x14, realm)
                    + attribute(0x15, nonce) + attribute(0x8002, u16(2) + u16(0)))
auth, integrity = identity(tx, b"\3\0" + client, nonce)
allocate = stun(3, tx, transport + auth, integrity)
success = stun(0x103, tx, address(0x16, 0xc0000201, 54000) + address(0x20, 0xc6336402, 50000)
               + attribute(0xd, u32(600)), integrity)
context = sha256(b"miga/3/alloc" + server + client + tx + success[-32:]).digest()
bind = stun(9, txb, attribute(0xc, u16(0x4123) + u16(0)) + address(0x12, 0xcb007103, 47000) + auth, integrity)
bound = stun(0x109, txb, b"", integrity)
addr = bytes.fromhex("0a000002")
secret, challenge = sample("secret"), sample("challenge")
caps = u16(7)
request = b"\3" + client + attempt + context + b"\1" + addr + caps
reply = session + u64(1) + attempt + secret + challenge + caps + b"\1" + addr + bytes.fromhex("0a420001")
m1, m2, transcript = noise(request, reply)
start = b"\1" + attempt + u16(len(m1)) + m1
proof = mac(personal, b"miga/3/hello" + server + client + context + start)
hello = early(b"c2s", sample("hello")[:16], start + proof)
hello_reply = early(b"s2c", sample("reply")[:16], b"\2" + attempt + u16(len(m2)) + m2)
root = derive(secret, transcript, b"miga/3/session" + context + client + session + u64(1) + attempt)
resume = derive(root, transcript, b"miga/3/resume")
token = sample("probe")[:16]
receipt = sample("receipt")[:16]
fields = attempt + u64(1)
new_attempt = sample("new")[:16]
resume_id = b"\3\1" + client + session + u64(1) + new_attempt
new_iv = sample("new-iv")[:12]
new_peer = bytes.fromhex("c6336402") + u16(50001) + u16(3478)
nonce = b"obMatJos2gAAA" + b64(new_iv + AEAD(sample("nonce-key")).encrypt(new_iv, u64(1010), new_peer))
resume_proof = mac(resume, b"miga/3/recover" + server + resume_id + nonce + txr)
resume_auth, resume_integrity = identity(txr, resume_id + resume_proof, nonce)
fingerprinted = success[:2] + u16(len(success) - 20 + 8) + success[4:]
fingerprinted += attribute(0x8028, u32(crc32(fingerprinted) ^ 0x5354554e))
vectors = dict(fingerprinted=fingerprinted, server=server, client=client, initial=initial, challenge401=challenge401,
               password=password, integrity=integrity, allocate=allocate, success=success,
               context=context, channel_bind=bind, channel_bound=bound, request_plain=request, response_plain=reply,
               noise1=m1, noise2=m2,
               transcript=transcript, hello_proof=proof, hello=hello, hello_reply=hello_reply, root=root,
               bind=protect(b"c2s", 1, b"\x10" + fields + challenge),
               prepared=protect(b"s2c", 1, b"\x11" + fields),
               probe=protect(b"c2s", 2, b"\x12" + fields + token),
               probe_reply=protect(b"s2c", 2, b"\x13" + fields + token + receipt),
               commit=protect(b"c2s", 3, b"\x14" + fields + token + receipt),
               committed=protect(b"s2c", 3, b"\x15" + fields + caps),
               resume_key=resume, resume_proof=resume_proof,
               resume_allocate=stun(3, txr, transport + resume_auth, resume_integrity))
expected = Path(__file__).with_name("ProtocolV3Vectors.txt")
result = "".join(f"{key}={value.hex()}\n" for key, value in vectors.items())
if sys.argv[1:] == ["--print"]:
    sys.stdout.write(result)
elif expected.read_text(encoding="ascii") != result:
    sys.exit("Protocol 3.0 vector mismatch")
else:
    print(f"Verified {len(vectors)} protocol 3.0 vectors")
