import base64
import json
import secrets

from Crypto.PublicKey import ECC
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import HKDF
from Crypto.Hash import SHA256
from Crypto.Signature import DSS

CURVE = "P-256"


def generate_key():
    """Membuat pasangan kunci ECC pada kurva NIST P-256."""
    key = ECC.generate(curve=CURVE)

    return {
        "public_key": key.public_key().export_key(format="PEM"),
        "private_key": key.export_key(format="PEM"),
    }


def _derive_aes_key(shared_point_x, salt=b""):
    length = 32
    x_bytes = int(shared_point_x).to_bytes(length, "big")
    return HKDF(x_bytes, 32, salt, SHA256, context=b"CryptoVault-ECIES")


def _ecdh(private_key_obj, public_key_obj):
    point = public_key_obj.pointQ * private_key_obj.d
    return point.x


def encrypt_text(plain_text, public_key):
    """
    Enkripsi ECC dengan skema ECIES:
      1. buat key pair sementara (ephemeral)
      2. ECDH antara ephemeral private dan public key penerima
      3. HKDF -> kunci AES-256
      4. AES-256-GCM untuk mengenkripsi pesan
    """
    if not plain_text:
        raise ValueError("Teks tidak boleh kosong.")

    receiver = ECC.import_key(public_key)

    ephemeral = ECC.generate(curve=CURVE)
    shared_x = _ecdh(ephemeral, receiver)
    aes_key = _derive_aes_key(shared_x)

    cipher = AES.new(aes_key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(plain_text.encode("utf-8"))

    return json.dumps({
        "algorithm": "ECIES-P256-AES256GCM",
        "ephemeral_public": ephemeral.public_key().export_key(format="PEM"),
        "nonce": base64.b64encode(cipher.nonce).decode("utf-8"),
        "tag": base64.b64encode(tag).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
    }, indent=4)


def decrypt_text(encrypted_text, private_key):
    """Dekripsi ECIES menggunakan private key penerima."""
    data = json.loads(encrypted_text)

    if data.get("algorithm") != "ECIES-P256-AES256GCM":
        raise ValueError("Format ciphertext bukan ECIES-P256.")

    receiver = ECC.import_key(private_key)

    if not receiver.has_private():
        raise ValueError("Key yang diberikan bukan private key.")

    ephemeral_public = ECC.import_key(data["ephemeral_public"])

    shared_x = _ecdh(receiver, ephemeral_public)
    aes_key = _derive_aes_key(shared_x)

    nonce = base64.b64decode(data["nonce"], validate=True)
    tag = base64.b64decode(data["tag"], validate=True)
    ciphertext = base64.b64decode(data["ciphertext"], validate=True)

    cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)

    return cipher.decrypt_and_verify(ciphertext, tag).decode("utf-8")


# ---------- ECDSA (tanda tangan digital berbasis ECC) ----------

def sign_text(message, private_key):
    if not message:
        raise ValueError("Pesan tidak boleh kosong.")

    key = ECC.import_key(private_key)

    if not key.has_private():
        raise ValueError("Key yang diberikan bukan private key.")

    h = SHA256.new(message.encode("utf-8"))
    signature = DSS.new(key, "fips-186-3").sign(h)

    return json.dumps({
        "algorithm": "ECDSA-P256-SHA256",
        "signature": base64.b64encode(signature).decode("utf-8"),
    }, indent=4)


def verify_text(message, signature_json, public_key):
    data = json.loads(signature_json)

    if data.get("algorithm") != "ECDSA-P256-SHA256":
        raise ValueError("Format signature bukan ECDSA-P256.")

    key = ECC.import_key(public_key)
    signature = base64.b64decode(data["signature"], validate=True)
    h = SHA256.new(message.encode("utf-8"))

    try:
        DSS.new(key, "fips-186-3").verify(h, signature)
        return True
    except ValueError:
        return False


# ---------- ECDH (pertukaran kunci berbasis ECC) ----------

def ecdh_simulate():
    """Simulasi ECDH Alice <-> Bob pada P-256."""
    alice = ECC.generate(curve=CURVE)
    bob = ECC.generate(curve=CURVE)

    secret_alice = _ecdh(alice, bob.public_key())
    secret_bob = _ecdh(bob, alice.public_key())

    return {
        "alice_public": alice.public_key().export_key(format="PEM"),
        "bob_public": bob.public_key().export_key(format="PEM"),
        "alice_secret": hex(int(secret_alice)),
        "bob_secret": hex(int(secret_bob)),
        "match": int(secret_alice) == int(secret_bob),
        "derived_key": _derive_aes_key(secret_alice).hex(),
    }
