import base64
import json

from Crypto.PublicKey import DSA
from Crypto.Signature import DSS
from Crypto.Hash import SHA256


def generate_key():
    """Membuat pasangan kunci DSA 2048-bit (FIPS 186-3)."""
    key = DSA.generate(2048)

    return {
        "public_key": key.publickey().export_key().decode("utf-8"),
        "private_key": key.export_key().decode("utf-8"),
    }


def sign_text(message, private_key):
    """Menandatangani pesan (hash SHA-256) dengan private key DSA."""
    if not message:
        raise ValueError("Pesan tidak boleh kosong.")

    key = DSA.import_key(private_key)

    if not key.has_private():
        raise ValueError("Key yang diberikan bukan private key.")

    h = SHA256.new(message.encode("utf-8"))
    signature = DSS.new(key, "fips-186-3").sign(h)

    return json.dumps({
        "algorithm": "DSA-SHA256",
        "signature": base64.b64encode(signature).decode("utf-8"),
    }, indent=4)


def verify_text(message, signature_json, public_key):
    """Memverifikasi tanda tangan. Return True / False."""
    data = json.loads(signature_json)

    if data.get("algorithm") != "DSA-SHA256":
        raise ValueError("Format signature bukan DSA-SHA256.")

    key = DSA.import_key(public_key)
    signature = base64.b64decode(data["signature"], validate=True)

    h = SHA256.new(message.encode("utf-8"))

    try:
        DSS.new(key, "fips-186-3").verify(h, signature)
        return True
    except ValueError:
        return False
