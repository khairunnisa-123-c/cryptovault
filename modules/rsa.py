import json
import base64

from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256

KEY_BITS = 2048


def max_message_bytes(key):
    """Batas pesan RSA-OAEP: k - 2*hLen - 2 (k = ukuran modulus dalam byte)."""
    k = (key.size_in_bits() + 7) // 8
    return k - 2 * SHA256.digest_size - 2


def generate_key():
    """Membuat pasangan public key dan private key RSA 2048-bit."""
    key = RSA.generate(KEY_BITS)

    return {
        "public_key": key.publickey().export_key().decode("utf-8"),
        "private_key": key.export_key().decode("utf-8"),
    }


def encrypt_text(plain_text, public_key):
    """Mengenkripsi teks menggunakan public key RSA (OAEP-SHA256)."""

    if not plain_text:
        raise ValueError("Teks tidak boleh kosong.")

    key = RSA.import_key(public_key)
    data = plain_text.encode("utf-8")
    limit = max_message_bytes(key)

    if len(data) > limit:
        raise ValueError(
            f"Pesan terlalu panjang untuk RSA ({len(data)} byte). "
            f"Maksimal {limit} byte per enkripsi. "
            "Untuk data besar gunakan enkripsi hybrid (RSA + AES)."
        )

    cipher = PKCS1_OAEP.new(key, hashAlgo=SHA256)

    return json.dumps({
        "algorithm": "RSA-OAEP-SHA256",
        "ciphertext": base64.b64encode(cipher.encrypt(data)).decode("utf-8")
    }, indent=4)


def decrypt_text(encrypted_text, private_key):
    """Mendekripsi ciphertext menggunakan private key RSA."""

    data = json.loads(encrypted_text)

    if data.get("algorithm") != "RSA-OAEP-SHA256":
        raise ValueError("Format ciphertext bukan RSA-OAEP-SHA256.")

    key = RSA.import_key(private_key)

    if not key.has_private():
        raise ValueError("Key yang diberikan bukan private key.")

    cipher = PKCS1_OAEP.new(key, hashAlgo=SHA256)
    encrypted_data = base64.b64decode(data["ciphertext"], validate=True)

    return cipher.decrypt(encrypted_data).decode("utf-8")
