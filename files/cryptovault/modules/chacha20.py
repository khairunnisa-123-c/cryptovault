import base64
import json
import secrets

from Crypto.Cipher import ChaCha20


def generate_key():
    """Membuat kunci ChaCha20 sepanjang 32 byte (256-bit)."""
    return secrets.token_bytes(32)


def encrypt_text(plaintext, key):
    """Mengenkripsi teks menggunakan ChaCha20 (nonce 96-bit, RFC 7539)."""

    if not plaintext:
        raise ValueError("Teks tidak boleh kosong.")

    if len(key) != 32:
        raise ValueError("Kunci ChaCha20 harus berukuran 32 byte.")

    nonce = secrets.token_bytes(12)

    cipher = ChaCha20.new(key=key, nonce=nonce)
    ciphertext = cipher.encrypt(plaintext.encode("utf-8"))

    return json.dumps({
        "algorithm": "ChaCha20",
        "nonce": base64.b64encode(nonce).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8")
    }, indent=4)


def decrypt_text(encrypted_data, key):
    """Mendekripsi ciphertext ChaCha20."""

    if len(key) != 32:
        raise ValueError("Kunci ChaCha20 harus berukuran 32 byte.")

    data = json.loads(encrypted_data)

    if data.get("algorithm") != "ChaCha20":
        raise ValueError("Format ciphertext bukan ChaCha20.")

    nonce = base64.b64decode(data["nonce"], validate=True)
    ciphertext = base64.b64decode(data["ciphertext"], validate=True)

    if len(nonce) != 12:
        raise ValueError("Nonce ChaCha20 harus 12 byte.")

    cipher = ChaCha20.new(key=key, nonce=nonce)

    return cipher.decrypt(ciphertext).decode("utf-8")
