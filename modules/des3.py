import base64
import json
import secrets

from Crypto.Cipher import DES3
from Crypto.Util.Padding import pad, unpad


def generate_key():
    """Membuat kunci 3DES (3-key, 24 byte) dengan parity yang valid."""
    while True:
        try:
            return DES3.adjust_key_parity(secrets.token_bytes(24))
        except ValueError:
            # Terjadi jika sub-key ada yang sama (degenerate) -> ulangi
            continue


def _check_key(key):
    if len(key) not in (16, 24):
        raise ValueError("Kunci 3DES harus berukuran 16 atau 24 byte.")


def _new_cipher(key, iv):
    try:
        key = DES3.adjust_key_parity(key)
        return DES3.new(key, DES3.MODE_CBC, iv)
    except ValueError as e:
        raise ValueError(f"Kunci 3DES tidak valid: {e}")


def encrypt_text(plaintext, key):
    """Mengenkripsi teks menggunakan 3DES-CBC."""

    if not plaintext:
        raise ValueError("Teks tidak boleh kosong.")

    _check_key(key)

    iv = secrets.token_bytes(DES3.block_size)
    cipher = _new_cipher(key, iv)

    ciphertext = cipher.encrypt(
        pad(plaintext.encode("utf-8"), DES3.block_size)
    )

    return json.dumps({
        "algorithm": "3DES-CBC",
        "iv": base64.b64encode(iv).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8")
    }, indent=4)


def decrypt_text(encrypted_data, key):
    """Mendekripsi ciphertext 3DES-CBC."""

    _check_key(key)

    data = json.loads(encrypted_data)

    if data.get("algorithm") != "3DES-CBC":
        raise ValueError("Format ciphertext bukan 3DES-CBC.")

    iv = base64.b64decode(data["iv"], validate=True)
    ciphertext = base64.b64decode(data["ciphertext"], validate=True)

    cipher = _new_cipher(key, iv)

    plaintext = unpad(cipher.decrypt(ciphertext), DES3.block_size)

    return plaintext.decode("utf-8")
