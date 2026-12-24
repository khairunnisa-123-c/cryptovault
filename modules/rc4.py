
import secrets
import base64
import json


# ==========================================
# RC4 STREAM CIPHER
# ==========================================

def generate_key():
    """Membuat secret key RC4 sepanjang 16 byte."""
    return secrets.token_bytes(16)


def rc4_crypt(data, key):
    """Proses enkripsi dan dekripsi RC4."""

    if not 1 <= len(key) <= 256:
        raise ValueError("Secret key RC4 harus 1-256 byte.")

    # Key Scheduling Algorithm (KSA)
    S = list(range(256))
    j = 0

    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]

    # Pseudo-Random Generation Algorithm (PRGA)
    i = 0
    j = 0
    result = bytearray()

    for byte in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256

        S[i], S[j] = S[j], S[i]

        k = S[(S[i] + S[j]) % 256]

        result.append(byte ^ k)

    return bytes(result)


def encrypt_text(plaintext, key):
    """Enkripsi plaintext menggunakan RC4."""

    if not plaintext:
        raise ValueError("Teks tidak boleh kosong.")

    plaintext_bytes = plaintext.encode("utf-8")

    encrypted = rc4_crypt(plaintext_bytes, key)

    result = {
        "algorithm": "RC4",
        "ciphertext": base64.b64encode(
            encrypted
        ).decode("utf-8")
    }

    return json.dumps(result, indent=4)


def decrypt_text(encrypted_data, key):
    """Dekripsi ciphertext menggunakan RC4."""

    if not key:
        raise ValueError("Secret key tidak boleh kosong.")

    data = json.loads(encrypted_data)

    if data.get("algorithm") != "RC4":
        raise ValueError("Format ciphertext bukan RC4.")

    ciphertext = base64.b64decode(
        data["ciphertext"],
        validate=True
    )

    decrypted = rc4_crypt(ciphertext, key)

    return decrypted.decode("utf-8")
