import hashlib
import hmac


def hash_bytes(data):
    """Hash SHA-256 dari bytes -> hex string (64 karakter)."""
    return hashlib.sha256(data).hexdigest()


def hash_text(text):
    """Hash SHA-256 dari teks (UTF-8)."""
    return hash_bytes(text.encode("utf-8"))


def verify(data, expected_hex):
    """Membandingkan hash data dengan hash yang diharapkan (constant-time)."""
    expected = expected_hex.strip().lower()

    if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
        raise ValueError("Hash SHA-256 harus 64 karakter heksadesimal.")

    return hmac.compare_digest(hash_bytes(data), expected)


def avalanche_demo(text):
    """
    Demonstrasi avalanche effect: ubah 1 bit pada input,
    hitung berapa bit output yang berubah.
    """
    original = text.encode("utf-8")

    if not original:
        raise ValueError("Teks tidak boleh kosong.")

    modified = bytearray(original)
    modified[0] ^= 0b00000001

    h1 = hashlib.sha256(original).digest()
    h2 = hashlib.sha256(bytes(modified)).digest()

    diff_bits = sum(bin(a ^ b).count("1") for a, b in zip(h1, h2))

    return {
        "hash_original": h1.hex(),
        "hash_modified": h2.hex(),
        "modified_text": bytes(modified).decode("utf-8", errors="replace"),
        "diff_bits": diff_bits,
        "total_bits": 256,
    }
