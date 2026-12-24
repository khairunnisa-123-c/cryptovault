"""
Steganografi gambar dengan metode LSB (Least Significant Bit).

Format data yang disisipkan (di LSB kanal R,G,B secara berurutan):
    MAGIC  (3 byte)  = b"CVS"
    FLAG   (1 byte)  = 0 (teks biasa) / 1 (dienkripsi AES-256-GCM dengan password)
    LENGTH (4 byte)  = panjang payload (big-endian)
    PAYLOAD
Output selalu PNG (lossless) agar bit LSB tidak rusak.
"""

import io
import math
import struct
import secrets

import numpy as np
from PIL import Image
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import scrypt

MAGIC = b"CVS"
HEADER_SIZE = 3 + 1 + 4


# ---------- util gambar ----------

def _load_rgb(image_bytes):
    try:
        img = Image.open(io.BytesIO(image_bytes))
        img.load()
    except Exception:
        raise ValueError("File bukan gambar yang valid.")

    return img.convert("RGB")


def capacity_bytes(image_bytes):
    """Kapasitas pesan maksimum (byte), sudah dikurangi header."""
    img = _load_rgb(image_bytes)
    w, h = img.size
    return (w * h * 3) // 8 - HEADER_SIZE


# ---------- enkripsi opsional ----------

def _encrypt(data, password):
    salt = secrets.token_bytes(16)
    key = scrypt(password.encode("utf-8"), salt, 32, N=2**14, r=8, p=1)
    cipher = AES.new(key, AES.MODE_GCM)
    ct, tag = cipher.encrypt_and_digest(data)
    return salt + cipher.nonce + tag + ct          # 16 + 16 + 16 + n


def _decrypt(blob, password):
    if len(blob) < 48:
        raise ValueError("Data terenkripsi rusak.")
    salt, nonce, tag, ct = blob[:16], blob[16:32], blob[32:48], blob[48:]
    key = scrypt(password.encode("utf-8"), salt, 32, N=2**14, r=8, p=1)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    try:
        return cipher.decrypt_and_verify(ct, tag)
    except ValueError:
        raise ValueError("Password salah atau data rusak.")


# ---------- embed / extract ----------

def embed_message(image_bytes, message, password=None):
    """Sisipkan pesan ke gambar. Return bytes PNG."""
    if not message:
        raise ValueError("Pesan tidak boleh kosong.")

    img = _load_rgb(image_bytes)

    payload = message.encode("utf-8")
    flag = 0

    if password:
        payload = _encrypt(payload, password)
        flag = 1

    blob = MAGIC + bytes([flag]) + struct.pack(">I", len(payload)) + payload

    pixels = np.array(img, dtype=np.uint8)
    flat = pixels.reshape(-1)

    if len(blob) * 8 > flat.size:
        max_bytes = flat.size // 8 - HEADER_SIZE
        raise ValueError(
            f"Pesan terlalu besar untuk gambar ini. Kapasitas maksimum sekitar {max_bytes} byte."
        )

    bits = np.unpackbits(np.frombuffer(blob, dtype=np.uint8))
    flat[:bits.size] = (flat[:bits.size] & 0xFE) | bits

    out = io.BytesIO()
    Image.fromarray(flat.reshape(pixels.shape), "RGB").save(out, format="PNG")

    return out.getvalue()


def extract_message(image_bytes, password=None):
    """Ambil pesan dari gambar stego."""
    img = _load_rgb(image_bytes)
    flat = np.array(img, dtype=np.uint8).reshape(-1)

    def read_bytes(start_byte, count):
        start_bit = start_byte * 8
        end_bit = start_bit + count * 8
        if end_bit > flat.size:
            raise ValueError("Tidak ditemukan pesan tersembunyi pada gambar ini.")
        return np.packbits(flat[start_bit:end_bit] & 1).tobytes()

    header = read_bytes(0, HEADER_SIZE)

    if header[:3] != MAGIC:
        raise ValueError("Tidak ditemukan pesan tersembunyi pada gambar ini.")

    flag = header[3]
    length = struct.unpack(">I", header[4:8])[0]

    if length > flat.size // 8 - HEADER_SIZE:
        raise ValueError("Data pesan rusak (panjang tidak valid).")

    payload = read_bytes(HEADER_SIZE, length)

    if flag == 1:
        if not password:
            raise ValueError("Pesan ini dienkripsi. Masukkan password.")
        payload = _decrypt(payload, password)

    try:
        return payload.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("Pesan tidak dapat didekode (data rusak).")


# ---------- analisis kualitas ----------

def compare_images(original_bytes, stego_bytes):
    """Hitung MSE, PSNR, dan gambar selisih (diperkuat) antara cover dan stego."""
    a = np.array(_load_rgb(original_bytes), dtype=np.int16)
    b = np.array(_load_rgb(stego_bytes), dtype=np.int16)

    if a.shape != b.shape:
        raise ValueError("Ukuran gambar berbeda.")

    diff = np.abs(a - b)
    mse = float(np.mean((a - b) ** 2))
    psnr = float("inf") if mse == 0 else 10 * math.log10(255 ** 2 / mse)

    diff_img = Image.fromarray((diff * 255).astype(np.uint8), "RGB")
    changed = int(np.count_nonzero(diff))

    return {"mse": mse, "psnr": psnr, "diff_image": diff_img, "changed_values": changed}
