import json
import secrets

from .dh_params import P, G, Q

# Satu blok pesan = 1 byte penanda (0x01) + maks 254 byte data,
# sehingga angka m selalu < p dan leading zero tidak hilang.
CHUNK_SIZE = 254
BLOCK_LEN = (P.bit_length() + 7) // 8  # 256 byte


def generate_key():
    """
    Membuat pasangan kunci ElGamal.
    private key x ; public key y = g^x mod p
    """
    x = secrets.randbelow(Q - 2) + 2
    y = pow(G, x, P)

    public_key = json.dumps({"p": hex(P), "g": G, "y": hex(y)}, indent=2)
    private_key = json.dumps({"p": hex(P), "g": G, "x": hex(x)}, indent=2)

    return {"public_key": public_key, "private_key": private_key}


def _load_public(public_key):
    data = json.loads(public_key)
    p, g, y = int(data["p"], 16), int(data["g"]), int(data["y"], 16)

    if p != P or g != G:
        raise ValueError("Parameter (p, g) tidak dikenali. Gunakan key dari aplikasi ini.")
    if not 2 <= y <= p - 2:
        raise ValueError("Public key tidak valid.")

    return y


def _load_private(private_key):
    data = json.loads(private_key)
    p, g, x = int(data["p"], 16), int(data["g"]), int(data["x"], 16)

    if p != P or g != G:
        raise ValueError("Parameter (p, g) tidak dikenali. Gunakan key dari aplikasi ini.")
    if not 2 <= x <= Q:
        raise ValueError("Private key tidak valid.")

    return x


def encrypt_text(plain_text, public_key):
    """
    Enkripsi ElGamal per blok:
        k  = acak
        c1 = g^k mod p
        c2 = m * y^k mod p
    """
    if not plain_text:
        raise ValueError("Teks tidak boleh kosong.")

    y = _load_public(public_key)
    data = plain_text.encode("utf-8")

    blocks = []

    for i in range(0, len(data), CHUNK_SIZE):
        chunk = b"\x01" + data[i:i + CHUNK_SIZE]
        m = int.from_bytes(chunk, "big")

        k = secrets.randbelow(Q - 2) + 2
        c1 = pow(G, k, P)
        c2 = (m * pow(y, k, P)) % P

        blocks.append({"c1": hex(c1), "c2": hex(c2)})

    return json.dumps({"algorithm": "ElGamal", "blocks": blocks}, indent=4)


def decrypt_text(encrypted_text, private_key):
    """
    Dekripsi ElGamal per blok:
        s = c1^x mod p
        m = c2 * s^-1 mod p
    """
    x = _load_private(private_key)
    data = json.loads(encrypted_text)

    if data.get("algorithm") != "ElGamal":
        raise ValueError("Format ciphertext bukan ElGamal.")

    result = bytearray()

    for block in data["blocks"]:
        c1 = int(block["c1"], 16)
        c2 = int(block["c2"], 16)

        if not 1 <= c1 < P or not 1 <= c2 < P:
            raise ValueError("Ciphertext tidak valid.")

        s = pow(c1, x, P)
        m = (c2 * pow(s, -1, P)) % P

        chunk = m.to_bytes(BLOCK_LEN, "big").lstrip(b"\x00")

        if not chunk or chunk[0] != 0x01:
            raise ValueError("Dekripsi gagal: private key salah atau data rusak.")

        result.extend(chunk[1:])

    return bytes(result).decode("utf-8")
