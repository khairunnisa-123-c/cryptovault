
import json
import base64
import secrets


# ==========================================
# A5/1 STREAM CIPHER
# ==========================================

R1_LEN = 19
R2_LEN = 22
R3_LEN = 23

R1_TAPS = (13, 16, 17, 18)
R2_TAPS = (20, 21)
R3_TAPS = (7, 20, 21, 22)


def generate_key():
    """Membuat secret key A5/1 sepanjang 64-bit."""
    return secrets.token_bytes(8)


def majority(x, y, z):
    """Menghitung majority function."""
    return (x & y) | (x & z) | (y & z)


def clock_register(register, taps, length):
    """Menggeser register dan menghitung feedback."""
    feedback = 0

    for tap in taps:
        feedback ^= (register >> tap) & 1

    register = ((register << 1) & ((1 << length) - 1))
    register |= feedback

    return register


def initialize_a51(key, frame_number):
    """Inisialisasi tiga LFSR menggunakan key dan frame number."""

    if len(key) != 8:
        raise ValueError("A5/1 membutuhkan key 64-bit (8 byte).")

    r1 = 0
    r2 = 0
    r3 = 0

    # Memasukkan 64-bit secret key
    for i in range(64):

        bit = (key[i // 8] >> (i % 8)) & 1

        r1 = clock_register(r1, R1_TAPS, R1_LEN)
        r2 = clock_register(r2, R2_TAPS, R2_LEN)
        r3 = clock_register(r3, R3_TAPS, R3_LEN)

        r1 ^= bit
        r2 ^= bit
        r3 ^= bit

    # Memasukkan 22-bit frame number
    for i in range(22):

        bit = (frame_number >> i) & 1

        r1 = clock_register(r1, R1_TAPS, R1_LEN)
        r2 = clock_register(r2, R2_TAPS, R2_LEN)
        r3 = clock_register(r3, R3_TAPS, R3_LEN)

        r1 ^= bit
        r2 ^= bit
        r3 ^= bit

    # 100 siklus clocking awal
    for _ in range(100):

        c1 = (r1 >> 8) & 1
        c2 = (r2 >> 10) & 1
        c3 = (r3 >> 10) & 1

        m = majority(c1, c2, c3)

        if c1 == m:
            r1 = clock_register(r1, R1_TAPS, R1_LEN)

        if c2 == m:
            r2 = clock_register(r2, R2_TAPS, R2_LEN)

        if c3 == m:
            r3 = clock_register(r3, R3_TAPS, R3_LEN)

    return r1, r2, r3


def generate_keystream(key, frame_number, length):
    """Menghasilkan keystream sepanjang data yang dibutuhkan."""

    r1, r2, r3 = initialize_a51(key, frame_number)

    keystream = bytearray()

    for _ in range(length):

        output_byte = 0

        for bit_position in range(8):

            output_bit = (
                ((r1 >> 18) & 1)
                ^ ((r2 >> 21) & 1)
                ^ ((r3 >> 22) & 1)
            )

            output_byte |= output_bit << (7 - bit_position)

            c1 = (r1 >> 8) & 1
            c2 = (r2 >> 10) & 1
            c3 = (r3 >> 10) & 1

            m = majority(c1, c2, c3)

            if c1 == m:
                r1 = clock_register(r1, R1_TAPS, R1_LEN)

            if c2 == m:
                r2 = clock_register(r2, R2_TAPS, R2_LEN)

            if c3 == m:
                r3 = clock_register(r3, R3_TAPS, R3_LEN)

        keystream.append(output_byte)

    return bytes(keystream)


def encrypt_text(plaintext, key):
    """Enkripsi plaintext menggunakan A5/1."""

    if not plaintext:
        raise ValueError("Teks tidak boleh kosong.")

    if len(key) != 8:
        raise ValueError("Secret key harus sepanjang 8 byte.")

    plaintext_bytes = plaintext.encode("utf-8")

    frame_number = secrets.randbelow(1 << 22)

    keystream = generate_keystream(
        key,
        frame_number,
        len(plaintext_bytes)
    )

    ciphertext = bytes(
        p ^ k for p, k in zip(plaintext_bytes, keystream)
    )

    result = {
        "algorithm": "A5/1",
        "frame_number": frame_number,
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8")
    }

    return json.dumps(result, indent=4)


def decrypt_text(encrypted_data, key):
    """Dekripsi ciphertext menggunakan A5/1."""

    if len(key) != 8:
        raise ValueError("Secret key harus sepanjang 8 byte.")

    data = json.loads(encrypted_data)

    if data.get("algorithm") != "A5/1":
        raise ValueError("Format ciphertext bukan A5/1.")

    frame_number = data["frame_number"]

    if not isinstance(frame_number, int) or not 0 <= frame_number < (1 << 22):
        raise ValueError("Frame number tidak valid.")

    ciphertext = base64.b64decode(
        data["ciphertext"],
        validate=True
    )

    keystream = generate_keystream(
        key,
        frame_number,
        len(ciphertext)
    )

    plaintext_bytes = bytes(
        c ^ k for c, k in zip(ciphertext, keystream)
    )

    return plaintext_bytes.decode("utf-8")
