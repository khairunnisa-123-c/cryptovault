"""
Test sederhana untuk semua modul CryptoVault.
Jalankan:  python -m pytest -q      (atau)      python tests/test_crypto.py
"""
import io
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from PIL import Image

from modules import (aes, des, des3, blowfish, rc4, chacha20, a51,
                     rsa, elgamal, ecc, dsa, dh, sha256, stego)

MSG = "Halo CryptoVault! Pesan rahasia 123 — ünïcödé 🔐"
LONG_MSG = "Kalimat panjang untuk uji multi-blok. " * 40   # ~1500 byte


def _raises(fn, *args):
    try:
        fn(*args)
    except Exception:
        return True
    return False


# ---------- Symmetric ----------
def _sym(mod, msg=MSG):
    key = mod.generate_key()
    enc = mod.encrypt_text(msg, key)
    assert mod.decrypt_text(enc, key) == msg
    assert enc != msg


def test_aes():       _sym(aes);      _sym(aes, LONG_MSG)
def test_des():       _sym(des)
def test_des3():      _sym(des3);     _sym(des3, LONG_MSG)
def test_blowfish():  _sym(blowfish)
def test_rc4():       _sym(rc4);      _sym(rc4, LONG_MSG)
def test_chacha20():  _sym(chacha20); _sym(chacha20, LONG_MSG)
def test_a51():       _sym(a51);      _sym(a51, LONG_MSG)


def test_wrong_key_fails():
    for mod in (aes, des, des3, blowfish, chacha20):
        k1, k2 = mod.generate_key(), mod.generate_key()
        enc = mod.encrypt_text(MSG, k1)
        try:
            out = mod.decrypt_text(enc, k2)
            assert out != MSG
        except Exception:
            pass


def test_empty_rejected():
    for mod in (aes, des, des3, blowfish, rc4, chacha20, a51):
        assert _raises(mod.encrypt_text, "", mod.generate_key())


def test_known_vectors():
    # RC4: Key="Key", Plaintext="Plaintext" -> BBF316E8D940AF0AD3
    assert rc4.rc4_crypt(b"Plaintext", b"Key").hex().upper() == "BBF316E8D940AF0AD3"
    # SHA-256("abc")
    assert sha256.hash_text("abc") == \
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


# ---------- Asymmetric ----------
def test_rsa():
    k = rsa.generate_key()
    enc = rsa.encrypt_text(MSG, k["public_key"])
    assert rsa.decrypt_text(enc, k["private_key"]) == MSG
    assert _raises(rsa.encrypt_text, "x" * 300, k["public_key"])


def test_elgamal():
    k = elgamal.generate_key()
    for m in (MSG, LONG_MSG):
        enc = elgamal.encrypt_text(m, k["public_key"])
        assert elgamal.decrypt_text(enc, k["private_key"]) == m
    k2 = elgamal.generate_key()
    enc = elgamal.encrypt_text(MSG, k["public_key"])
    assert _raises(elgamal.decrypt_text, enc, k2["private_key"])


def test_ecc():
    k = ecc.generate_key()
    for m in (MSG, LONG_MSG):
        enc = ecc.encrypt_text(m, k["public_key"])
        assert ecc.decrypt_text(enc, k["private_key"]) == m
    k2 = ecc.generate_key()
    enc = ecc.encrypt_text(MSG, k["public_key"])
    assert _raises(ecc.decrypt_text, enc, k2["private_key"])


def test_ecdsa():
    k = ecc.generate_key()
    sig = ecc.sign_text(MSG, k["private_key"])
    assert ecc.verify_text(MSG, sig, k["public_key"]) is True
    assert ecc.verify_text(MSG + "!", sig, k["public_key"]) is False


def test_ecdh():
    r = ecc.ecdh_simulate()
    assert r["match"]


# ---------- Hash / signature / key exchange ----------
def test_dsa():
    k = dsa.generate_key()
    sig = dsa.sign_text(MSG, k["private_key"])
    assert dsa.verify_text(MSG, sig, k["public_key"]) is True
    assert dsa.verify_text(MSG + "x", sig, k["public_key"]) is False


def test_sha256():
    h = sha256.hash_text(MSG)
    assert len(h) == 64
    assert sha256.verify(MSG.encode(), h)
    assert not sha256.verify(b"lain", h)
    assert sha256.avalanche_demo("abc")["diff_bits"] > 80


def test_dh():
    r = dh.simulate()
    assert r["match"]
    assert _raises(dh.shared_secret, 5, 1)


# ---------- Steganography ----------
def _cover(size=(120, 90)):
    img = Image.effect_noise(size, 40).convert("RGB")
    buf = io.BytesIO(); img.save(buf, "PNG")
    return buf.getvalue()


def test_stego_plain_and_password():
    cover = _cover()
    out = stego.embed_message(cover, MSG)
    assert stego.extract_message(out) == MSG

    out2 = stego.embed_message(cover, MSG, password="rahasia")
    assert stego.extract_message(out2, "rahasia") == MSG
    assert _raises(stego.extract_message, out2, "salah")
    assert _raises(stego.extract_message, out2)


def test_stego_capacity_and_clean_image():
    cover = _cover((20, 20))
    assert _raises(stego.embed_message, cover, "x" * 5000)
    assert _raises(stego.extract_message, cover)         # tidak ada pesan
    r = stego.compare_images(cover, stego.embed_message(cover, "hi"))
    assert r["psnr"] > 50


if __name__ == "__main__":
    fails = 0
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn(); print("PASS", name)
            except Exception as e:
                fails += 1; print("FAIL", name, "->", repr(e))
    sys.exit(1 if fails else 0)
