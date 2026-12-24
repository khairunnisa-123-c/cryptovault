# CryptoVault — Cryptography Learning Platform

Aplikasi pembelajaran kriptografi (UAS Kriptografi) berbasis Streamlit.
Mencakup **12 metode jurnal** + **aplikasi steganografi (LSB pada gambar)**.

## Cara menjalankan

```bash
python -m venv venv
venv\Scripts\activate          # Windows   (Linux/Mac: source venv/bin/activate)
pip install -r requirements.txt
streamlit run app.py
```

Jalankan test (opsional, sebagai bukti semua modul berfungsi):

```bash
python tests/test_crypto.py
```

## Cakupan metode

| Kategori | Metode | Menu | Modul |
|---|---|---|---|
| Block Cipher | AES-256-GCM | Symmetric Encryption | `modules/aes.py` |
| | Blowfish-CBC | Symmetric Encryption | `modules/blowfish.py` |
| | 3DES-CBC | Symmetric Encryption | `modules/des3.py` |
| Stream Cipher | RC4 | Symmetric Encryption | `modules/rc4.py` |
| | ChaCha20 | Symmetric Encryption | `modules/chacha20.py` |
| | A5/1 | Symmetric Encryption | `modules/a51.py` |
| Fungsi Utama | SHA-256 | Hash & Digital Signature | `modules/sha256.py` |
| | DSA | Hash & Digital Signature | `modules/dsa.py` |
| | Diffie-Hellman | Key Exchange | `modules/dh.py` |
| Dasar Matematika | RSA-2048 (OAEP) | Asymmetric Cryptography | `modules/rsa.py` |
| | ElGamal | Asymmetric Cryptography | `modules/elgamal.py` |
| | ECC (P-256: ECIES, ECDSA, ECDH) | Asymmetric / Signature / Key Exchange | `modules/ecc.py` |
| Bonus | DES (pembanding 3DES) | Symmetric Encryption | `modules/des.py` |
| Soal 2 | Steganografi LSB + enkripsi password opsional | Steganography | `modules/stego.py` |

## Struktur proyek

```
app.py              antarmuka Streamlit (UI generik, tanpa duplikasi per algoritma)
assets/style.css    tema tampilan
modules/            logika kriptografi (tiap algoritma satu file)
tests/              test otomatis semua modul
```

## Catatan keamanan

Aplikasi ini untuk **pembelajaran**. DES, 3DES, RC4, dan A5/1 sudah tidak aman;
ElGamal di sini versi *textbook* (tanpa padding). Jangan dipakai untuk melindungi data sungguhan.
