# StegoVault — Steganografi Gambar (LSB)

Aplikasi Streamlit untuk menyembunyikan teks di dalam gambar dengan metode LSB,
dengan opsi enkripsi password (scrypt + AES-256-GCM).

```bash
pip install -r requirements.txt
streamlit run app.py
python tests/test_stego.py     # test (opsional)
```

Struktur: `app.py` (UI), `modules/stego.py` (logika LSB), `tests/` (test).
