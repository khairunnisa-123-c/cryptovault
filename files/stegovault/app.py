from pathlib import Path

import streamlit as st

from modules import stego

st.set_page_config(page_title="StegoVault | Image Steganography",
                   page_icon="🖼️", layout="wide")

css_file = Path(__file__).parent / "assets" / "style.css"
if css_file.exists():
    st.markdown(f"<style>{css_file.read_text(encoding='utf-8')}</style>",
                unsafe_allow_html=True)


def show_code(text, language="text"):
    st.code(text, language=language, wrap_lines=True)


st.markdown("""
<div class="hero">
    <div class="hero-label">STEGOVAULT</div>
    <h1>Sembunyikan pesan di dalam gambar.</h1>
    <p>Aplikasi steganografi dengan metode LSB (Least Significant Bit)
    pada gambar PNG, dengan opsi enkripsi password AES-256-GCM.</p>
</div>
""", unsafe_allow_html=True)

tab_hide, tab_extract, tab_info = st.tabs(
    ["🙈 Sisipkan Pesan", "🔍 Ekstrak Pesan", "📘 Cara Kerja"])

# ---------------- Sisipkan ----------------
with tab_hide:
    cover_file = st.file_uploader("Gambar cover (PNG / JPG / BMP)",
                                  type=["png", "jpg", "jpeg", "bmp"],
                                  key="cover")

    if cover_file is not None:
        cover_bytes = cover_file.getvalue()

        try:
            cap = stego.capacity_bytes(cover_bytes)
            st.caption(f"Kapasitas maksimum gambar ini: **{cap:,} byte**")

            secret = st.text_area("Pesan rahasia", height=120, key="msg")
            pwd = st.text_input("Password (opsional, mengenkripsi pesan sebelum disisipkan)",
                                type="password", key="pwd_hide")

            if secret:
                used = len(secret.encode("utf-8"))
                st.progress(min(used / max(cap, 1), 1.0),
                            text=f"Pemakaian kapasitas: {used:,} / {cap:,} byte")

            if st.button("🙈 Sisipkan Pesan", type="primary", key="hide_btn"):
                if not secret.strip():
                    st.warning("Masukkan pesan terlebih dahulu.")
                else:
                    try:
                        with st.spinner("Menyisipkan pesan..."):
                            out = stego.embed_message(cover_bytes, secret, pwd or None)
                            stats = stego.compare_images(cover_bytes, out)
                        st.session_state.update(out=out, cover=cover_bytes, stats=stats)
                        st.success("Pesan berhasil disisipkan!")
                    except Exception as e:
                        st.error(f"Gagal menyisipkan pesan: {e}")
        except Exception as e:
            st.error(str(e))

    if "out" in st.session_state:
        stats = st.session_state["stats"]

        c1, c2 = st.columns(2)
        with c1:
            st.markdown("**Gambar asli**")
            st.image(st.session_state["cover"], width="stretch")
        with c2:
            st.markdown("**Gambar stego (berisi pesan)**")
            st.image(st.session_state["out"], width="stretch")

        m1, m2, m3 = st.columns(3)
        m1.metric("PSNR",
                  "∞ dB" if stats["psnr"] == float("inf") else f"{stats['psnr']:.2f} dB",
                  help="Di atas 40 dB: perbedaan tidak terlihat mata.")
        m2.metric("MSE", f"{stats['mse']:.5f}")
        m3.metric("Nilai warna berubah", f"{stats['changed_values']:,}")

        with st.expander("Lihat peta perbedaan (diperkuat 255×)"):
            st.image(stats["diff_image"], width="stretch")

        st.download_button("⬇ Download Gambar Stego (PNG)",
                           data=st.session_state["out"],
                           file_name="stego_image.png",
                           mime="image/png", type="primary", key="dl")

# ---------------- Ekstrak ----------------
with tab_extract:
    stego_file = st.file_uploader("Gambar stego (PNG)", type=["png", "bmp"],
                                  key="stego_file")
    pwd_ex = st.text_input("Password (jika pesan dienkripsi)",
                           type="password", key="pwd_extract")

    if st.button("🔍 Ekstrak Pesan", type="primary", key="extract_btn"):
        if stego_file is None:
            st.warning("Upload gambar stego terlebih dahulu.")
        else:
            try:
                message = stego.extract_message(stego_file.getvalue(), pwd_ex or None)
                st.success("Pesan berhasil diekstrak!")
                show_code(message)
            except Exception as e:
                st.error(str(e))

# ---------------- Info ----------------
with tab_info:
    st.markdown("""
### Metode LSB
Setiap piksel RGB punya 3 nilai warna (0–255). Mengubah **bit paling kanan (LSB)** hanya
mengubah warna sebesar 1/255, tidak terlihat oleh mata. Pesan diubah menjadi deretan bit
lalu ditanam satu bit per nilai warna.

Contoh: nilai `10110100` menyimpan bit `1` → menjadi `10110101`.

### Format data yang disisipkan
| Bagian | Ukuran | Isi |
|---|---|---|
| MAGIC | 3 byte | `CVS` (penanda bahwa gambar berisi pesan) |
| FLAG | 1 byte | 0 = teks biasa, 1 = terenkripsi password |
| LENGTH | 4 byte | panjang payload |
| PAYLOAD | n byte | pesan (UTF-8), atau salt + nonce + tag + ciphertext bila terenkripsi |

### Kapasitas
`kapasitas = (lebar × tinggi × 3) / 8 − 8` byte.
Contoh gambar 1000×1000 piksel ≈ 374.992 byte.

### Kenapa output harus PNG?
PNG bersifat **lossless**. JPG memakai kompresi yang mengubah nilai piksel sehingga bit LSB rusak
dan pesan hilang.

### Enkripsi opsional
Dengan password, pesan dienkripsi dulu memakai kunci hasil **scrypt** dan **AES-256-GCM**.
Penyerang yang berhasil mengekstrak bit LSB tetap hanya mendapat data acak, dan password salah
atau data diubah akan terdeteksi.

### Kualitas gambar
- **MSE**: rata-rata kuadrat selisih piksel asli vs stego (makin kecil makin baik).
- **PSNR**: 10·log₁₀(255² / MSE). Di atas 40 dB umumnya tidak terlihat mata.

### Keterbatasan
- LSB tidak tahan terhadap kompresi, resize, atau crop pada gambar stego.
- Tanpa password, siapa pun yang tahu metodenya bisa mengekstrak pesan.
- Gambar RGBA diubah ke RGB (transparansi hilang).
""")
