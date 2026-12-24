import base64
import io
import json
import time
from pathlib import Path

import pandas as pd
import streamlit as st

from modules import (
    aes, blowfish, des, des3, rc4, chacha20, a51,
    rsa, elgamal, ecc, dsa, dh, sha256, stego,
)

BASE_DIR = Path(__file__).parent

# ==========================================
# KONFIGURASI APLIKASI
# ==========================================

st.set_page_config(
    page_title="CryptoVault | Cryptography Platform",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded",
)

css_file = BASE_DIR / "assets" / "style.css"
if css_file.exists():
    st.markdown(f"<style>{css_file.read_text(encoding='utf-8')}</style>",
                unsafe_allow_html=True)


# ==========================================
# HELPER UMUM
# ==========================================

def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("utf-8")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.strip(), validate=True)


def short_hex(value, head=24, tail=12) -> str:
    """Potong bilangan/hex yang sangat panjang supaya enak dibaca."""
    h = value if isinstance(value, str) else hex(value)
    return h if len(h) <= head + tail + 3 else f"{h[:head]}…{h[-tail:]}"


def show_code(text: str, language: str = "json"):
    st.code(text, language=language, wrap_lines=True)


# Bagian pendukung di depan ciphertext: (nama, panjang dalam byte)
LAYOUT = {
    "AES-256-GCM": [("nonce", 16), ("tag", 16)],
    "Blowfish-CBC": [("iv", 8)],
    "3DES-CBC": [("iv", 8)],
    "DES-CBC": [("iv", 8)],
    "RC4": [],
    "ChaCha20": [("nonce", 12)],
    "A5/1": [("frame_number", 3)],
}


def pack(package: str) -> str:
    """Gabungkan paket JSON menjadi satu baris Base64."""
    d = json.loads(package)
    raw = b""
    for field, size in LAYOUT[d["algorithm"]]:
        if field == "frame_number":
            raw += d[field].to_bytes(size, "big")
        else:
            raw += b64d(d[field])
    return b64e(raw + b64d(d["ciphertext"]))


def unpack(text: str, algorithm: str) -> str:
    """Potong satu baris Base64 kembali menjadi paket JSON untuk modul cipher."""
    raw = b64d(text)
    d = {"algorithm": algorithm}
    for field, size in LAYOUT[algorithm]:
        part, raw = raw[:size], raw[size:]
        if len(part) != size or not raw:
            raise ValueError("Teks terenkripsi tidak lengkap.")
        d[field] = int.from_bytes(part, "big") if field == "frame_number" else b64e(part)
    d["ciphertext"] = b64e(raw)
    return json.dumps(d)


def show_num(value):
    """Angka kecil ditampilkan desimal, angka besar dipotong dalam hex."""
    show_code(str(value) if value < 10**12 else short_hex(value), language="text")


def parse_int(text, name):
    try:
        return int(text.strip(), 0)
    except ValueError:
        raise ValueError(f"{name} harus berupa bilangan bulat.")


# ==========================================
# KOMPONEN UI GENERIK
# ==========================================

def render_symmetric(prefix, mod, info, key_hint, warning=None):
    """UI enkripsi/dekripsi untuk semua cipher simetris (satu fungsi, banyak algoritma)."""

    st.info(info)
    if warning:
        st.warning(warning)

    # ---------- Enkripsi ----------
    st.subheader("Enkripsi")

    plaintext = st.text_area(
        "Plaintext",
        placeholder="Masukkan teks yang ingin dienkripsi...",
        height=120,
        key=f"{prefix}_plaintext",
    )

    key_mode = st.radio(
        "Sumber key",
        ["Generate otomatis", "Gunakan key sendiri (Base64)"],
        horizontal=True,
        key=f"{prefix}_keymode",
    )

    custom_key = ""
    if key_mode != "Generate otomatis":
        custom_key = st.text_input(
            f"Secret Key (Base64) — {key_hint}",
            key=f"{prefix}_custom_key",
        )

    if st.button("🔒 Encrypt", type="primary", key=f"{prefix}_enc_btn"):
        if not plaintext.strip():
            st.warning("Masukkan teks terlebih dahulu.")
        else:
            try:
                if key_mode == "Generate otomatis":
                    key = mod.generate_key()
                else:
                    key = b64d(custom_key)

                st.session_state[f"{prefix}_enc"] = pack(mod.encrypt_text(plaintext, key))
                st.session_state[f"{prefix}_key"] = b64e(key)
                st.success("Teks berhasil dienkripsi!")
            except Exception as e:
                st.error(f"Enkripsi gagal: {e}")

    if f"{prefix}_enc" in st.session_state:
        st.markdown("**Teks terenkripsi**")
        show_code(st.session_state[f"{prefix}_enc"], language="text")
        st.markdown("**Secret Key (Base64)**")
        show_code(st.session_state[f"{prefix}_key"], language="text")

        c1, c2 = st.columns(2)
        with c1:
            st.download_button("⬇ Download Ciphertext",
                               data=st.session_state[f"{prefix}_enc"],
                               file_name=f"{prefix}_ciphertext.txt",
                               mime="text/plain",
                               width="stretch",
                               key=f"{prefix}_dl_ct")
        with c2:
            st.download_button("⬇ Download Secret Key",
                               data=st.session_state[f"{prefix}_key"],
                               file_name=f"{prefix}_secret_key.txt",
                               mime="text/plain",
                               width="stretch",
                               key=f"{prefix}_dl_key")

    # ---------- Dekripsi ----------
    st.divider()
    st.subheader("Dekripsi")

    if f"{prefix}_enc" in st.session_state:
        if st.button("↩ Isi otomatis dari hasil enkripsi terakhir",
                     key=f"{prefix}_autofill"):
            st.session_state[f"{prefix}_dec_ct"] = st.session_state[f"{prefix}_enc"]
            st.session_state[f"{prefix}_dec_key"] = st.session_state[f"{prefix}_key"]

    cipher_input = st.text_area(
        "Teks terenkripsi",
        placeholder="Tempelkan teks terenkripsi di sini...",
        height=130,
        key=f"{prefix}_dec_ct",
    )

    key_input = st.text_input(
        "Secret Key (Base64)",
        placeholder="Masukkan secret key...",
        key=f"{prefix}_dec_key",
    )

    if st.button("🔓 Decrypt", key=f"{prefix}_dec_btn"):
        if not cipher_input.strip() or not key_input.strip():
            st.warning("Ciphertext dan secret key wajib diisi.")
        else:
            try:
                algorithm = next(n for n, c in SYMMETRIC.items() if c["prefix"] == prefix)
                result = mod.decrypt_text(unpack(cipher_input, algorithm), b64d(key_input))
                st.success("Dekripsi berhasil!")
                st.markdown("**Plaintext hasil dekripsi**")
                show_code(result, language="text")
            except Exception as e:
                st.error(f"Dekripsi gagal. Periksa ciphertext dan secret key. ({e})")


def render_asymmetric(prefix, mod, info, key_label="Key", warning=None, note=None):
    """UI generate key pair + enkripsi + dekripsi untuk RSA / ElGamal / ECC."""

    st.info(info)
    if warning:
        st.warning(warning)

    pub_k, pri_k = f"{prefix}_pub", f"{prefix}_pri"

    st.subheader(f"{key_label} Key Pair")

    if st.button("🔑 Generate Key Pair", key=f"{prefix}_gen"):
        with st.spinner("Membuat key pair..."):
            keys = mod.generate_key()
        st.session_state[pub_k] = keys["public_key"]
        st.session_state[pri_k] = keys["private_key"]
        st.session_state.pop(f"{prefix}_enc", None)

    c1, c2 = st.columns(2)
    with c1:
        st.text_area("Public Key", height=190, key=pub_k)
    with c2:
        st.text_area("Private Key (rahasia!)", height=190, key=pri_k)

    if note:
        st.caption(note)

    st.divider()
    st.subheader("Enkripsi (pakai Public Key)")

    plain = st.text_area("Pesan", key=f"{prefix}_plain", height=100)

    if st.button("🔒 Encrypt", type="primary", key=f"{prefix}_enc_btn"):
        if not st.session_state.get(pub_k, "").strip() or not plain.strip():
            st.warning("Isi pesan dan public key terlebih dahulu.")
        else:
            try:
                st.session_state[f"{prefix}_enc"] = mod.encrypt_text(
                    plain, st.session_state[pub_k])
                st.success("Pesan berhasil dienkripsi!")
            except Exception as e:
                st.error(f"Enkripsi gagal: {e}")

    if f"{prefix}_enc" in st.session_state:
        show_code(st.session_state[f"{prefix}_enc"])
        st.download_button("⬇ Download Ciphertext",
                           data=st.session_state[f"{prefix}_enc"],
                           file_name=f"{prefix}_ciphertext.json",
                           mime="application/json",
                           key=f"{prefix}_dl")

    st.divider()
    st.subheader("Dekripsi (pakai Private Key)")

    if f"{prefix}_enc" in st.session_state:
        if st.button("↩ Isi otomatis dari hasil enkripsi terakhir",
                     key=f"{prefix}_autofill"):
            st.session_state[f"{prefix}_ct_in"] = st.session_state[f"{prefix}_enc"]

    cipher_in = st.text_area("Ciphertext", height=120, key=f"{prefix}_ct_in")

    if st.button("🔓 Decrypt", key=f"{prefix}_dec_btn"):
        if not st.session_state.get(pri_k, "").strip() or not cipher_in.strip():
            st.warning("Isi ciphertext dan private key terlebih dahulu.")
        else:
            try:
                result = mod.decrypt_text(cipher_in, st.session_state[pri_k])
                st.success("Pesan berhasil didekripsi!")
                show_code(result, language="text")
            except Exception as e:
                st.error(f"Dekripsi gagal: {e}")


def render_signature(prefix, mod, info, label):
    """UI sign / verify untuk DSA dan ECDSA."""

    st.info(info)

    pub_k, pri_k = f"{prefix}_pub", f"{prefix}_pri"

    st.subheader(f"{label} Key Pair")

    if st.button("🔑 Generate Key Pair", key=f"{prefix}_gen"):
        with st.spinner("Membuat key pair (DSA 2048-bit bisa beberapa detik)..."):
            keys = mod.generate_key()
        st.session_state[pub_k] = keys["public_key"]
        st.session_state[pri_k] = keys["private_key"]
        st.session_state.pop(f"{prefix}_sig", None)

    c1, c2 = st.columns(2)
    with c1:
        st.text_area("Public Key", height=190, key=pub_k)
    with c2:
        st.text_area("Private Key (rahasia!)", height=190, key=pri_k)

    st.divider()
    st.subheader("Tanda Tangan (Sign)")

    message = st.text_area("Pesan", key=f"{prefix}_msg", height=100)

    if st.button("✍️ Sign", type="primary", key=f"{prefix}_sign_btn"):
        if not st.session_state.get(pri_k, "").strip() or not message.strip():
            st.warning("Isi pesan dan private key terlebih dahulu.")
        else:
            try:
                st.session_state[f"{prefix}_sig"] = mod.sign_text(
                    message, st.session_state[pri_k])
                st.success("Pesan berhasil ditandatangani!")
            except Exception as e:
                st.error(f"Signing gagal: {e}")

    if f"{prefix}_sig" in st.session_state:
        show_code(st.session_state[f"{prefix}_sig"])

    st.divider()
    st.subheader("Verifikasi")

    if f"{prefix}_sig" in st.session_state:
        if st.button("↩ Isi otomatis dari signature terakhir",
                     key=f"{prefix}_autofill"):
            st.session_state[f"{prefix}_verify_sig"] = st.session_state[f"{prefix}_sig"]
            st.session_state[f"{prefix}_verify_msg"] = message

    v_msg = st.text_area("Pesan yang diverifikasi", key=f"{prefix}_verify_msg", height=100)
    v_sig = st.text_area("Signature JSON", key=f"{prefix}_verify_sig", height=120)

    if st.button("✅ Verify", key=f"{prefix}_verify_btn"):
        if not st.session_state.get(pub_k, "").strip() or not v_msg.strip() or not v_sig.strip():
            st.warning("Isi pesan, signature, dan public key terlebih dahulu.")
        else:
            try:
                if mod.verify_text(v_msg, v_sig, st.session_state[pub_k]):
                    st.success("Signature VALID — pesan asli dan belum diubah.")
                else:
                    st.error("Signature TIDAK VALID — pesan atau signature telah diubah.")
            except Exception as e:
                st.error(f"Verifikasi gagal: {e}")

    st.caption("Coba ubah satu karakter pada 'Pesan yang diverifikasi', lalu klik Verify lagi.")


# ==========================================
# DATA ALGORITMA
# ==========================================

LEGACY = "Algoritma ini sudah dianggap tidak aman untuk penggunaan modern. Fitur ini hanya untuk pembelajaran."

SYMMETRIC = {
    "AES-256-GCM": dict(prefix="aes", mod=aes, key_hint="32 byte",
        info="AES adalah block cipher 128-bit dengan key 256-bit. Mode GCM memberi kerahasiaan sekaligus autentikasi (tag), sehingga data yang diubah akan terdeteksi saat dekripsi."),
    "Blowfish-CBC": dict(prefix="blowfish", mod=blowfish, key_hint="4–56 byte",
        info="Blowfish adalah block cipher 64-bit (struktur Feistel, 16 round) dengan key variabel 32–448 bit. Mode CBC memakai IV acak dan padding PKCS#7."),
    "3DES-CBC": dict(prefix="des3", mod=des3, key_hint="16 atau 24 byte",
        info="Triple DES menjalankan DES tiga kali (Encrypt–Decrypt–Encrypt) dengan 2 atau 3 key, memperpanjang key efektif DES.",
        warning="3DES sudah dinyatakan deprecated oleh NIST karena block 64-bit rentan serangan Sweet32. Fitur ini hanya untuk pembelajaran."),
    "DES-CBC": dict(prefix="des", mod=des, key_hint="8 byte",
        info="DES adalah block cipher 64-bit (Feistel 16 round) dengan key 56-bit efektif. Menjadi dasar memahami 3DES.",
        warning=LEGACY),
    "RC4": dict(prefix="rc4", mod=rc4, key_hint="1–256 byte",
        info="RC4 adalah stream cipher dengan Key Scheduling Algorithm (KSA) dan Pseudo-Random Generation Algorithm (PRGA). Keystream di-XOR dengan plaintext.",
        warning="RC4 memiliki bias pada keystream dan sudah dilarang di TLS (RFC 7465). Fitur ini hanya untuk pembelajaran."),
    "ChaCha20": dict(prefix="chacha20", mod=chacha20, key_hint="32 byte",
        info="ChaCha20 adalah stream cipher modern (ARX: add–rotate–xor) dengan key 256-bit dan nonce 96-bit. Dipakai di TLS 1.3 dan WireGuard (umumnya bersama Poly1305).",
        warning="Mode di sini ChaCha20 murni (tanpa Poly1305), sehingga tidak ada autentikasi: data yang diubah tidak terdeteksi."),
    "A5/1": dict(prefix="a51", mod=a51, key_hint="8 byte",
        info="A5/1 adalah stream cipher pada GSM dengan tiga LFSR (19, 22, 23 bit) yang digeser berdasarkan majority function dari bit clocking. Key 64-bit + frame number 22-bit.",
        warning="A5/1 sudah dipatahkan secara praktis (serangan time-memory trade-off). Fitur ini hanya untuk pembelajaran."),
}

BENCH_ALGOS = {
    "AES-256-GCM": aes, "Blowfish-CBC": blowfish, "3DES-CBC": des3,
    "DES-CBC": des, "RC4": rc4, "ChaCha20": chacha20, "A5/1": a51,
}

# ==========================================
# SIDEBAR
# ==========================================

with st.sidebar:
    st.markdown('<div class="brand">Crypto<span>Vault.</span></div>',
                unsafe_allow_html=True)
    st.caption("CRYPTOGRAPHY PLATFORM")

    st.markdown('<div class="sidebar-caption">MAIN MENU</div>',
                unsafe_allow_html=True)

    menu = st.radio(
        "Navigasi",
        [
            "Dashboard",
            "Symmetric Encryption",
            "Asymmetric Cryptography",
            "Hash & Digital Signature",
            "Key Exchange",
            "Steganography",
            "Algorithm Comparison",
        ],
        label_visibility="collapsed",
    )

    st.caption("CryptoVault v2.0.0")

# ==========================================
# DASHBOARD
# ==========================================

if menu == "Dashboard":

    st.markdown("""
    <div class="hero">
        <div class="hero-label">WELCOME TO CRYPTOVAULT</div>
        <h1>Explore the World of Cryptography.</h1>
        <p>
            Aplikasi pembelajaran kriptografi untuk memahami,
            mencoba, dan menganalisis berbagai algoritma keamanan
            informasi dalam satu platform.
        </p>
    </div>
    """, unsafe_allow_html=True)

    st.markdown('<div class="section-title">Platform Overview</div>',
                unsafe_allow_html=True)
    st.markdown('<div class="section-subtitle">Ringkasan materi kriptografi yang tersedia.</div>',
                unsafe_allow_html=True)

    metrics = [("12", "Cryptography Topics"),
               ("4", "Journal Categories"),
               ("+1", "Steganography Tool")]

    for col, (num, label) in zip(st.columns(3), metrics):
        with col:
            st.markdown(f"""
            <div class="metric-card">
                <div class="metric-number">{num}</div>
                <div class="metric-label">{label}</div>
            </div>
            """, unsafe_allow_html=True)

    st.markdown('<div class="section-title">Explore Categories</div>',
                unsafe_allow_html=True)
    st.markdown('<div class="section-subtitle">Pilih menu di sidebar untuk mulai mencoba algoritma.</div>',
                unsafe_allow_html=True)

    categories = [
        ("🔒", "Symmetric Encryption", "AES, Blowfish, 3DES, RC4, ChaCha20, A5/1 (plus DES sebagai pembanding)."),
        ("🔑", "Asymmetric Cryptography", "RSA, ElGamal, dan Elliptic Curve Cryptography (ECIES)."),
        ("🛡️", "Hash & Digital Signature", "SHA-256, DSA, dan ECDSA."),
        ("🔄", "Key Exchange", "Diffie-Hellman dan ECDH."),
        ("🖼️", "Steganography", "Menyembunyikan teks di dalam gambar PNG dengan metode LSB."),
        ("📊", "Algorithm Comparison", "Tabel perbandingan dan benchmark kecepatan cipher."),
    ]

    for i in range(0, len(categories), 2):
        for col, (icon, title, desc) in zip(st.columns(2), categories[i:i + 2]):
            with col:
                st.markdown(f"""
                <div class="feature-card">
                    <div class="feature-icon">{icon}</div>
                    <div class="feature-title">{title}</div>
                    <div class="feature-desc">{desc}</div>
                </div>
                """, unsafe_allow_html=True)

    st.markdown("""
    <div class="footer">
        CryptoVault © 2026 | Cryptography Learning Platform
    </div>
    """, unsafe_allow_html=True)

# ==========================================
# SYMMETRIC
# ==========================================

elif menu == "Symmetric Encryption":

    st.title("Symmetric Encryption")
    st.caption("Block cipher dan stream cipher: satu key untuk enkripsi dan dekripsi.")

    name = st.selectbox("Pilih Algoritma", list(SYMMETRIC.keys()))
    cfg = SYMMETRIC[name]

    st.markdown("---")
    st.subheader(f"{name}")

    render_symmetric(cfg["prefix"], cfg["mod"], cfg["info"],
                     cfg["key_hint"], cfg.get("warning"))

# ==========================================
# ASYMMETRIC
# ==========================================

elif menu == "Asymmetric Cryptography":

    st.title("Asymmetric Cryptography")
    st.caption("Enkripsi dengan public key, dekripsi dengan private key.")

    name = st.selectbox("Pilih Algoritma", ["RSA", "ElGamal", "ECC (ECIES)"])

    st.markdown("---")

    if name == "RSA":
        render_asymmetric(
            "rsa", rsa,
            info=("RSA berbasis kesulitan memfaktorkan bilangan besar n = p·q. "
                  "Enkripsi: c = mᵉ mod n, dekripsi: m = cᵈ mod n. "
                  "Di sini dipakai RSA 2048-bit dengan padding OAEP-SHA256."),
            key_label="RSA",
            note="Batas pesan RSA-2048 OAEP-SHA256 adalah 190 byte. Data lebih besar dienkripsi dengan skema hybrid (RSA untuk key, AES untuk data).",
        )

    elif name == "ElGamal":
        render_asymmetric(
            "elgamal", elgamal,
            info=("ElGamal berbasis masalah logaritma diskrit. Public key y = gˣ mod p. "
                  "Enkripsi: pilih k acak, c₁ = gᵏ mod p, c₂ = m·yᵏ mod p. "
                  "Dekripsi: m = c₂ · (c₁ˣ)⁻¹ mod p. Parameter p adalah safe prime 2048-bit (RFC 3526), g = 2."),
            key_label="ElGamal",
            warning="Ini ElGamal 'textbook' tanpa padding dan bersifat malleable. Cocok untuk belajar, bukan untuk produksi. Ciphertext 2× lebih besar dari pesan karena ada pasangan (c₁, c₂).",
        )

    else:
        render_asymmetric(
            "ecc", ecc,
            info=("ECC berbasis masalah logaritma diskrit pada kurva eliptik (NIST P-256). "
                  "Enkripsi memakai skema ECIES: key sementara + ECDH → HKDF → AES-256-GCM. "
                  "Key 256-bit ECC setara keamanannya dengan RSA ±3072-bit."),
            key_label="ECC P-256",
        )

# ==========================================
# HASH & SIGNATURE
# ==========================================

elif menu == "Hash & Digital Signature":

    st.title("Hash & Digital Signature")
    st.caption("Integritas data dengan hash, keaslian dan non-repudiation dengan tanda tangan digital.")

    tab_hash, tab_dsa, tab_ecdsa = st.tabs(["SHA-256", "DSA", "ECDSA (ECC)"])

    with tab_hash:
        st.info("SHA-256 menghasilkan hash 256-bit (64 karakter hex) dari data berukuran berapa pun. "
                "Satu arah (tidak bisa dibalik) dan perubahan 1 bit input mengubah ±50% bit output (avalanche effect).")

        source = st.radio("Sumber data", ["Teks", "File"], horizontal=True, key="sha_source")

        data = None
        if source == "Teks":
            text = st.text_area("Teks", height=120, key="sha_text")
            if text:
                data = text.encode("utf-8")
        else:
            uploaded = st.file_uploader("Pilih file", key="sha_file")
            if uploaded is not None:
                data = uploaded.getvalue()
                st.caption(f"{uploaded.name} — {len(data):,} byte")

        if data is not None:
            digest = sha256.hash_bytes(data)
            st.markdown("**Hash SHA-256**")
            show_code(digest, language="text")

            st.markdown("**Verifikasi integritas**")
            expected = st.text_input("Tempel hash pembanding", key="sha_expected",
                                     placeholder="64 karakter heksadesimal...")
            if expected.strip():
                try:
                    if sha256.verify(data, expected):
                        st.success("Hash COCOK — data tidak berubah.")
                    else:
                        st.error("Hash TIDAK COCOK — data telah berubah.")
                except ValueError as e:
                    st.warning(str(e))

        st.divider()
        st.subheader("Demo Avalanche Effect")
        demo_text = st.text_input("Teks demo", value="CryptoVault", key="sha_avalanche")
        if demo_text:
            r = sha256.avalanche_demo(demo_text)
            c1, c2 = st.columns(2)
            with c1:
                st.markdown("Hash teks asli")
                show_code(r["hash_original"], language="text")
            with c2:
                st.markdown(f"Hash setelah 1 bit diubah (`{r['modified_text']}`)")
                show_code(r["hash_modified"], language="text")
            st.metric("Bit output yang berubah",
                      f"{r['diff_bits']} dari {r['total_bits']}",
                      f"{r['diff_bits'] / r['total_bits']:.0%}")

    with tab_dsa:
        render_signature(
            "dsa", dsa,
            info=("DSA (Digital Signature Algorithm) berbasis logaritma diskrit. "
                  "Pesan di-hash dengan SHA-256 lalu ditandatangani dengan private key menghasilkan pasangan (r, s). "
                  "Siapa pun dapat memverifikasi dengan public key. DSA hanya untuk tanda tangan, bukan enkripsi."),
            label="DSA 2048-bit",
        )

    with tab_ecdsa:
        render_signature(
            "ecdsa", ecc,
            info=("ECDSA adalah varian DSA pada kurva eliptik (P-256) dengan SHA-256. "
                  "Key dan signature jauh lebih pendek daripada DSA/RSA dengan keamanan setara."),
            label="ECDSA P-256",
        )

# ==========================================
# KEY EXCHANGE
# ==========================================

elif menu == "Key Exchange":

    st.title("Key Exchange")
    st.caption("Dua pihak menyepakati rahasia bersama lewat kanal publik tanpa pernah mengirim rahasia itu.")

    tab_dh, tab_ecdh = st.tabs(["Diffie-Hellman", "ECDH (ECC)"])

    with tab_dh:
        st.info("Alice dan Bob sepakat memakai parameter publik (p, g). "
                "Alice memilih rahasia a lalu mengirim A = gᵃ mod p; Bob memilih b lalu mengirim B = gᵇ mod p. "
                "Keduanya menghitung rahasia yang sama: s = Bᵃ mod p = Aᵇ mod p = gᵃᵇ mod p. "
                "Keamanan bergantung pada sulitnya logaritma diskrit. Mode otomatis memakai safe prime 2048-bit RFC 3526, g = 2.")

        dh_mode = st.radio("Sumber angka", ["Otomatis (acak)", "Pilih sendiri"],
                           horizontal=True, key="dh_mode")
        custom = dh_mode == "Pilih sendiri"
        if custom:
            c1, c2, c3, c4 = st.columns(4)
            in_p = c1.text_input("p (prima)", "23", key="dh_p",
                                 help="Kosongkan untuk memakai p 2048-bit.")
            in_g = c2.text_input("g", "5", key="dh_g")
            in_a = c3.text_input("a (rahasia Alice)", "6", key="dh_a")
            in_b = c4.text_input("b (rahasia Bob)", "15", key="dh_b")
            st.caption("Angka kecil hanya untuk belajar: mudah ditebak dengan mencoba satu per satu.")

        if st.button("▶ Jalankan simulasi Diffie-Hellman", type="primary", key="dh_run"):
            st.session_state.pop("dh_result", None)
            try:
                args = {}
                if custom:
                    args = dict(
                        p=parse_int(in_p, "p") if in_p.strip() else dh.P,
                        g=parse_int(in_g, "g"),
                        a=parse_int(in_a, "a"),
                        b=parse_int(in_b, "b"),
                    )
                with st.spinner("Menghitung..."):
                    st.session_state["dh_result"] = dh.simulate(**args)
            except ValueError as e:
                st.error(str(e))

        r = st.session_state.get("dh_result")
        if r:
            st.markdown("**Parameter publik**")
            p_text = str(r["p"]) if r["p"] < 10**12 else short_hex(r["p"], 40, 16)
            show_code(f"g = {r['g']}\np = {p_text}  ({r['p'].bit_length()}-bit)", language="text")

            c1, c2 = st.columns(2)
            with c1:
                st.markdown("### 👩 Alice")
                st.caption("Private key a (rahasia)")
                show_num(r["alice_private"])
                st.caption("Public value A = gᵃ mod p (dikirim ke Bob)")
                show_num(r["alice_public"])
                st.caption("Shared secret s = Bᵃ mod p")
                show_num(r["alice_secret"])
            with c2:
                st.markdown("### 👨 Bob")
                st.caption("Private key b (rahasia)")
                show_num(r["bob_private"])
                st.caption("Public value B = gᵇ mod p (dikirim ke Alice)")
                show_num(r["bob_public"])
                st.caption("Shared secret s = Aᵇ mod p")
                show_num(r["bob_secret"])

            if r["match"]:
                st.success("Shared secret Alice dan Bob IDENTIK — pertukaran kunci berhasil.")
            else:
                st.error("Shared secret berbeda.")

            st.markdown("**Kunci simetris 256-bit turunan (SHA-256 dari shared secret)**")
            show_code(r["derived_key"], language="text")
            st.caption("Kunci ini dapat dipakai untuk AES/ChaCha20. Penyadap hanya melihat p, g, A, dan B.")

            with st.expander("Lihat nilai lengkap (hex)"):
                for label, val in [("a", r["alice_private"]), ("A", r["alice_public"]),
                                   ("b", r["bob_private"]), ("B", r["bob_public"]),
                                   ("s", r["alice_secret"])]:
                    st.markdown(f"`{label}`")
                    show_code(hex(val), language="text")

    with tab_ecdh:
        st.info("ECDH adalah Diffie-Hellman pada kurva eliptik P-256. "
                "Alice dan Bob masing-masing memiliki key pair (d, Q = d·G). "
                "Shared secret adalah koordinat x dari titik dₐ·Q_b = d_b·Q_a.")

        if st.button("▶ Jalankan simulasi ECDH", type="primary", key="ecdh_run"):
            st.session_state["ecdh_result"] = ecc.ecdh_simulate()

        r = st.session_state.get("ecdh_result")
        if r:
            c1, c2 = st.columns(2)
            with c1:
                st.markdown("### 👩 Alice")
                st.caption("Public key (dikirim ke Bob)")
                show_code(r["alice_public"], language="text")
                st.caption("Shared secret (x)")
                show_code(short_hex(r["alice_secret"]), language="text")
            with c2:
                st.markdown("### 👨 Bob")
                st.caption("Public key (dikirim ke Alice)")
                show_code(r["bob_public"], language="text")
                st.caption("Shared secret (x)")
                show_code(short_hex(r["bob_secret"]), language="text")

            if r["match"]:
                st.success("Shared secret Alice dan Bob IDENTIK — pertukaran kunci berhasil.")
            else:
                st.error("Shared secret berbeda.")

            st.markdown("**Kunci AES-256 turunan (HKDF-SHA256)**")
            show_code(r["derived_key"], language="text")

# ==========================================
# STEGANOGRAPHY
# ==========================================

elif menu == "Steganography":

    st.title("Steganography")
    st.caption("Menyembunyikan pesan teks di dalam gambar dengan metode LSB (Least Significant Bit).")

    with st.expander("📘 Bagaimana LSB bekerja?", expanded=False):
        st.markdown("""
        Setiap piksel gambar RGB punya 3 nilai (0–255). Mengubah **bit paling kanan (LSB)** suatu nilai hanya
        mengubah warna sebesar 1/255, tidak terlihat oleh mata. Pesan diubah menjadi deretan bit lalu
        ditanam satu bit per nilai warna.

        Contoh: nilai `10110100` ingin menyimpan bit `1` → menjadi `10110101`.

        - Penanda `CVS` + flag + panjang pesan disimpan di awal agar pesan dapat ditemukan kembali.
        - Pesan boleh **dienkripsi dulu dengan password** (scrypt + AES-256-GCM) sehingga lapis stegano ditambah lapis kripto.
        - Output **wajib PNG** (lossless). Format JPG memakai kompresi yang merusak LSB.
        """)

    tab_hide, tab_extract = st.tabs(["🙈 Sisipkan Pesan", "🔍 Ekstrak Pesan"])

    with tab_hide:
        cover_file = st.file_uploader("Gambar cover (PNG / JPG / BMP)",
                                      type=["png", "jpg", "jpeg", "bmp"],
                                      key="stego_cover")

        if cover_file is not None:
            cover_bytes = cover_file.getvalue()

            try:
                cap = stego.capacity_bytes(cover_bytes)
                st.caption(f"Kapasitas maksimum gambar ini: **{cap:,} byte** (± {cap:,} karakter ASCII)")

                secret = st.text_area("Pesan rahasia", height=120, key="stego_msg")
                pwd = st.text_input("Password (opsional, mengenkripsi pesan sebelum disisipkan)",
                                    type="password", key="stego_pwd_hide")

                if secret:
                    st.progress(min(len(secret.encode("utf-8")) / max(cap, 1), 1.0),
                                text=f"Pemakaian kapasitas: {len(secret.encode('utf-8')):,} / {cap:,} byte")

                if st.button("🙈 Sisipkan Pesan", type="primary", key="stego_hide_btn"):
                    if not secret.strip():
                        st.warning("Masukkan pesan terlebih dahulu.")
                    else:
                        try:
                            with st.spinner("Menyisipkan pesan..."):
                                stego_bytes = stego.embed_message(cover_bytes, secret, pwd or None)
                                stats = stego.compare_images(cover_bytes, stego_bytes)
                            st.session_state["stego_out"] = stego_bytes
                            st.session_state["stego_cover_bytes"] = cover_bytes
                            st.session_state["stego_stats"] = stats
                            st.success("Pesan berhasil disisipkan!")
                        except Exception as e:
                            st.error(f"Gagal menyisipkan pesan: {e}")
            except Exception as e:
                st.error(str(e))

        if "stego_out" in st.session_state:
            stats = st.session_state["stego_stats"]

            c1, c2 = st.columns(2)
            with c1:
                st.markdown("**Gambar asli**")
                st.image(st.session_state["stego_cover_bytes"], width="stretch")
            with c2:
                st.markdown("**Gambar stego (berisi pesan)**")
                st.image(st.session_state["stego_out"], width="stretch")

            m1, m2, m3 = st.columns(3)
            m1.metric("PSNR", "∞ dB" if stats["psnr"] == float("inf") else f"{stats['psnr']:.2f} dB",
                      help="Di atas 40 dB: perbedaan tidak terlihat mata.")
            m2.metric("MSE", f"{stats['mse']:.5f}")
            m3.metric("Nilai warna berubah", f"{stats['changed_values']:,}")

            with st.expander("Lihat peta perbedaan (diperkuat 255×)"):
                st.image(stats["diff_image"], width="stretch")

            st.download_button("⬇ Download Gambar Stego (PNG)",
                               data=st.session_state["stego_out"],
                               file_name="stego_image.png",
                               mime="image/png",
                               type="primary",
                               key="stego_dl")

    with tab_extract:
        stego_file = st.file_uploader("Gambar stego (PNG)",
                                      type=["png", "bmp"],
                                      key="stego_extract_file")
        pwd_ex = st.text_input("Password (jika pesan dienkripsi)",
                               type="password", key="stego_pwd_extract")

        if st.button("🔍 Ekstrak Pesan", type="primary", key="stego_extract_btn"):
            if stego_file is None:
                st.warning("Upload gambar stego terlebih dahulu.")
            else:
                try:
                    message = stego.extract_message(stego_file.getvalue(), pwd_ex or None)
                    st.success("Pesan berhasil diekstrak!")
                    show_code(message, language="text")
                except Exception as e:
                    st.error(str(e))

# ==========================================
# COMPARISON
# ==========================================

elif menu == "Algorithm Comparison":

    st.title("Algorithm Comparison")
    st.caption("Perbandingan karakteristik algoritma dan pengukuran kecepatan nyata.")

    st.subheader("Tabel Perbandingan")

    table = pd.DataFrame([
        ("AES-256-GCM", "Block cipher", "128 bit", "256 bit", "Aman", "Standar modern, ada autentikasi (GCM)"),
        ("Blowfish", "Block cipher", "64 bit", "32–448 bit", "Cukup (legacy)", "Block kecil → rawan Sweet32 untuk data besar"),
        ("3DES", "Block cipher", "64 bit", "112/168 bit", "Deprecated", "Tiga kali DES, lambat"),
        ("DES", "Block cipher", "64 bit", "56 bit", "Tidak aman", "Brute force dalam hitungan jam"),
        ("RC4", "Stream cipher", "—", "40–2048 bit", "Tidak aman", "Bias keystream, dilarang di TLS"),
        ("ChaCha20", "Stream cipher", "—", "256 bit", "Aman", "Cepat di perangkat tanpa AES-NI"),
        ("A5/1", "Stream cipher", "—", "64 bit", "Tidak aman", "Dipecahkan secara praktis (GSM)"),
        ("SHA-256", "Fungsi hash", "—", "—", "Aman", "Output 256 bit, satu arah"),
        ("DSA", "Tanda tangan", "—", "2048 bit", "Aman (legacy)", "Hanya sign/verify, bukan enkripsi"),
        ("Diffie-Hellman", "Pertukaran kunci", "—", "2048 bit", "Aman", "Rentan MITM tanpa autentikasi"),
        ("RSA", "Asimetris", "—", "2048 bit", "Aman", "Batas pesan ± ukuran modulus"),
        ("ElGamal", "Asimetris", "—", "2048 bit", "Aman (textbook rawan)", "Ciphertext 2× ukuran pesan"),
        ("ECC (P-256)", "Asimetris", "—", "256 bit", "Aman", "Key pendek, setara RSA ±3072 bit"),
    ], columns=["Algoritma", "Jenis", "Ukuran Block", "Ukuran Key", "Status Keamanan", "Catatan"])

    st.dataframe(table, hide_index=True, width="stretch", height=495)

    st.divider()
    st.subheader("Benchmark Kecepatan Cipher Simetris")
    st.caption("Mengukur waktu enkripsi + dekripsi teks di mesin ini (implementasi A5/1 & RC4 ditulis murni Python, sehingga lebih lambat dari yang berbasis library C).")

    size = st.slider("Ukuran data (karakter)", 1_000, 20_000, 5_000, step=1_000)
    repeat = st.slider("Jumlah pengulangan (rata-rata)", 1, 10, 3)

    if st.button("▶ Jalankan Benchmark", type="primary", key="bench_btn"):
        text = ("CryptoVault benchmark. " * (size // 22 + 1))[:size]
        rows = []

        progress = st.progress(0.0)
        for idx, (name, mod) in enumerate(BENCH_ALGOS.items()):
            key = mod.generate_key()
            t0 = time.perf_counter()
            for _ in range(repeat):
                enc = mod.encrypt_text(text, key)
                assert mod.decrypt_text(enc, key) == text
            avg_ms = (time.perf_counter() - t0) / repeat * 1000
            rows.append({"Algoritma": name,
                         "Waktu rata-rata (ms)": round(avg_ms, 3),
                         "Ukuran ciphertext JSON (byte)": len(enc)})
            progress.progress((idx + 1) / len(BENCH_ALGOS))

        progress.empty()
        st.session_state["bench_df"] = pd.DataFrame(rows)

    if "bench_df" in st.session_state:
        df = st.session_state["bench_df"]
        st.bar_chart(df.set_index("Algoritma")["Waktu rata-rata (ms)"], color="#D946EF")
        st.dataframe(df, hide_index=True, width="stretch")
        st.caption("Semakin kecil waktu, semakin cepat. Hasil bergantung pada perangkat dan beban sistem.")