import io, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from PIL import Image
from modules import stego

def cover(size=(120, 90), fmt="PNG"):
    img = Image.effect_noise(size, 40).convert("RGB")
    b = io.BytesIO(); img.save(b, fmt); return b.getvalue()

def raises(fn, *a):
    try: fn(*a)
    except Exception: return True
    return False

def test_roundtrip():
    c = cover(); m = "Halo UAS 🔐 ünïcödé"
    assert stego.extract_message(stego.embed_message(c, m)) == m

def test_jpg_cover_and_password():
    c = cover(fmt="JPEG"); out = stego.embed_message(c, "rahasia", "pw")
    assert stego.extract_message(out, "pw") == "rahasia"
    assert raises(stego.extract_message, out, "salah")
    assert raises(stego.extract_message, out)

def test_capacity_and_clean():
    c = cover((20, 20))
    assert raises(stego.embed_message, c, "x" * 5000)
    assert raises(stego.extract_message, c)
    assert stego.compare_images(c, stego.embed_message(c, "hi"))["psnr"] > 50

def test_max_capacity_message():
    c = cover((64, 64)); n = stego.capacity_bytes(c)
    m = "a" * n
    assert stego.extract_message(stego.embed_message(c, m)) == m

if __name__ == "__main__":
    for k, f in list(globals().items()):
        if k.startswith("test_"): f(); print("PASS", k)
