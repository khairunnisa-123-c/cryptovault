import hashlib
import secrets

from Crypto.Util.number import isPrime

from .dh_params import P, G, Q


def generate_private_key():
    """Private key acak a dalam rentang [2, q-1]."""
    return secrets.randbelow(Q - 2) + 2


def public_from_private(private_key):
    """Public key A = g^a mod p."""
    return pow(G, private_key, P)


def generate_keypair():
    private_key = generate_private_key()
    return private_key, public_from_private(private_key)


def _validate_public(public_value):
    # Cegah small-subgroup / nilai tidak valid: 2 <= y <= p-2
    if not 2 <= public_value <= P - 2:
        raise ValueError("Public value berada di luar rentang yang valid.")


def shared_secret(private_key, other_public):
    """Shared secret s = B^a mod p."""
    _validate_public(other_public)
    return pow(other_public, private_key, P)


def derive_key(secret_int):
    """Turunkan kunci simetris 256-bit dari shared secret (SHA-256)."""
    length = (P.bit_length() + 7) // 8
    return hashlib.sha256(secret_int.to_bytes(length, "big")).digest()


def simulate(a=None, b=None, p=P, g=G):
    """
    Simulasi Alice <-> Bob. Tanpa argumen: private key acak, grup 2048-bit.
    a, b, p, g boleh diisi sendiri untuk pembelajaran.
    """
    if p < 5 or p.bit_length() > 4096 or not isPrime(p):
        raise ValueError("p harus bilangan prima, minimal 5 dan maksimal 4096-bit.")
    if not 2 <= g <= p - 2:
        raise ValueError("g harus di antara 2 dan p-2.")

    upper = (p - 1) // 2
    if a is None:
        a = secrets.randbelow(upper - 1) + 2 if upper > 2 else 2
    if b is None:
        b = secrets.randbelow(upper - 1) + 2 if upper > 2 else 2
    if not (2 <= a <= p - 2 and 2 <= b <= p - 2):
        raise ValueError("a dan b harus di antara 2 dan p-2.")

    A, B = pow(g, a, p), pow(g, b, p)
    s_alice, s_bob = pow(B, a, p), pow(A, b, p)
    length = (p.bit_length() + 7) // 8

    return {
        "p": p,
        "g": g,
        "alice_private": a,
        "alice_public": A,
        "bob_private": b,
        "bob_public": B,
        "alice_secret": s_alice,
        "bob_secret": s_bob,
        "match": s_alice == s_bob,
        "derived_key": hashlib.sha256(s_alice.to_bytes(length, "big")).hexdigest(),
    }
