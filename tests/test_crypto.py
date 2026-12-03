import hashlib

import pytest

from kendi_blockchain import crypto
from kendi_blockchain.crypto import GX, GY, N, P

import os

try:                                               # an independent implementation (OpenSSL) to check ours against
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    from cryptography.exceptions import InvalidSignature
    HAVE_CRYPTOGRAPHY = True
except ImportError:                                # pragma: no cover
    if os.environ.get("BC_REQUIRE_ORACLE") == "1":     # in CI a missing oracle is a failure, not a silent skip
        raise
    HAVE_CRYPTOGRAPHY = False

oracle = pytest.mark.skipif(not HAVE_CRYPTOGRAPHY, reason="needs the 'cryptography' package")


def test_the_curve_constants_are_consistent():
    assert P == 2 ** 256 - 2 ** 32 - 977
    assert crypto.on_curve(GX, GY)
    assert crypto.point_mul(N, (GX, GY)) is None                      # the generator has order n
    assert crypto.point_mul(N - 1, (GX, GY)) == (GX, P - GY)
    assert crypto.point_add((GX, GY), (GX, P - GY)) is None
    assert crypto.point_mul(2, (GX, GY)) == crypto.point_add((GX, GY), (GX, GY))


@pytest.mark.parametrize("k, x", [
    (1, GX),
    (2, 0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5),
    (3, 0xF9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9),
    (N - 1, GX),
])
def test_known_multiples_of_the_generator(k, x):
    pt = crypto.point_mul(k, (GX, GY))
    assert pt[0] == x and crypto.on_curve(*pt)


def test_public_key_encoding_and_decompression():
    pub = crypto.public_key(1)
    assert pub.hex() == "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    assert crypto.decompress(pub) == (GX, GY)
    odd = crypto.public_key(3)
    assert odd[0] in (2, 3) and crypto.decompress(odd) == crypto.point_mul(3, (GX, GY))
    for bad in (b"", b"\x04" + bytes(64), bytes([2]) + bytes(32), bytes([5]) + pub[1:], pub[:-1], bytes([2]) + (P + 1).to_bytes(32, "big")):
        with pytest.raises(ValueError):
            crypto.decompress(bad)
    for d in (0, N, N + 5, -1):
        with pytest.raises(ValueError):
            crypto.public_key(d)


def test_sha256d_is_sha256_twice():
    assert crypto.sha256d(b"hello") == hashlib.sha256(hashlib.sha256(b"hello").digest()).digest()
    assert crypto.sha256(b"abc").hex() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"      # FIPS 180-2
    assert crypto.pubkey_hash(crypto.public_key(7)) == hashlib.sha256(crypto.public_key(7)).digest()[:20]


def test_rfc6979_signature_of_a_known_vector():
    """The widely published vector for secp256k1: private key 1, message "Satoshi Nakamoto" (as used by libsecp256k1 and Trezor)."""
    sig = crypto.sign(1, hashlib.sha256(b"Satoshi Nakamoto").digest())
    assert sig.hex() == "934b1ea10a4b3c1757e2b0c017d0b6143ce3c9a7e6a4a49860d7a6ab210ee3d82442ce9d2b916064108014783e923ec36b49743e2ffa1c4496f01a512aafd9e5"
    assert crypto.verify(crypto.public_key(1), hashlib.sha256(b"Satoshi Nakamoto").digest(), sig)


def test_signatures_verify_and_every_change_breaks_them():
    d = 0xC0FFEE
    pub = crypto.public_key(d)
    h = crypto.sha256(b"message")
    sig = crypto.sign(d, h)
    assert len(sig) == 64 and crypto.verify(pub, h, sig)
    assert crypto.sign(d, h) == sig                                    # deterministic
    assert crypto.sign(d, crypto.sha256(b"other")) != sig
    assert not crypto.verify(pub, crypto.sha256(b"other"), sig)
    assert not crypto.verify(crypto.public_key(d + 1), h, sig)
    for i in (0, 31, 32, 63):
        bad = bytearray(sig)
        bad[i] ^= 1
        assert not crypto.verify(pub, h, bytes(bad))
    assert not crypto.verify(pub, h, sig[:-1]) and not crypto.verify(pub, h[:-1], sig) and not crypto.verify(b"junk", h, sig)
    assert not crypto.verify(pub, h, bytes(64)) and not crypto.verify(pub, h, N.to_bytes(32, "big") * 2)


def test_only_low_s_signatures_are_accepted_so_a_signature_cannot_be_turned_into_another():
    d, h = 12345, crypto.sha256(b"m")
    sig = crypto.sign(d, h)
    s = int.from_bytes(sig[32:], "big")
    assert s <= N // 2
    flipped = sig[:32] + (N - s).to_bytes(32, "big")                 # mathematically valid too
    assert crypto.verify(crypto.public_key(d), h, flipped, low_s=False)
    assert not crypto.verify(crypto.public_key(d), h, flipped)


def test_many_random_keys_and_messages():
    for i in range(1, 25):
        d = crypto.generate_private_key()
        h = crypto.sha256(b"msg %d" % i)
        assert crypto.verify(crypto.public_key(d), h, crypto.sign(d, h))
    assert len({crypto.generate_private_key() for _ in range(50)}) == 50


@oracle
def test_public_keys_agree_with_openssl():
    for d in (1, 2, 0xDEADBEEF, N - 2, crypto.generate_private_key(), crypto.generate_private_key()):
        key = ec.derive_private_key(d, ec.SECP256K1())
        nums = key.public_key().public_numbers()
        pub = bytes([2 + (nums.y & 1)]) + nums.x.to_bytes(32, "big")
        assert crypto.public_key(d) == pub


@oracle
def test_our_signatures_verify_in_openssl_and_theirs_verify_in_ours():
    for i in range(10):
        d = crypto.generate_private_key()
        h = crypto.sha256(b"cross %d" % i)
        ours = crypto.sign(d, h)
        key = ec.derive_private_key(d, ec.SECP256K1())
        pubkey = key.public_key()
        r, s = int.from_bytes(ours[:32], "big"), int.from_bytes(ours[32:], "big")
        pubkey.verify(utils.encode_dss_signature(r, s), h, ec.ECDSA(utils.Prehashed(hashes.SHA256())))     # raises if OpenSSL disagrees
        theirs = key.sign(h, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        tr, ts = utils.decode_dss_signature(theirs)
        if ts > N // 2:
            ts = N - ts
        assert crypto.verify(crypto.public_key(d), h, tr.to_bytes(32, "big") + ts.to_bytes(32, "big"))
        bad = bytearray(ours)
        bad[5] ^= 1
        with pytest.raises(InvalidSignature):
            pubkey.verify(utils.encode_dss_signature(int.from_bytes(bad[:32], "big"), s), h, ec.ECDSA(utils.Prehashed(hashes.SHA256())))


@oracle
def test_our_deterministic_nonces_are_those_of_rfc6979_as_openssl_computes_them():
    try:
        algorithm = ec.ECDSA(utils.Prehashed(hashes.SHA256()), deterministic_signing=True)
    except TypeError:                                                # an older 'cryptography'
        pytest.skip("this 'cryptography' has no deterministic ECDSA")
    for d in (1, 0xABCDEF, crypto.generate_private_key()):
        h = crypto.sha256(b"rfc6979 %d" % d)
        key = ec.derive_private_key(d, ec.SECP256K1())
        r, s = utils.decode_dss_signature(key.sign(h, algorithm))
        if s > N // 2:
            s = N - s
        assert crypto.sign(d, h) == r.to_bytes(32, "big") + s.to_bytes(32, "big")
