import random

import pytest

from kendi_blockchain.encoding import (
    DecodeError, Reader, bech32_decode, bech32_encode, decode_address, encode_address, hash_hex, hex_hash, varbytes, varint,
)


@pytest.mark.parametrize("n, wire", [(0, "00"), (252, "fc"), (253, "fdfd00"), (65535, "fdffff"), (65536, "fe00000100"), (2 ** 32 - 1, "feffffffff"),
                                      (2 ** 32, "ff0000000001000000"), (2 ** 64 - 1, "ffffffffffffffffff")])
def test_varint_matches_the_compactsize_of_bitcoin(n, wire):
    assert varint(n).hex() == wire
    assert Reader(bytes.fromhex(wire)).varint(limit=2 ** 64) == n


@pytest.mark.parametrize("bad", ["fd0500", "fdfc00", "fe05000000", "feffff0000", "ff0500000000000000", "ffffffffff00000000", "fd01", "fe010000", "ff01", ""])
def test_a_non_canonical_or_truncated_varint_is_refused(bad):
    with pytest.raises(DecodeError):
        Reader(bytes.fromhex(bad)).varint(limit=2 ** 64)


def test_reader_never_reads_past_the_end_and_checks_limits():
    r = Reader(b"\x01\x02\x03")
    assert r.read(2) == b"\x01\x02" and r.remaining == 1
    with pytest.raises(DecodeError):
        r.read(2)
    with pytest.raises(DecodeError):
        r.end()
    r.read(1)
    r.end()
    with pytest.raises(DecodeError):
        Reader(b"").u32()
    with pytest.raises(DecodeError):
        Reader(varint(1000) + bytes(1000)).varbytes(limit=999)
    assert Reader(varbytes(b"abc")).varbytes() == b"abc"
    with pytest.raises(DecodeError):
        Reader(b"\x05ab").varbytes()                      # a length that points past the end
    with pytest.raises(DecodeError):
        Reader(b"x").read(-1)


def test_integers_are_little_endian():
    r = Reader(bytes.fromhex("01000000") + bytes.fromhex("ffffffff") + bytes.fromhex("0100000000000000") + b"\x02\x01")
    assert (r.u32(), r.i32(), r.u64()) == (1, -1, 1)
    assert Reader(b"\x01\x02").u16() == 0x0201


def test_hashes_are_shown_reversed():
    h = bytes(range(32))
    assert hash_hex(h) == bytes(reversed(h)).hex() and hex_hash(hash_hex(h)) == h
    with pytest.raises(ValueError):
        hex_hash("00")


# BIP 173: the test vectors of the specification
VALID_ADDRESSES = [
    ("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", "bc", 0, "751e76e8199196d454941c45d1b3a323f1433bd6"),
    ("tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7", "tb", 0, "1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"),
]
VALID_BECH32 = ["A12UEL5L", "a12uel5l", "an83characterlonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1tt5tgs",
                "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw", "11" + "q" * 82 + "c8247j",             # the longest valid string: 90 characters
                "split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w", "?1ezyfcl"]
INVALID_BECH32 = ["\x201nwlqkg", "\x7f1axkwrx", "\x801eym55h", "an84characterslonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1569pvx",
                  "pzry9x0s0muk", "1pzry9x0s0muk", "x1b4n0q5v", "li1dgmt3", "de1lg7wt\xff", "A1G7SGD8", "10a06t8", "1qzzfhee"]
INVALID_ADDRESSES = [
    "tc1qw508d6qejxtdg4y5r3zarvary0c5xw7kg3g4ty",            # a prefix is not ours (checked with hrp=)
    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5",            # a wrong checksum
    "BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P",                  # version 0 with a 16-byte program
    "bc1zw508d6qejxtdg4y5r3zarvaryvqyzf3du",                 # (padding bits that are not zero)
    "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3pjxtptv",
    "bc1gmk9yu",
]


@pytest.mark.parametrize("text, hrp, version, program", VALID_ADDRESSES)
def test_valid_addresses_of_bip173_decode_and_encode_back(text, hrp, version, program):
    assert decode_address(text) == (hrp, version, bytes.fromhex(program))
    assert encode_address(hrp, bytes.fromhex(program), version) == text.lower()


@pytest.mark.parametrize("text", VALID_BECH32)
def test_valid_bech32_strings_of_bip173(text):
    hrp, data = bech32_decode(text)
    assert bech32_encode(hrp, data) == text.lower()


@pytest.mark.parametrize("text", INVALID_BECH32)
def test_invalid_bech32_strings_of_bip173_are_refused(text):
    with pytest.raises(DecodeError):
        bech32_decode(text)


@pytest.mark.parametrize("text", INVALID_ADDRESSES)
def test_invalid_addresses_are_refused(text):
    with pytest.raises(DecodeError):
        decode_address(text, hrp="bc")


def test_an_address_of_another_network_is_refused_when_a_prefix_is_demanded():
    a = encode_address("kc", bytes(range(20)))
    assert a.startswith("kc1q") and decode_address(a, hrp="kc") == ("kc", 0, bytes(range(20)))
    with pytest.raises(DecodeError):
        decode_address(a, hrp="bc")


def test_any_single_typo_in_an_address_is_caught():
    a = encode_address("kc", bytes(range(20)))
    alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    for i in range(3, len(a)):
        for c in alphabet:
            if c != a[i]:
                with pytest.raises(DecodeError):
                    decode_address(a[:i] + c + a[i + 1 :], hrp="kc")


def test_random_programs_roundtrip_and_garbage_never_crashes():
    rng = random.Random(3)
    for _ in range(300):
        prog = rng.randbytes(rng.choice((20, 32)))
        assert decode_address(encode_address("kc", prog))[2] == prog
    for _ in range(3000):
        s = "".join(rng.choice("qpzry9x8gf2tvdw0s3jn54khce6mua7l1") for _ in range(rng.randrange(0, 60)))
        try:
            decode_address(s)
        except DecodeError:
            pass
