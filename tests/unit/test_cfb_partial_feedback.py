"""CFB-128 regression tests for incomplete blocks and streaming feedback."""

import pytest
from Crypto.Cipher import AES

from cryptocore.modes.cfb import (
    _CFB128Context,
    decrypt_cfb,
    encrypt_cfb,
)


KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
IV = bytes.fromhex("000102030405060708090a0b0c0d0e0f")


@pytest.mark.parametrize(
    "length",
    [0, 1, 2, 7, 15, 16, 17, 31, 32, 33, 47, 48, 49, 63, 64, 65, 255, 256, 257, 4097],
)
def test_cfb_partial_matches_pycryptodome(length):
    """Compare encryption and decryption independently with CFB-128."""
    plaintext = bytes((index * 37 + 11) % 256 for index in range(length))
    expected = AES.new(KEY, AES.MODE_CFB, iv=IV, segment_size=128).encrypt(plaintext)
    assert encrypt_cfb(plaintext, KEY, IV) == expected
    assert decrypt_cfb(expected, KEY, IV) == plaintext
    assert len(expected) == length


@pytest.mark.parametrize(
    "chunk_sizes",
    [
        [1],
        [7, 9, 3, 5, 31],
        [15, 1, 17, 4, 2],
        [16, 16, 1],
        [31, 1, 33],
        [64],
    ],
)
def test_cfb_updates_across_arbitrary_chunk_boundaries(chunk_sizes):
    """A partial update must not feed a short block to AES-ECB."""
    plaintext = bytes((index * 53 + 19) % 256 for index in range(301))
    expected = AES.new(KEY, AES.MODE_CFB, iv=IV, segment_size=128).encrypt(plaintext)

    encryptor = _CFB128Context(KEY, IV)
    decryptor = _CFB128Context(KEY, IV, decrypt=True)
    ciphertext = bytearray()
    restored = bytearray()
    position = 0
    step = 0

    while position < len(plaintext):
        count = chunk_sizes[step % len(chunk_sizes)]
        piece = plaintext[position:position + count]
        encrypted_piece = encryptor.update(piece)
        ciphertext.extend(encrypted_piece)
        restored.extend(decryptor.update(encrypted_piece))
        position += len(piece)
        step += 1

    assert bytes(ciphertext) == expected
    assert bytes(restored) == plaintext


def test_nist_sp800_38a_cfb128_multiple_blocks_with_partial_tail():
    """Use the published first four CFB-128 blocks and a partial suffix."""
    plaintext = bytes.fromhex(
        "6bc1bee22e409f96e93d7e117393172a"
        "ae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52ef"
        "f69f2445df4f9b17ad2b417be66c3710"
    )
    expected = bytes.fromhex(
        "3b3fd92eb72dad20333449f8e83cfb4a"
        "c8a64537a0b3a93fcde3cdad9f1ce58b"
        "26751f67a3cbb140b1808cf187a4f4df"
        "c04b05357c5d1c0eeac4c66f9ff7f2e6"
    )
    assert encrypt_cfb(plaintext, KEY, IV) == expected
    assert decrypt_cfb(expected, KEY, IV) == plaintext

    for length in (1, 15, 17, 31, 33, 49, 63):
        assert encrypt_cfb(plaintext[:length], KEY, IV) == expected[:length]
        assert decrypt_cfb(expected[:length], KEY, IV) == plaintext[:length]


@pytest.mark.parametrize("bad_key,bad_iv", [(b"short", IV), (KEY, b"short")])
def test_cfb_still_validates_key_and_iv(bad_key, bad_iv):
    with pytest.raises(ValueError):
        encrypt_cfb(b"abc", bad_key, bad_iv)
    with pytest.raises(ValueError):
        decrypt_cfb(b"abc", bad_key, bad_iv)


def test_cfb_empty_updates_do_not_change_context_state():
    context = _CFB128Context(KEY, IV)
    assert context.update(b"") == b""
    first = context.update(b"abc")
    assert context.update(b"") == b""
    second = context.update(b"defghijklmnop")
    expected = AES.new(KEY, AES.MODE_CFB, iv=IV, segment_size=128).encrypt(b"abcdefghijklmnop")
    assert first + second == expected
