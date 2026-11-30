"""Independently compare partial CFB-128 input with OpenSSL enc."""

import shutil
import subprocess
from pathlib import Path

import pytest

from cryptocore.modes.cfb import decrypt_cfb, encrypt_cfb


KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
IV = bytes.fromhex("000102030405060708090a0b0c0d0e0f")


@pytest.mark.parametrize("length", [0, 1, 15, 16, 17, 31, 32, 33, 257, 4097])
def test_cfb_partial_matches_openssl(length):
    """AES-128-CFB on non-aligned lengths must match OpenSSL byte-for-byte."""
    executable = shutil.which("openssl")
    fallback = Path(r"C:\msys64\ucrt64\bin\openssl.exe")
    if executable is None and fallback.is_file():
        executable = str(fallback)
    if executable is None:
        pytest.skip("OpenSSL executable is not available")

    plaintext = bytes((index * 41 + 3) % 256 for index in range(length))
    arguments = [
        executable, "enc", "-aes-128-cfb", "-nosalt", "-nopad",
        "-K", KEY.hex(), "-iv", IV.hex(),
    ]
    result = subprocess.run(arguments, input=plaintext, capture_output=True, check=False)
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    assert encrypt_cfb(plaintext, KEY, IV) == result.stdout
    assert decrypt_cfb(result.stdout, KEY, IV) == plaintext
