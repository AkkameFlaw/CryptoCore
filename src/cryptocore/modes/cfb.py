"""AES-128 CFB-128 mode, including incomplete final blocks."""

from Crypto.Cipher import AES

from .common import BLOCK_SIZE, validate_iv, validate_key, xor_bytes


class _CFB128Context:
    """Keep the CFB-128 register and partial-block position across updates.

    A CFB-128 feedback register must contain a complete AES block. If an
    update ends partway through a block, the unused keystream bytes and the
    partial ciphertext are retained until the rest of that block arrives.
    """

    def __init__(self, key: bytes, iv: bytes, *, decrypt: bool = False) -> None:
        """Initialize a CFB-128 encryptor or decryptor with a 16-byte IV."""
        validate_key(key)
        validate_iv(iv)
        self._cipher = AES.new(key, AES.MODE_ECB)
        self._feedback = iv
        self._keystream = b""
        self._pending_ciphertext = bytearray()
        self._position = 0
        self._decrypt = decrypt

    def update(self, data: bytes) -> bytes:
        """Transform bytes, including any incomplete block, without padding."""
        output = bytearray()
        offset = 0

        while offset < len(data):
            if self._position == 0:
                self._keystream = self._cipher.encrypt(self._feedback)

            count = min(BLOCK_SIZE - self._position, len(data) - offset)
            block = data[offset:offset + count]
            segment = xor_bytes(
                block,
                self._keystream[self._position:self._position + count],
            )
            output.extend(segment)

            ciphertext = block if self._decrypt else segment
            self._pending_ciphertext.extend(ciphertext)
            self._position += count
            offset += count

            if self._position == BLOCK_SIZE:
                self._feedback = bytes(self._pending_ciphertext)
                self._pending_ciphertext.clear()
                self._position = 0

        return bytes(output)


def encrypt_cfb(data: bytes, key: bytes, iv: bytes) -> bytes:
    """Encrypt any number of bytes using AES-128 CFB-128 without padding.

    Args:
        data: Plaintext, including a possible incomplete final block.
        key: AES-128 key (16 bytes).
        iv: Initialization vector (16 bytes); must not be reused with a key.

    Returns:
        Ciphertext with the same length as the plaintext.

    Raises:
        ValueError: If the key or IV length is invalid.

    Security:
        CFB provides confidentiality, not message authentication.
        The caller must ensure IV safety; this low-level function does not
        reserve IVs in the persistent nonce registry.
    """
    return _CFB128Context(key, iv).update(data)


def decrypt_cfb(data: bytes, key: bytes, iv: bytes) -> bytes:
    """Decrypt any number of bytes using AES-128 CFB-128 without padding.

    Args:
        data: Ciphertext, including a possible incomplete final block.
        key: AES-128 key (16 bytes).
        iv: Initialization vector used during encryption (16 bytes).

    Returns:
        Plaintext with the same length as the ciphertext.

    Raises:
        ValueError: If the key or IV length is invalid.

    Security:
        This mode does not authenticate ciphertext. Prefer GCM or EtM when
        tampering must be detected.
    """
    return _CFB128Context(key, iv, decrypt=True).update(data)
