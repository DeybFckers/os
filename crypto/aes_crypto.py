import os
import numpy as np

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt_template(template):
    """
    Encrypts a binary biometric template using AES-128-GCM.

    Returns:
        key      - 16-byte AES key
        nonce    - 12-byte random nonce
        ciphertext - authenticated ciphertext
    """
    key = AESGCM.generate_key(bit_length=128)

    aes = AESGCM(key)

    nonce = os.urandom(12)

    # Store as uint8 (1 byte per bit) — matches quantize() output dtype
    data = template.astype(np.uint8).tobytes()

    ciphertext = aes.encrypt(nonce, data, None)

    return key, nonce, ciphertext


def decrypt_template(key, nonce, ciphertext):
    """
    Decrypts an AES-128-GCM ciphertext back to a binary template array.
    """
    aes = AESGCM(key)

    plaintext = aes.decrypt(nonce, ciphertext, None)

    # Must match the dtype used during encryption (uint8)
    template = np.frombuffer(plaintext, dtype=np.uint8).copy()

    return template
