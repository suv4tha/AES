# aes_demo.py
# AES-CBC with PKCS#7 padding using 'cryptography' library

import base64
import os
import argparse
from typing import Tuple

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend

BLOCK_SIZE_BYTES = 16  # AES block size


def _pad(data: bytes) -> bytes:
    padder = padding.PKCS7(BLOCK_SIZE_BYTES * 8).padder()
    return padder.update(data) + padder.finalize()


def _unpad(padded: bytes) -> bytes:
    unpadder = padding.PKCS7(BLOCK_SIZE_BYTES * 8).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def encrypt_aes_cbc(plaintext: str, key: bytes) -> Tuple[str, str]:
    """Encrypts plaintext with AES-CBC; returns (base64_iv, base64_ciphertext)."""
    iv = os.urandom(BLOCK_SIZE_BYTES)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    padded = _pad(plaintext.encode("utf-8"))
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    return base64.b64encode(iv).decode(), base64.b64encode(ciphertext).decode()


def decrypt_aes_cbc(b64_iv: str, b64_ciphertext: str, key: bytes) -> str:
    iv = base64.b64decode(b64_iv)
    ciphertext = base64.b64decode(b64_ciphertext)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    return _unpad(padded).decode("utf-8")


def validate_key(key_str: str, key_size_bits: int) -> bytes:
    key = key_str.encode("utf-8")
    if key_size_bits not in (128, 192, 256):
        raise ValueError("key-size must be 128/192/256")
    expected_len = key_size_bits // 8
    if len(key) != expected_len:
        raise ValueError(f"Key must be exactly {expected_len} bytes for AES-{key_size_bits}.")
    return key


def main():
    parser = argparse.ArgumentParser(description="AES-CBC demo with PKCS#7 padding")
    parser.add_argument("--key", type=str, help="Secret key (length must match --key-size)")
    parser.add_argument("--text", type=str, help="Plaintext to encrypt")
    parser.add_argument("--key-size", type=int, default=128, help="128, 192, or 256")
    args = parser.parse_args()

    key_str = args.key or input("Enter secret key: ")
    text = args.text or input("Enter plaintext: ")
    key = validate_key(key_str, args.key_size)

    iv_b64, ct_b64 = encrypt_aes_cbc(text, key)
    pt_out = decrypt_aes_cbc(iv_b64, ct_b64, key)

    print("\n=== AES-CBC Demo ===")
    print(f"Key size: AES-{args.key_size}")
    print(f"IV (Base64): {iv_b64}")
    print(f"Ciphertext (Base64): {ct_b64}")
    print(f"Decrypted plaintext: {pt_out}")


if __name__ == "__main__":
    main()
