"""ML-KEM (FIPS 203) key encapsulation with the cryptography package."""

from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM1024PrivateKey,
)


def round_trip_768():
    private_key = MLKEM768PrivateKey.generate()
    shared_secret, ciphertext = private_key.public_key().encapsulate()
    recovered = private_key.decapsulate(ciphertext)
    if shared_secret != recovered:
        raise ValueError("shared secrets differ")
    return recovered


def round_trip_1024():
    private_key = MLKEM1024PrivateKey.generate()
    shared_secret, ciphertext = private_key.public_key().encapsulate()
    return private_key.decapsulate(ciphertext), shared_secret
