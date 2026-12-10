"""ML-KEM (FIPS 203) key encapsulation through the Open Quantum Safe bindings."""

import oqs


def round_trip_768():
    with oqs.KeyEncapsulation("ML-KEM-768") as receiver:
        public_key = receiver.generate_keypair()
        with oqs.KeyEncapsulation("ML-KEM-768") as sender:
            ciphertext, sender_secret = sender.encap_secret(public_key)
        receiver_secret = receiver.decap_secret(ciphertext)
    if sender_secret != receiver_secret:
        raise ValueError("shared secrets differ")
    return receiver_secret


def round_trip_1024():
    with oqs.KeyEncapsulation("ML-KEM-1024") as receiver:
        public_key = receiver.generate_keypair()
        with oqs.KeyEncapsulation("ML-KEM-1024") as sender:
            ciphertext, _ = sender.encap_secret(public_key)
        return receiver.decap_secret(ciphertext)


def round_trip_legacy_kyber():
    """The pre-standard name liboqs still accepts for the same scheme."""
    with oqs.KeyEncapsulation("Kyber512") as receiver:
        public_key = receiver.generate_keypair()
        with oqs.KeyEncapsulation("Kyber512") as sender:
            ciphertext, _ = sender.encap_secret(public_key)
        return receiver.decap_secret(ciphertext)
