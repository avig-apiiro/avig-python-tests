"""Finite-field Diffie-Hellman key agreement with the cryptography package."""

from cryptography.hazmat.primitives.asymmetric import dh


def agree_on_a_fresh_group(peer_public_key):
    parameters = dh.generate_parameters(generator=2, key_size=3072)
    private_key = parameters.generate_private_key()
    return private_key.exchange(peer_public_key)


def agree_on_a_two_thousand_forty_eight_bit_group(peer_public_key):
    parameters = dh.generate_parameters(generator=2, key_size=2048)
    private_key = parameters.generate_private_key()
    return private_key.exchange(peer_public_key)


def agree_on_an_explicit_group(prime, generator_value, peer_public_key):
    parameter_numbers = dh.DHParameterNumbers(prime, generator_value)
    parameters = parameter_numbers.parameters()
    private_key = parameters.generate_private_key()
    return private_key.exchange(peer_public_key)
