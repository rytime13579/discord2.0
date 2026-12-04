from dataclasses import replace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from SecurityPY import ClientSecurity, ServerSecurity


def test_verify_key_package_binds_exact_user_id_and_pinned_signing_key() -> None:
    user_id = "caf\u00e9"
    device = ClientSecurity(user_id, "Cafe", Ed25519PrivateKey.generate().private_bytes_raw())
    signing_key = device.signing_public_key
    generated, = device.generate_key_packages()
    package = generated.public_package

    assert ServerSecurity.verify_key_package(
        package, expected_user_id=user_id, expected_signing_key=signing_key,
    )
    assert not ServerSecurity.verify_key_package(
        package, expected_user_id="cafe\u0301", expected_signing_key=signing_key,
    )
    assert not ServerSecurity.verify_key_package(
        package, expected_user_id=user_id, expected_signing_key=bytes(32),
    )
    assert not ServerSecurity.verify_key_package(
        replace(package, package_id=package.package_id + "-changed"),
        expected_user_id=user_id, expected_signing_key=signing_key,
    )
