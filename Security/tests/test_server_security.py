from dataclasses import replace

from Security.models.user import User
from Security.server import ServerSecurity
from Security.services.group_services.key_services.key_package_service import KeyPackageService


def test_verify_key_package_binds_exact_user_id_and_pinned_signing_key() -> None:
    account = User("caf\u00e9", "Cafe")
    signing_key = account.signing_key.public_key().public_bytes_raw()
    package, = KeyPackageService().generate_packages(account, account.user_id.encode("utf-8"), 1)

    assert ServerSecurity.verify_key_package(
        package, expected_user_id=account.user_id, expected_signing_key=signing_key,
    )
    assert not ServerSecurity.verify_key_package(
        package, expected_user_id="cafe\u0301", expected_signing_key=signing_key,
    )
    assert not ServerSecurity.verify_key_package(
        package, expected_user_id=account.user_id, expected_signing_key=bytes(32),
    )
    assert not ServerSecurity.verify_key_package(
        replace(package, package_id=package.package_id + "-changed"),
        expected_user_id=account.user_id, expected_signing_key=signing_key,
    )
