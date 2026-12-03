"""Synchronous HTTP transport for signup, groups, the user directory, and invitations."""

from base64 import b64decode, b64encode
from collections.abc import Callable
from datetime import datetime
from math import isfinite
from typing import TypeVar, cast
from urllib.parse import quote
from uuid import UUID

import httpx

from Security.models.key_models.key_package import PublicKeyPackage
from Security.models.key_models.protocols.application_message import ApplicationMessage

from ..models.messaging.chat import ArchiveEntry, ArchiveReceipt, ArchiveStatus
from ..models.groups.group_summary import GroupSummary
from ..models.groups.membership import MembershipArtifact, MembershipDelivery, MembershipPublication
from ..models.groups.group_registration_result import GroupRegistrationResult
from ..models.accounts.registered_user import RegisteredUser
from ..models.accounts.registration_challenge import RegistrationChallenge
from ..models.accounts.registration_result import RegistrationResult
from ..models.invitations.server_invitation import ServerInvitation
from ..models.invitations.types import InvitationDecision
from ..models.accounts.user_profile import UserProfile

_T = TypeVar("_T")
_HTTP_MESSAGES = {
    404: "Public signup is unavailable.",
    409: "The user ID is already in use.",
    422: "The signup request or registration proof was rejected.",
    429: "The signup rate limit was reached.",
    503: "The signup service is temporarily unavailable.",
}
_DIRECTORY_HTTP_MESSAGES = {
    401: "The server rejected this client's saved credentials.",
    429: "The directory rate limit was reached.",
    503: "The user directory is temporarily unavailable.",
}


class ApiClientError(Exception):
    """Base class for API failures."""

    def __init__(
        self, message: str, *, status_code: int | None = None, retry_after: str | None = None
    ) -> None:
        super().__init__(message)
        self.status_code: int | None = status_code
        self.retry_after: str | None = retry_after


class ApiTransportError(ApiClientError):
    """The request failed before a response could be read."""

    def __init__(self, *, timed_out: bool) -> None:
        message = "The request timed out." if timed_out else "The request failed in transport."
        super().__init__(message)
        self.timed_out: bool = timed_out


class ApiHttpError(ApiClientError):
    """The server returned an unexpected HTTP status."""

    def __init__(
        self, status_code: int, retry_after: str | None, *,
        directory: bool = False, message: str | None = None, archive_rejection: str | None = None,
    ) -> None:
        if message is None:
            if directory:
                message = _DIRECTORY_HTTP_MESSAGES.get(status_code, "The directory request failed.")
            else:
                message = _HTTP_MESSAGES.get(status_code, "The server returned an unexpected signup status.")
        self.archive_rejection: str | None = archive_rejection
        super().__init__(f"{message} (HTTP {status_code})", status_code=status_code, retry_after=retry_after)


class ApiMalformedResponseError(ApiClientError):
    """The server returned a successful status with an invalid response."""

    def __init__(self, status_code: int | None, retry_after: str | None) -> None:
        super().__init__(
            "The server returned a malformed response.",
            status_code=status_code,
            retry_after=retry_after,
        )


def _object(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ValueError
    return cast(dict[str, object], value)


def _text(data: dict[str, object], field: str) -> str:
    value = data.get(field)
    if not isinstance(value, str):
        raise ValueError
    return value


def _encode_binary(value: bytes) -> str:
    return b64encode(value).decode("ascii")


def _binary(data: dict[str, object], field: str) -> bytes:
    encoded = _text(data, field)
    decoded = b64decode(encoded, validate=True)
    if _encode_binary(decoded) != encoded:
        raise ValueError
    return decoded


def _parse_challenge(value: object) -> RegistrationChallenge:
    data = _object(value)
    challenge_id = UUID(_text(data, "challenge_id"))
    nonce = _binary(data, "challenge_b64")
    expires_at = datetime.fromisoformat(_text(data, "expires_at"))
    if expires_at.utcoffset() is None:
        raise ValueError
    return RegistrationChallenge(challenge_id, nonce, expires_at)


def _parse_user(value: object) -> RegisteredUser:
    user = _object(value)
    profile = UserProfile(_text(user, "user_id"), _text(user, "display_name"))
    return RegisteredUser(profile, _text(user, "websocket_url"), _binary(user, "signing_public_key_b64"))


def _parse_registration(value: object) -> RegistrationResult:
    data = _object(value)
    registered_user = _parse_user(data.get("user"))
    token = _text(data, "api_token")
    if not token.strip() or _text(data, "token_type") != "Bearer":
        raise ValueError
    return RegistrationResult(registered_user, token)


def _parse_users(value: object) -> list[RegisteredUser]:
    if not isinstance(value, list):
        raise ValueError
    return [_parse_user(entry) for entry in cast(list[object], value)]


def _parse_group(value: object) -> GroupRegistrationResult:
    data = _object(value)
    epoch = data.get("current_epoch")
    if type(epoch) is not int or epoch < 0:
        raise ValueError
    return GroupRegistrationResult(
        _text(data, "group_id"), _text(data, "group_name"), _text(data, "founder_user_id"), epoch
    )


def _parse_invitation(value: object) -> ServerInvitation:
    data = _object(value)
    status = data.get("status")
    if status not in ("pending", "accepted", "declined", "claimed", "completed", "expired"):
        raise ValueError
    joined_epoch = data.get("joined_epoch")
    if joined_epoch is not None and (type(joined_epoch) is not int or joined_epoch < 0):
        raise ValueError
    return ServerInvitation(
        invitation_id=UUID(_text(data, "invitation_id")),
        group_id=_text(data, "group_id"),
        group_name=_text(data, "group_name"),
        inviter_user_id=_text(data, "inviter_user_id"),
        invitee_user_id=_text(data, "invitee_user_id"),
        status=status,
        created_at=datetime.fromisoformat(_text(data, "created_at")),
        expires_at=datetime.fromisoformat(_text(data, "expires_at")),
        joined_epoch=joined_epoch,
    )


def _parse_invitations(value: object) -> list[ServerInvitation]:
    if not isinstance(value, list):
        raise ValueError
    return [_parse_invitation(entry) for entry in cast(list[object], value)]


def _membership_items(value: object) -> list[MembershipDelivery]:
    if not isinstance(value, list):
        raise ValueError
    items: list[MembershipDelivery] = []
    for entry in cast(list[object], value):
        row = _object(entry)
        kind, epoch, leaves = row.get("kind"), row.get("epoch"), row.get("leaf_user_ids")
        if (
            kind not in ("commit", "welcome", "removed", "rotation") or type(epoch) is not int or epoch < 1
            or not isinstance(leaves, list)
        ):
            raise ValueError
        roster: list[str | None] = []
        for user_id in cast(list[object], leaves):
            if user_id is not None and not isinstance(user_id, str):
                raise ValueError
            roster.append(user_id)
        artifact = MembershipArtifact(
            UUID(_text(row, "delivery_id")), _text(row, "recipient_user_id"), kind, _binary(row, "payload"),
        )
        group = GroupSummary(_text(row, "group_id"), _text(row, "group_name"), _text(row, "founder_user_id"))
        invitation = UUID(_text(row, "invitation_id")) if row.get("invitation_id") is not None else None
        package_id = _text(row, "package_id") if row.get("package_id") is not None else None
        items.append(MembershipDelivery(artifact, group, epoch, tuple(roster), invitation, package_id))
    return items


def _parse_claim(value: object, invitation_id: UUID) -> PublicKeyPackage:
    data = _object(value)
    if UUID(_text(data, "invitation_id")) != invitation_id:
        raise ValueError
    package = _object(data.get("key_package"))
    return PublicKeyPackage(
        _text(package, "package_id"), _binary(package, "credential"), _binary(package, "init_public_key"),
        _binary(package, "leaf_public_key"), _binary(package, "signing_public_key"), _binary(package, "signature"),
    )


def _archive_entry(value: object) -> ArchiveEntry:
    data = _object(value)
    epoch, index = data.get("epoch"), data.get("transcript_index")
    if type(epoch) is not int or epoch < 0 or type(index) is not int or index < 1:
        raise ValueError
    return ArchiveEntry(UUID(_text(data, "message_id")), epoch, index)


class ApiClient:
    """Call API endpoints using an HTTP(S) origin without /api."""

    def __init__(
        self,
        server_origin: str,
        *,
        timeout: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        origin = httpx.URL(server_origin)
        if (
            origin.scheme not in ("http", "https")
            or not origin.host
            or origin.raw_path != b"/"
            or origin.fragment
            or origin.userinfo
        ):
            raise ValueError("Supply an HTTP(S) server origin without /api, credentials, or URL parameters.")
        if not isfinite(timeout) or timeout <= 0:
            raise ValueError("The HTTP timeout must be finite and positive.")
        self._client: httpx.Client = httpx.Client(
            base_url=origin, timeout=timeout, transport=transport, follow_redirects=False
        )

    def request_registration_challenge(self, user_id: str, signing_public_key: bytes) -> RegistrationChallenge:
        return self._post(
            "/api/registration-challenges",
            {"user_id": user_id, "signing_public_key_b64": _encode_binary(signing_public_key)},
            _parse_challenge,
        )

    def register(
        self,
        profile: UserProfile,
        websocket_url: str,
        signing_public_key: bytes,
        challenge_id: UUID,
        proof_signature: bytes,
    ) -> RegistrationResult:
        return self._post(
            "/api/registrations",
            {
                "user_id": profile.id,
                "display_name": profile.display_name,
                "websocket_url": websocket_url,
                "signing_public_key_b64": _encode_binary(signing_public_key),
                "challenge_id": str(challenge_id),
                "proof_signature_b64": _encode_binary(proof_signature),
            },
            _parse_registration,
        )

    def list_users(self, api_token: str) -> list[RegisteredUser]:
        return self._request(
            "GET", "/api/users", 200, _parse_users, headers={"Authorization": f"Bearer {api_token}"}
        )

    def register_group(self, api_token: str, group_id: str, group_name: str) -> GroupRegistrationResult:
        return self._request(
            "PUT", f"/api/groups/{quote(group_id, safe='')}", 200, _parse_group,
            payload={"group_name": group_name}, headers={"Authorization": f"Bearer {api_token}"},
        )

    def create_invitation(self, api_token: str, group_id: str, invitee_user_id: str) -> ServerInvitation:
        return self._request(
            "POST", f"/api/groups/{quote(group_id, safe='')}/invitations", (200, 201), _parse_invitation,
            payload={"invitee_user_id": invitee_user_id}, headers={"Authorization": f"Bearer {api_token}"},
            error_message="The invitation could not be sent.",
        )

    def list_invitations(self, api_token: str) -> list[ServerInvitation]:
        return self._request(
            "GET", "/api/invitations", 200, _parse_invitations,
            headers={"Authorization": f"Bearer {api_token}"},
            error_message="The invitations could not be loaded.",
        )

    def get_invitation(self, api_token: str, invitation_id: UUID) -> ServerInvitation:
        return self._request(
            "GET", f"/api/invitations/{invitation_id}", 200, _parse_invitation,
            headers={"Authorization": f"Bearer {api_token}"},
            error_message="The invitation could not be loaded.",
        )

    def respond_to_invitation(
        self,
        api_token: str,
        invitation_id: UUID,
        decision: InvitationDecision,
        key_package: PublicKeyPackage | None = None,
    ) -> ServerInvitation:
        payload: dict[str, str | dict[str, str]] = {"decision": decision}
        if decision == "accept":
            if key_package is None:
                raise ValueError("Acceptance requires a public key package.")
            payload["key_package"] = {
                "package_id": key_package.package_id,
                "credential": _encode_binary(key_package.credential),
                "init_public_key": _encode_binary(key_package.init_public_key),
                "leaf_public_key": _encode_binary(key_package.leaf_public_key),
                "signing_public_key": _encode_binary(key_package.signing_public_key),
                "signature": _encode_binary(key_package.signature),
            }
        elif key_package is not None:
            raise ValueError("Decline does not take a key package.")
        return self._request(
            "PUT", f"/api/invitations/{invitation_id}/decision", 200, _parse_invitation,
            payload=payload, headers={"Authorization": f"Bearer {api_token}"},
            error_message="The invitation decision could not be saved.",
        )

    def claim_invitation(self, token: str, invitation_id: UUID) -> PublicKeyPackage:
        return self._request(
            "POST", f"/api/invitations/{invitation_id}/claim", 200,
            lambda value: _parse_claim(value, invitation_id),
            headers={"Authorization": f"Bearer {token}"}, error_message="Could not claim the approved package.",
        )

    def publish_membership(self, token: str, publication: MembershipPublication) -> None:
        members = sorted(user_id for user_id in publication.roster if user_id is not None)

        def parse(value: object) -> None:
            data = _object(value)
            epoch = data.get("epoch")
            if (
                _text(data, "group_id") != publication.group_id or type(epoch) is not int
                or epoch != publication.epoch or data.get("member_user_ids") != members
            ):
                raise ValueError

        _ = self._request(
            "PUT", f"/api/groups/{quote(publication.group_id, safe='')}/epochs/{publication.epoch}", 200, parse,
            headers={"Authorization": f"Bearer {token}"}, error_message="Could not publish membership.",
            payload={
                "member_user_ids": members,
                "invitation_id": str(publication.invitation_id) if publication.invitation_id is not None else None,
                "membership": {
                    "leaf_user_ids": publication.roster,
                    "deliveries": [
                        {"delivery_id": str(item.delivery_id), "recipient_user_id": item.recipient_user_id,
                         "kind": item.kind, "payload": _encode_binary(item.payload)}
                        for item in publication.deliveries
                    ],
                },
            },
        )

    def membership_inbox(self, token: str) -> list[MembershipDelivery]:
        return self._request(
            "GET", "/api/membership-inbox", 200, _membership_items,
            headers={"Authorization": f"Bearer {token}"}, error_message="Could not sync membership.",
        )

    def acknowledge_membership(self, token: str, delivery_id: UUID) -> None:
        _ = self._request(
            "PUT", f"/api/membership-inbox/{delivery_id}/ack", 204, lambda _: None,
            headers={"Authorization": f"Bearer {token}"}, error_message="Could not acknowledge membership.",
        )

    def _post(self, path: str, payload: dict[str, str], parse: Callable[[object], _T]) -> _T:
        return self._request("POST", path, 201, parse, payload=payload)

    def _request(
        self,
        method: str,
        path: str,
        expected_status: int | tuple[int, ...],
        parse: Callable[[object], _T],
        *,
        payload: object = None,
        headers: dict[str, str] | None = None,
        error_message: str | None = None,
    ) -> _T:
        try:
            response = self._client.request(method, path, json=payload, headers=headers)
        except httpx.TimeoutException:
            raise ApiTransportError(timed_out=True) from None
        except httpx.RequestError:
            raise ApiTransportError(timed_out=False) from None

        retry_after = response.headers["Retry-After"] if "Retry-After" in response.headers else None
        allowed_statuses = (expected_status,) if isinstance(expected_status, int) else expected_status
        if response.status_code not in allowed_statuses:
            if error_message is None and method == "PUT":
                error_message = "The group registration request failed."
            raise ApiHttpError(
                response.status_code, retry_after, directory=path == "/api/users", message=error_message,
                archive_rejection=response.headers.get("X-Archive-Rejection") if response.status_code == 409 else None,
            )

        try:
            return parse(None if response.status_code == 204 else cast(object, response.json()))
        except ValueError:
            raise ApiMalformedResponseError(response.status_code, retry_after) from None

    def archive_status(self, token: str, group_id: str, epoch: int) -> ArchiveStatus:
        def parse(value: object) -> ArchiveStatus:
            data = _object(value)
            def number(key: str) -> int:
                item = data.get(key)
                if type(item) is not int or item < 0:
                    raise ValueError
                return item

            result = ArchiveStatus(number("active_epoch"), number("epoch"), number("accepted"), number("limit"))
            if data.get("group_id") != group_id or result.epoch != epoch or result.active_epoch < epoch or not result.limit:
                raise ValueError
            return result

        return self._request("GET", f"/api/groups/{quote(group_id, safe='')}/messages/status?epoch={epoch}",
                             200, parse, headers={"Authorization": f"Bearer {token}"})

    def upload_message(self, token: str, message_id: UUID, packet: ApplicationMessage) -> ArchiveReceipt:
        def parse(value: object) -> ArchiveReceipt:
            data = _object(value)
            index = data.get("transcript_index")
            if (data.get("group_id") != packet.group_id or data.get("message_id") != str(message_id)
                    or type(index) is not int or index < 1):
                raise ValueError
            return ArchiveReceipt(packet.group_id, message_id, index)
        return self._request("PUT", f"/api/groups/{quote(packet.group_id, safe='')}/messages/{message_id}",
            200, parse, headers={"Authorization": f"Bearer {token}"},
            payload={"epoch": packet.epoch, "encrypted_sender_data": _encode_binary(packet.encrypted_sender_data),
                     "ciphertext": _encode_binary(packet.ciphertext)}, error_message="Message upload failed.")

    def transcript(self, token: str, gid: str) -> list[ArchiveEntry]:
        def parse(value: object) -> list[ArchiveEntry]:
            if not isinstance(value, list):
                raise ValueError
            entries = [_archive_entry(item) for item in cast(list[object], value)]
            if (len({item.id for item in entries}) != len(entries)
                    or [item.index for item in entries] != sorted({item.index for item in entries})):
                raise ValueError
            return entries
        return self._request("GET", f"/api/groups/{quote(gid, safe='')}/messages", 200, parse,
                             headers={"Authorization": f"Bearer {token}"})

    def retrieve_message(self, token: str, gid: str, entry: ArchiveEntry) -> ApplicationMessage:
        def parse(value: object) -> ApplicationMessage:
            data = _object(value)
            if data.get("group_id") != gid or _archive_entry(data) != entry:
                raise ValueError
            return ApplicationMessage(gid, entry.epoch, _binary(data, "encrypted_sender_data"), _binary(data, "ciphertext"))
        return self._request("GET", f"/api/groups/{quote(gid, safe='')}/messages/{entry.index}", 200, parse,
                             headers={"Authorization": f"Bearer {token}"})

    def close(self) -> None:
        self._client.close()
