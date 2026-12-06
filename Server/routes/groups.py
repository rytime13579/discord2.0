from collections.abc import Generator
from contextlib import contextmanager
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Response
from sqlalchemy.orm import Session

from Server.core.dependencies import CurrentIdentity, get_current_identity, get_db
from ..schemas.epoch_roster_update import EpochRosterResponse, EpochRosterUpdate
from ..schemas.group_registration import GroupRegistration, GroupResponse
from ..schemas.group_roster import GroupRoster
from ..schemas.rotation_turn import RotationReadiness, RotationTurn
from ..services import groups

router = APIRouter(tags=["Groups"], responses={401: {"description": "Missing or invalid bearer token"}})
Caller = Annotated[CurrentIdentity, Depends(get_current_identity)]
Database = Annotated[Session, Depends(get_db)]
GroupId = Annotated[str, Path(pattern=r"^[^\x00]+$")]
Epoch = Annotated[int, Path(ge=0, le=2**63 - 1)]


@contextmanager
def group_errors() -> Generator[None, None, None]:
    try:
        yield
    except groups.Forbidden as exc:
        raise HTTPException(403, str(exc)) from exc
    except groups.UnknownGroup as exc:
        raise HTTPException(404, str(exc)) from exc
    except groups.Conflict as exc:
        raise HTTPException(409, str(exc)) from exc
    except groups.ArchiveChanged as exc:
        raise HTTPException(409, str(exc), headers={"X-Archive-Rejection": "epoch-changed"}) from exc
    except groups.RemovalRequired as exc:
        raise HTTPException(409, str(exc), headers={"X-Archive-Rejection": "removal-required"}) from exc
    except groups.PublicationUpgrade as exc:
        raise HTTPException(409, str(exc), headers={"X-Archive-Rejection": "publication-upgrade"}) from exc
    except groups.RotationTurnLost as exc:
        raise HTTPException(409, str(exc), headers={"X-Archive-Rejection": "rotation-turn"}) from exc
    except groups.InvalidRoster as exc:
        raise HTTPException(422, str(exc)) from exc


@router.put("/{group_id}", summary="Register a group at epoch zero",
            responses={403: {"description": "Register the caller first"},
                        409: {"description": "Group ID has different genesis details"}})
def register(
    group_id: GroupId,
    data: GroupRegistration,
    caller: Caller,
    db: Database,
) -> GroupResponse:
    """Create an equal-member group using the caller's device identity and genesis leaf key."""
    with group_errors():
        return groups.register(db, group_id, caller.user_id, data)


@router.get("/{group_id}/roster", summary="Read the current group's device roster",
            responses={403: {"description": "Current group membership is required"},
                       404: {"description": "Unknown group"}})
def roster(group_id: GroupId, caller: Caller, db: Database, response: Response) -> GroupRoster:
    with group_errors():
        result = groups.current_roster(db, group_id, caller.user_id)
    response.headers["Cache-Control"] = "no-store"
    return result


@router.post("/{group_id}/epochs/{epoch}/rotation", summary="Request a rotation turn after applying the full epoch",
             responses={403: {"description": "An active equal-member browser is required"},
                        404: {"description": "Unknown group"},
                        409: {"description": "Epoch changed, has capacity, or needs revoked devices removed"}})
def claim_rotation(group_id: GroupId, epoch: Epoch, data: RotationReadiness, caller: Caller, db: Database) -> RotationTurn:
    if not caller.is_browser:
        raise HTTPException(403, "Rotation turns are available to enrolled browsers")
    with group_errors():
        return groups.claim_rotation(db, group_id, epoch, caller.user_id, data.transcript_hash)


@router.put("/{group_id}/epochs/{epoch}", summary="Publish a complete epoch roster",
            responses={403: {"description": "The current group policy does not authorize the caller"},
                        404: {"description": "Unknown group"},
                        409: {"description": "Skipped epoch, conflicting roster, or missing or mismatched invitation"},
                        422: {"description": "Invalid signed commit, epoch, or roster transition"}})
def publish(
    group_id: GroupId,
    epoch: Epoch,
    data: EpochRosterUpdate,
    caller: Caller,
    db: Database,
) -> EpochRosterResponse:
    """Publish a signed transition under the group's authorization policy.

    Include the claimed invitation ID when adding a member. Rotation and removal need no
    invitation. Retry with the original roster and invitation ID.
    """
    with group_errors():
        return groups.publish(
            db, group_id, epoch, caller.user_id, data.member_user_ids, data.invitation_id, data.membership,
            data.previous_message_count, coordinated_rotation=caller.is_browser, rotation_token=data.rotation_token,
        )
