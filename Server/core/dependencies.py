from collections.abc import Generator
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, HTTPException, Request, Response
from fastapi.security import APIKeyCookie, HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from ..models import ApiCredential, User
from ..models.api_credential import digest_api_token
from ..services import browser_auth
from .database import get_session_factory as get_session_factory


@dataclass(frozen=True)
class CurrentIdentity:
    user_id: str
    signing_public_key: bytes
    is_browser: bool = False


bearer = HTTPBearer(auto_error=False)
browser_cookie = APIKeyCookie(name=browser_auth.COOKIE, auto_error=False)


def get_db() -> Generator[Session, None, None]:
    factory = get_session_factory()
    session = factory()
    try:
        yield session
    except BaseException:
        session.rollback()
        raise
    finally:
        session.close()


def get_current_identity(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    request: Request,
    response: Response,
    token: Annotated[str | None, Depends(browser_cookie)],
) -> CurrentIdentity:
    if credentials is not None and credentials.scheme.lower() == "bearer":
        digest = digest_api_token(credentials.credentials)
        try:
            with get_session_factory()() as db:
                user = db.scalar(
                    select(User)
                    .join(ApiCredential, ApiCredential.user_id == User.user_id)
                    .where(ApiCredential.token_digest == digest)
                )
                if user is not None:
                    return CurrentIdentity(user.user_id, user.signing_public_key)
        except SQLAlchemyError:
            raise HTTPException(503, "Authentication temporarily unavailable") from None
    elif token and "Authorization" not in request.headers:
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            browser_auth.require_same_origin(request)
        try:
            with get_session_factory()() as db:
                session = browser_auth.find_session(db, token)
                if session is not None and session.device_id is not None:
                    device_user = db.get_one(User, session.device_id)
                    response.headers["Cache-Control"] = "no-store"
                    return CurrentIdentity(device_user.user_id, device_user.signing_public_key, is_browser=True)
        except SQLAlchemyError:
            raise HTTPException(503, "Authentication temporarily unavailable") from None

    raise HTTPException(
        status_code=401,
        detail="Invalid authentication credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
