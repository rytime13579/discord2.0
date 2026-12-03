from os import environ
from secrets import compare_digest
from typing import Annotated

from fastapi import Depends, HTTPException
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials

from demo_config import get_demo_key

from .dependencies import bearer

DemoKey = Annotated[str | None, Depends(APIKeyHeader(name="X-Demo-Key", auto_error=False))]
OptionalBearer = Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]


def require_demo(key: str | None) -> None:
    if key:
        expected = get_demo_key(environ)
        if expected is not None and compare_digest(expected.encode(), key.encode()):
            return
    raise HTTPException(401, "Invalid demo credential")
