from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from os import environ

from fastapi import FastAPI

from demo_config import get_demo_key

from .routes.router import router


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    _ = get_demo_key(environ)
    yield


app = FastAPI(
    lifespan=lifespan,
    title="6200 Foward-Secure Group Messaging",
    description=(
        "Register peer WebSocket listeners, approve group invitations, "
        "publish group rosters, and archive encrypted messages. Use Authorize with "
        "your configured API token. Peers handle live delivery and decryption."
    ),
    openapi_tags=[
        {"name": "Users", "description": "Peer discovery and one-time public key packages."},
        {"name": "Invitations", "description": "Approve and claim signed packages for group membership."},
        {"name": "Groups", "description": "Group registration and founder-published epoch rosters."},
        {"name": "Messages", "description": "Ciphertext storage and membership-scoped transcripts."},
    ],
)
app.include_router(router)
