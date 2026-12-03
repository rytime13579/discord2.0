from fastapi import FastAPI

from .routes.router import router


app = FastAPI(
    title="Forward-Secure Group Chat",
    description=(
        "Register peer WebSocket listeners, approve group invitations, "
        "publish group rosters, and archive encrypted messages. Use Authorize with "
        "your issued API token. Clients notify their peers and decrypt archived messages."
    ),
    openapi_tags=[
        {"name": "Users", "description": "Peer discovery and one-time public key packages."},
        {"name": "Invitations", "description": "Approve and claim signed packages for group membership."},
        {"name": "Groups", "description": "Group registration and founder-published epoch rosters."},
        {"name": "Messages", "description": "Ciphertext storage and membership-scoped transcripts."},
    ],
)
app.include_router(router)
