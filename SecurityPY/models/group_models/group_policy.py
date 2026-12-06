from typing import Literal

type GroupPolicy = Literal["legacy", "equal-member"]


def require_policy(policy: object) -> GroupPolicy:
    if policy == "legacy":
        return "legacy"
    if policy == "equal-member":
        return "equal-member"
    raise ValueError("Unsupported group policy.")


def require_committer(policy: GroupPolicy, sender: int, action: str, target: int | tuple[int, ...] | None = None) -> None:
    if require_policy(policy) == "legacy" and sender != 0 and action != "add":
        raise ValueError("Only the founder at leaf 0 may remove members or rotate the epoch under the legacy policy.")
    if isinstance(target, tuple):
        if policy != "equal-member":
            raise ValueError("Removing multiple leaves requires equal-member policy.")
        removing_sender = sender in target
    else:
        removing_sender = sender == target
    if action == "remove" and removing_sender:
        raise ValueError("A device cannot sign its own removal.")
