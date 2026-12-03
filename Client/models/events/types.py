from .group_joined import GroupJoined
from .group_members_updated import GroupMembersUpdated
from .message_received import MessageReceived

BackendEvent = GroupJoined | MessageReceived | GroupMembersUpdated
