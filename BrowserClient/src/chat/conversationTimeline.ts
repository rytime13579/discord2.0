import type { ChatView } from "./groupChat";
import type { PersonalMessage } from "./personalHistory";

type ConversationGroup = Pick<ChatView["groups"][number], "id" | "history">;
type LiveMessage = ConversationGroup["history"][number];
type RecoveredMessage = Pick<PersonalMessage, "id" | "sender" | "text" | "index"> & {
  epoch?: never;
  failed?: never;
};

export function conversationTimeline(
  group: ConversationGroup,
  recovered: readonly PersonalMessage[] = [],
): (LiveMessage | RecoveredMessage)[] {
  const messages = new Map<string, LiveMessage | RecoveredMessage>();
  for (const entry of group.history) {
    if (!messages.has(entry.id)) messages.set(entry.id, entry);
  }
  for (const { group: groupId, id, sender, text, index } of recovered) {
    if (groupId === group.id && !messages.has(id)) {
      messages.set(id, { id, sender, text, index });
    }
  }

  // Backups already carry the group-wide transcript index. A stable sort
  // leaves unconfirmed live messages in their existing tail order.
  return [...messages.values()].sort((a, b) => (a.index ?? Infinity) - (b.index ?? Infinity));
}
