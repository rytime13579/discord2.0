import { expect, test } from "@playwright/test";
import { conversationTimeline } from "../src/chat/conversationTimeline";
import type { PersonalMessage } from "../src/chat/personalHistory";

function saved(id: string, index: number, group = "room", text = id): PersonalMessage {
  return { id, group, index, title: "Room", sender: "other", text };
}

test("conversation timeline filters by group ID and prefers live messages with the same ID", () => {
  const live = { id: "shared", index: 3, epoch: 2, sender: "local", text: "same text" };
  const timeline = conversationTimeline({ id: "room", history: [live] }, [
    saved("distinct", 1, "room", "same text"),
    saved("shared", 2, "room", "backup copy"),
    saved("distinct", 1, "room", "duplicate backup"),
    saved("other-only", 4, "other-room"),
  ]);

  expect(timeline.map(({ id, text }) => ({ id, text }))).toEqual([
    { id: "distinct", text: "same text" },
    { id: "shared", text: "same text" },
  ]);
  expect(timeline[1]).toBe(live);
});

test("conversation timeline orders existing backups and live messages by transcript index across epochs", () => {
  const group = { id: "room", history: [
    { id: "epoch-1", index: 2, epoch: 1, sender: "local", text: "earlier live" },
    { id: "epoch-3", index: 9, epoch: 3, sender: "local", text: "later live" },
  ] };

  // The existing backup format has no epoch and restore may return messages in upload order.
  const timeline = conversationTimeline(group, [saved("middle", 5), saved("first", 1)]);

  expect(timeline.map(({ id }) => id)).toEqual(["first", "epoch-1", "middle", "epoch-3"]);
});

test("conversation timeline preserves pending and failed live messages and their relative order", () => {
  const failed = { id: "failed", index: null, epoch: 1, sender: "local", text: "failed", failed: true } as const;
  const pending = { id: "pending", index: null, epoch: 2, sender: "local", text: "pending" };
  const timeline = conversationTimeline({ id: "room", history: [pending, failed] }, [
    saved("failed", 3),
    saved("confirmed", 4),
  ]);

  expect(timeline.map(({ id }) => id)).toEqual(["confirmed", "pending", "failed"]);
  expect(timeline[1]).toBe(pending);
  expect(timeline[2]).toBe(failed);
});
