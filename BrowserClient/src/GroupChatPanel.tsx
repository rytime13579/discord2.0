import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { GroupChat, GroupEpochPending } from "./chat/groupChat";
import type { ChatView } from "./chat/groupChat";
import { BrowserAuthError } from "./chat/browserAuth";
import type { BrowserSession } from "./chat/browserAuth";
import { HistoryRestore } from "./HistoryRestore";
import { connectLiveUpdates } from "./chat/liveUpdates";

export function GroupChatPanel({ session, sessionEnded }: { session: BrowserSession; sessionEnded: () => void }) {
  const [chat, setChat] = useState<GroupChat>();
  const [view, setView] = useState<ChatView>({ groups: [], invitations: [] });
  const [selected, select] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | GroupEpochPending>("");
  const actionRunning = useRef(false);
  const { username, device_id: deviceId, device_challenge: challenge } = session;

  useEffect(() => {
    let mounted = true;
    void GroupChat.open(username, deviceId).then(async (service) => {
      if (!mounted) return;
      setChat(service);
      const next = await service.sync();
      if (mounted) setView(next);
    }).catch((problem: unknown) => {
      if (mounted) setError(problem instanceof Error ? problem.message : "Could not open chat.");
    });
    return () => { mounted = false; };
  }, [username, deviceId]);

  useEffect(() => {
    if (!chat || !deviceId) return;
    let mounted = true;
    async function refresh() {
      if (!chat) return;
      try {
        const next = await chat.sync();
        if (mounted) setView(next);
      } catch {
        // The next reconnect or explicit sync retries durable work.
      }
    }
    const disconnect = connectLiveUpdates(deviceId, () => { void refresh(); }, sessionEnded);
    return () => {
      mounted = false;
      disconnect();
    };
  }, [chat, deviceId, challenge, sessionEnded]);

  useEffect(() => {
    const retryAt = view.rotationRetryAt;
    if (!chat || retryAt === undefined) return;
    let mounted = true;
    const timer = window.setTimeout(() => {
      void chat.sync().then((next) => {
        if (mounted) setView(next);
      }).catch((problem: unknown) => {
        if (mounted && problem instanceof BrowserAuthError && problem.status === 401) sessionEnded();
      });
    }, Math.max(0, retryAt - performance.now()));
    return () => {
      mounted = false;
      window.clearTimeout(timer);
    };
  }, [chat, view.rotationRetryAt, sessionEnded]);

  async function perform(action: (service: GroupChat) => Promise<void>) {
    if (!chat || actionRunning.current) return;
    actionRunning.current = true;
    setBusy(true);
    setError("");
    try {
      await action(chat);
      setView(await chat.sync());
    } catch (problem) {
      setError(problem instanceof GroupEpochPending ? problem :
        problem instanceof Error ? problem.message : "The chat request failed.");
      if (problem instanceof BrowserAuthError && problem.status === 401) {
        sessionEnded();
      } else if (problem instanceof GroupEpochPending ||
          (problem instanceof BrowserAuthError && problem.archiveRejection === "epoch-changed")) {
        await chat.sync().then(setView, (failure: unknown) => {
          if (failure instanceof BrowserAuthError && failure.status === 401) sessionEnded();
        });
      }
    } finally {
      actionRunning.current = false;
      setBusy(false);
    }
  }

  function submit(event: FormEvent<HTMLFormElement>, field: string, action: (service: GroupChat, value: string) => Promise<void>) {
    event.preventDefault();
    const form = event.currentTarget;
    const value = String(new FormData(form).get(field)).trim();
    if (value) void perform(async (service) => {
      await action(service, value);
      form.reset();
    });
  }

  const group = view.groups.find((item) => item.id === selected) ?? view.groups[0];
  const actionError = error instanceof GroupEpochPending
    ? (group?.id === error.groupId && group.epoch === error.epoch ? error.message : "")
    : error;
  const chatError = actionError || view.chatError;
  return (
    <section aria-label="Chat">
      <h2>Groups</h2>
      {chatError && <p role="alert">{chatError}</p>}
      <fieldset disabled={!chat || busy}>
        <button onClick={() => void perform(async () => {})}>Sync chat</button>
        <section aria-label="Personal history">
          <h3>Personal history</h3>
          {view.personalHistory ? (
            <>
              <p>History key version {view.personalHistory.version}</p>
              {view.personalHistory.error && <p role="alert">{view.personalHistory.error}</p>}
              <button onClick={() => void perform((service) => service.rotateHistory())}>Rotate history key</button>
              <ol aria-label="Saved messages">
                {view.personalHistory.messages.map((message) => (
                  <li key={message.group + "/" + message.id}>
                    <strong>{message.title}</strong>{" "}<span>{message.text}</span>
                  </li>
                ))}
              </ol>
            </>
          ) : (
            <form onSubmit={(event) => {
              event.preventDefault();
              const form = event.currentTarget;
              const passphrase = String(new FormData(form).get("history-passphrase"));
              form.reset();
              void perform((service) => service.unlockHistory(passphrase));
            }}>
              <label>History passphrase <input name="history-passphrase" type="password" minLength={12} required autoComplete="off" /></label>
              <button>Unlock personal history</button>
            </form>
          )}
          {chat && <HistoryRestore key={view.personalHistory ? "unlocked" : "locked"} account={username}
            unlocked={Boolean(view.personalHistory)}
            restore={async (secret) => {
              await chat.recoverHistory(secret);
              setView(await chat.sync());
            }}
            recoverySecret={() => chat.historyRecoverySecret()} />}
        </section>
        <form onSubmit={(event) => submit(event, "group", (service, name) => service.create(name))}>
          <label>Group name <input name="group" required /></label>
          <button>Create group</button>
        </form>
        {view.invitations.some((item) => ["pending", "accepted", "claimed"].includes(item.status)) && (
          <ul aria-label="Invitations">
            {view.invitations.map((item) => {
              const isInvitee = item.invitee_account_id
                ? item.invitee_account_id === session.account_id && item.inviter_user_id !== session.device_id
                  && !view.groups.some((entry) => entry.id === item.group_id && entry.epoch !== null)
                : item.invitee_user_id === session.device_id;
              if (item.status === "pending" && isInvitee) {
                return <li key={item.invitation_id}>{item.group_name}{" "}
                  <button onClick={() => void perform((service) => service.accept(item))}>Accept invitation</button>
                </li>;
              }
              if (["accepted", "claimed"].includes(item.status) && item.inviter_user_id === session.device_id) {
                return <li key={item.invitation_id}>{item.group_name}{" "}
                  <button onClick={() => void perform((service) => service.enroll(item))}>Enroll device</button>
                </li>;
              }
              return null;
            })}
          </ul>
        )}
        {view.groups.length > 0 && (
          <label>Group <select aria-label="Group" value={group?.id ?? ""} onChange={(event) => select(event.target.value)}>
            {view.groups.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}
          </select></label>
        )}
        {group && (
          <>
            <h3>{group.name}</h3>
            <p>{group.epoch === null ? "Membership ended" : "Epoch " + group.epoch}</p>
            <ol aria-label="Messages">
              {group.history.map((entry) => (
                <li key={entry.id}><strong>{entry.sender === session.device_id ? "You" : entry.sender}</strong>{" "}
                  <span>{entry.text}</span>{entry.failed ? " (not sent)" : entry.index === null ? " (pending)" : ""}
                  {entry.failed && group.epoch !== null && group.epoch > entry.epoch && (
                    <button type="button" onClick={() => void perform((service) => service.recoverSend(group.id, entry.id))}>
                      Recover send
                    </button>
                  )}
                </li>
              ))}
            </ol>
            {group.epoch !== null && (
              <form onSubmit={(event) => submit(event, "message", (service, value) => service.send(group.id, value))}>
                <label>Message <input name="message" required /></label>
                <button>Send</button>
              </form>
            )}
            {group.canManage && (
              <>
                <form onSubmit={(event) => submit(event, "target", (service, value) => service.invite(group.id, value, group.policy))}>
                  {group.policy === "equal-member" ? (
                    <label>Account to invite <select name="target" required defaultValue="">
                      <option value="" disabled>Select an account</option>
                      {view.accounts?.map((account) => <option key={account.account_id} value={account.account_id}>{account.username}</option>)}
                    </select></label>
                  ) : <label>Device ID <input name="target" required /></label>}
                  <button>{group.policy === "equal-member" ? "Invite account" : "Invite device"}</button>
                </form>
                <ul aria-label="Group devices">
                  {group.members.filter((id) => id !== session.device_id).map((id) => (
                    <li key={id}>{id}{" "}
                      <button onClick={() => void perform((service) => service.remove(group.id, id))}>Remove device</button>
                    </li>
                  ))}
                </ul>
              </>
            )}
          </>
        )}
      </fieldset>
    </section>
  );
}
