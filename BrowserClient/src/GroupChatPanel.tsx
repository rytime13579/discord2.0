import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { FormEvent, ReactNode } from "react";
import { GroupChat, GroupEpochPending } from "./chat/groupChat";
import type { ChatView, Invitation } from "./chat/groupChat";
import { BrowserAuthError } from "./chat/browserAuth";
import type { BrowserSession } from "./chat/browserAuth";
import { Devices } from "./Devices";
import { HistoryRestore } from "./HistoryRestore";
import { connectLiveUpdates } from "./chat/liveUpdates";
import { getInvitationInbox, People, useRelationships } from "./People";

type WorkspacePage = "Friends" | "Inbox" | "Settings" | "Chat";

export function GroupChatPanel({ session, sessionEnded, accountError, children }: {
  session: BrowserSession;
  sessionEnded: () => void;
  accountError: string;
  children: ReactNode;
}) {
  const [chat, setChat] = useState<GroupChat>();
  const [view, setView] = useState<ChatView>({ groups: [], invitations: [] });
  const [selected, select] = useState("");
  const [destination, navigate] = useState<WorkspacePage>();
  const [createError, setCreateError] = useState("");
  const createDialog = useRef<HTMLDialogElement>(null);
  const thread = useRef<HTMLDivElement>(null);
  const followThread = useRef(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | GroupEpochPending>("");
  const [peopleUpdate, setPeopleUpdate] = useState(0);
  const actionRunning = useRef(false);
  const relationships = useRelationships(peopleUpdate);
  const invitations = getInvitationInbox(session, view);
  const inboxCount = (relationships.data?.inbox.incoming.length ?? 0)
    + invitations.incoming.filter(({ canDecide }) => canDecide).length;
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
    const refreshPeople = () => setPeopleUpdate((value) => value + 1);
    const disconnect = connectLiveUpdates(deviceId, () => {
      refreshPeople();
      void refresh();
    }, sessionEnded, refreshPeople);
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

  async function perform(action: (service: GroupChat) => Promise<void>, report?: (message: string) => void) {
    if (!chat || actionRunning.current) return false;
    actionRunning.current = true;
    setBusy(true);
    setError("");
    try {
      await action(chat);
      setView(await chat.sync());
      setPeopleUpdate((value) => value + 1);
      return true;
    } catch (problem) {
      const message = problem instanceof Error ? problem.message : "The chat request failed.";
      if (report) report(message);
      else setError(problem instanceof GroupEpochPending ? problem : message);
      if (problem instanceof BrowserAuthError && problem.status === 401) {
        sessionEnded();
      } else if (problem instanceof GroupEpochPending ||
          (problem instanceof BrowserAuthError && problem.archiveRejection === "epoch-changed")) {
        await chat.sync().then(setView, (failure: unknown) => {
          if (failure instanceof BrowserAuthError && failure.status === 401) sessionEnded();
        });
      } else if (problem instanceof BrowserAuthError && problem.status === 409 && report) {
        await chat.sync().then(setView, () => {});
        setPeopleUpdate((value) => value + 1);
      }
      return false;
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
  const page = destination ?? (group ? "Chat" : "Friends");
  const groupId = group?.id;
  const history = group?.history;

  useLayoutEffect(() => {
    followThread.current = true;
  }, [groupId]);

  useLayoutEffect(() => {
    const list = thread.current;
    if (page === "Chat" && list && followThread.current) list.scrollTop = list.scrollHeight;
  }, [groupId, history, page]);

  function createGroup(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const name = String(new FormData(form).get("group")).trim();
    if (!name) return;
    setCreateError("");
    void perform(async (service) => {
      select(await service.create(name));
      navigate("Chat");
    }, setCreateError).then((created) => {
      if (created) {
        form.reset();
        createDialog.current?.close();
      }
    });
  }

  const actionError = error instanceof GroupEpochPending
    ? (group?.id === error.groupId && group.epoch === error.epoch ? error.message : "")
    : error;
  const chatError = actionError || view.chatError;
  return (
    <div className="workspace-layout" data-page={page}>
      <aside className="workspace-sidebar" aria-label="Workspace sidebar">
        <div className="workspace-brand"><span aria-hidden="true">G</span> Group Chat</div>
        <nav aria-label="Workspace">
          {(["Friends", "Inbox"] as const).map((item) => (
            <button key={item} type="button" aria-current={page === item ? "page" : undefined}
              aria-description={item === "Inbox" && inboxCount > 0 ? inboxCount + " awaiting your response" : undefined}
              onClick={() => navigate(item)}>
              {item}
              {item === "Inbox" && inboxCount > 0 && (
                <span className="inbox-count" aria-hidden="true">{inboxCount}</span>
              )}
            </button>
          ))}
        </nav>
        <section className="group-sidebar">
          <div className="group-heading">
            <h2>Groups</h2>
            <button className="add-group" type="button" aria-label="Create group chat" title="Create group chat"
              disabled={!chat || busy} onClick={() => {
                setCreateError("");
                createDialog.current?.showModal();
              }}>+</button>
          </div>
          <nav aria-label="Groups">
            {view.groups.map((item) => (
              <button key={item.id} type="button" value={item.id}
                aria-current={page === "Chat" && groupId === item.id ? "page" : undefined}
                onClick={() => {
                  select(item.id);
                  navigate("Chat");
                }}>{item.name}</button>
            ))}
          </nav>
        </section>
        <footer className="workspace-profile" aria-label="Profile">
          <span className="workspace-avatar" aria-hidden="true">{username.slice(0, 2).toUpperCase()}</span>
          <strong>{username}</strong>
          <button className="settings-button" type="button" aria-label="Settings" title="Settings"
            aria-current={page === "Settings" ? "page" : undefined} onClick={() => navigate("Settings")}>
            <span aria-hidden="true">⚙</span>
          </button>
        </footer>
      </aside>
      <div className="workspace">
        <header className="workspace-header">
          <h1>{page === "Chat" ? group?.name : page}</h1>
          <button type="button" disabled={!chat || busy} onClick={() => void perform(async () => {})}>Sync chat</button>
        </header>
        <main className="workspace-content">
          {accountError && <p className="workspace-alert" role="alert">{accountError}</p>}
          {chatError && <p className="workspace-alert" role="alert">{chatError}</p>}
          <People page={page === "Friends" || page === "Inbox" ? page : undefined}
            openInbox={() => navigate("Inbox")} groups={view.groups} relationships={relationships}
            invitations={invitations} chatBusy={!chat || busy}
            invite={(id, accountId, report) => perform((service) => service.inviteFriend(id, accountId), report)}
            actOnInvitation={(action: "accept" | "decline" | "enroll", invitation: Invitation, report) =>
              perform((service) => service[action](invitation), report)} />
          <div className="workspace-page settings-page" hidden={page !== "Settings"}>
            {children}
            <Devices deviceId={deviceId} sessionEnded={sessionEnded} />
            <fieldset disabled={!chat || busy}>
              <section className="people-panel" aria-label="Personal history">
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
            </fieldset>
          </div>
          {group && (
            <div className="chat-layout" hidden={page !== "Chat"}>
              <section key={group.id} className="conversation" aria-label="Conversation">
                <p className="chat-epoch">{group.epoch === null ? "Membership ended" : "Epoch " + group.epoch}</p>
                <div className="thread" ref={thread} tabIndex={0} onScroll={(event) => {
                  const list = event.currentTarget;
                  followThread.current = list.scrollHeight - list.scrollTop - list.clientHeight < 24;
                }}>
                  {group.history.length === 0 && <p>No messages yet.</p>}
                  <ol aria-label="Messages" aria-live="polite">
                    {group.history.map((entry) => (
                      <li key={entry.id}>
                        <strong>{entry.sender === deviceId ? "You" : entry.sender}</strong>
                        <p><span>{entry.text}</span>{entry.failed ? " (not sent)" : entry.index === null ? " (pending)" : ""}</p>
                        {entry.failed && group.epoch !== null && group.epoch > entry.epoch && (
                          <button type="button" disabled={busy} onClick={() => void perform((service) => service.recoverSend(group.id, entry.id))}>
                            Recover send
                          </button>
                        )}
                      </li>
                    ))}
                  </ol>
                </div>
                <form className="composer" onSubmit={(event) => {
                  if (group.epoch === null) {
                    event.preventDefault();
                    return;
                  }
                  submit(event, "message", (service, value) => service.send(group.id, value));
                }}>
                  <input aria-label="Message" name="message" placeholder="Write a message" required
                    disabled={!chat || busy || group.epoch === null} />
                  <button className="primary" disabled={!chat || busy || group.epoch === null}>Send</button>
                </form>
              </section>
              <section className="member-panel" aria-labelledby="members-heading">
                <div className="member-heading">
                  <h2 id="members-heading">Members</h2>
                  <span className="people-state">{group.members.length}</span>
                </div>
                <ul className="people-list" aria-label="Group devices">
                  {group.members.map((id) => (
                    <li key={id}>
                      <div className="member-identity">
                        <span className="workspace-avatar" aria-hidden="true">{id === deviceId ? username.slice(0, 2).toUpperCase() : id.slice(-2).toUpperCase()}</span>
                        <div>{id === deviceId ? username : id}{id === deviceId && <small>You</small>}</div>
                      </div>
                      {group.canManage && id !== deviceId && (
                        <button type="button" disabled={busy} onClick={() => void perform((service) => service.remove(group.id, id))}>
                          Remove device
                        </button>
                      )}
                    </li>
                  ))}
                </ul>
                {group.canManage && (
                  <form key={group.id} className="member-invite" onSubmit={(event) =>
                    submit(event, "target", (service, value) => service.invite(group.id, value, group.policy))}>
                    {group.policy === "equal-member" ? (
                      <label>Account to invite <select name="target" required defaultValue="" disabled={busy}>
                        <option value="" disabled>Select an account</option>
                        {view.accounts?.map((account) => <option key={account.account_id} value={account.account_id}>{account.username}</option>)}
                      </select></label>
                    ) : <label>Device ID <input name="target" required disabled={busy} /></label>}
                    <button disabled={busy}>{group.policy === "equal-member" ? "Invite account" : "Invite device"}</button>
                  </form>
                )}
              </section>
            </div>
          )}
        </main>
      </div>
      <dialog className="create-group" ref={createDialog} aria-labelledby="create-group-title">
        <h2 id="create-group-title">Create group chat</h2>
        {createError && <p role="alert">{createError}</p>}
        <form onSubmit={createGroup}>
          <label>Group name <input name="group" required disabled={busy} /></label>
          <div className="actions">
            <button type="button" onClick={() => createDialog.current?.close()}>Cancel</button>
            <button className="primary" disabled={!chat || busy}>Create group</button>
          </div>
        </form>
      </dialog>
    </div>
  );
}
