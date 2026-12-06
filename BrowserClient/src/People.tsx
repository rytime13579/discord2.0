import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { BrowserAuthError } from "./chat/browserAuth";
import type { BrowserSession } from "./chat/browserAuth";
import type { ChatView, Invitation } from "./chat/groupChat";
import {
  decideFriendRequest, discoverUsers, listFriendRequests, listFriends, sendFriendRequest,
} from "./chat/people";
import type { DiscoveryResult, Friend, FriendRequestInbox } from "./chat/people";

const relationshipLabels = {
  sent: "Request pending",
  incoming: "Respond in Inbox",
  friend: "Already friends",
};

const friendViews = ["Online", "All friends", "Add friends"] as const;
const requestStatus = { pending: "Request pending", accepted: "Request accepted", declined: "Request declined" };
const invitationStatus = {
  pending: "Invitation pending",
  accepted: "Joining",
  claimed: "Joining",
  completed: "Enrollment complete",
  expired: "Invitation expired",
  declined: "Invitation declined",
};

type InvitationAction = "accept" | "decline" | "enroll";
type Report = (message: string) => void;

export function useRelationships(update: number) {
  const [data, setData] = useState<{ friends: Friend[]; inbox: FriendRequestInbox }>();
  const [error, setError] = useState("");
  const latestLoad = useRef(0);

  const refresh = useCallback(async () => {
    const generation = ++latestLoad.current;
    try {
      const [friends, inbox] = await Promise.all([listFriends(), listFriendRequests()]);
      if (latestLoad.current === generation) {
        setData({ friends, inbox });
        setError("");
      }
    } catch (problem) {
      // A background read can use the previous cookie during renewal. The live connection checks the current session.
      if (latestLoad.current !== generation || (problem instanceof BrowserAuthError && problem.status === 401)) return;
      setError(problem instanceof Error ? problem.message : "Could not reach the chat server.");
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh, update]);

  return { data, error, refresh };
}

interface InvitationRow {
  item: Invitation;
  canDecide: boolean;
  canEnroll: boolean;
  status: string;
}

export function getInvitationInbox(session: BrowserSession, view: ChatView) {
  const incoming: InvitationRow[] = [];
  const outgoing: InvitationRow[] = [];

  for (const item of view.invitations) {
    const received = item.inviter_user_id !== session.device_id && (item.invitee_account_id
      ? item.invitee_account_id === session.account_id : item.invitee_user_id === session.device_id);
    const sent = !received && (item.inviter_user_id === session.device_id
      || (item.inviter_account_id === session.account_id && item.invitee_account_id !== session.account_id));
    if (!sent && !received) continue;

    const group = view.groups.find(({ id }) => id === item.group_id);
    const awaitingEnrollment = item.status === "accepted" || item.status === "claimed";
    const awaitingDelivery = !sent && item.status === "completed"
      && item.invitee_user_id === session.device_id
      && (group?.epoch == null ? group?.joinedEpoch !== item.joined_epoch
        : group.epoch < (item.joined_epoch ?? 0));
    (sent ? outgoing : incoming).push({
      item,
      canDecide: !sent && item.status === "pending" && (!group || group.epoch === null),
      canEnroll: sent && !item.invitee_account_id && item.inviter_user_id === session.device_id && awaitingEnrollment,
      status: awaitingDelivery ? "Joining" : invitationStatus[item.status],
    });
  }

  return { incoming, outgoing };
}

interface PeopleProps {
  page: "Friends" | "Inbox" | undefined;
  openInbox: () => void;
  groups: ChatView["groups"];
  relationships: ReturnType<typeof useRelationships>;
  invitations: ReturnType<typeof getInvitationInbox>;
  chatBusy: boolean;
  invite: (groupId: string, accountId: string, report: Report) => Promise<boolean>;
  actOnInvitation: (action: InvitationAction, item: Invitation, report: Report) => Promise<boolean>;
}

function InvitationRows({ items, outgoing, chatBusy, act }: {
  items: InvitationRow[];
  outgoing?: boolean;
  chatBusy: boolean;
  act: (action: InvitationAction, item: Invitation) => void;
}) {
  if (!items.length) return <p>{outgoing ? "No sent group invitations." : "No group invitations received."}</p>;
  return (
    <ul className="people-list" aria-label={outgoing ? "Sent group invitations" : "Incoming group invitations"}>
      {items.map(({ item, canDecide, canEnroll, status }) => {
        const username = outgoing ? item.invitee_username : item.inviter_username;
        const device = outgoing ? item.invitee_user_id : item.inviter_user_id;
        return (
          <li key={item.invitation_id}>
            <div>
              <strong>{item.group_name}</strong>
              <div>{outgoing ? "To " : "From "}{username ? "@" + username : device}</div>
              <span className="people-state">{status}</span>
            </div>
            {canDecide && (
              <div className="actions">
                <button type="button" disabled={chatBusy} onClick={() => act("accept", item)}>Accept invitation</button>
                <button type="button" disabled={chatBusy} onClick={() => act("decline", item)}>Decline invitation</button>
              </div>
            )}
            {canEnroll && <button type="button" disabled={chatBusy} onClick={() => act("enroll", item)}>Enroll device</button>}
          </li>
        );
      })}
    </ul>
  );
}

export function People({ page, openInbox, groups, relationships, invitations, chatBusy, invite, actOnInvitation }: PeopleProps) {
  const [results, setResults] = useState<DiscoveryResult[]>();
  const [pending, setPending] = useState<string | null>(null);
  const [searchError, setSearchError] = useState("");
  const [peopleError, setPeopleError] = useState("");
  const [inviteError, setInviteError] = useState("");
  const [notice, setNotice] = useState("");
  const [friendView, setFriendView] = useState<(typeof friendViews)[number]>("Online");
  const [inviteeId, setInviteeId] = useState<string>();
  const inviteDialog = useRef<HTMLDialogElement>(null);
  const loadError = relationships.error;

  async function perform(action: string, task: () => Promise<void>, report: Report = setPeopleError) {
    setPending(action);
    report("");
    try {
      await task();
    } catch (problem) {
      report(problem instanceof Error ? problem.message : "Could not reach the chat server.");
    } finally {
      setPending(null);
    }
  }

  function search(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending !== null) return;
    const term = String(new FormData(event.currentTarget).get("username")).trim();
    setResults(undefined);
    if (term) void perform("search", async () => {
      setResults(await discoverUsers(term));
      await relationships.refresh();
    }, setSearchError);
    else setSearchError("");
  }

  function send(person: DiscoveryResult) {
    return perform(person.account_id, async () => {
      const updated = await sendFriendRequest(person.account_id);
      setResults((current) => current?.map((item) => item.account_id === updated.account_id ? updated : item));
      await relationships.refresh();
    }, setSearchError);
  }

  function decide(requestId: string, decision: "accept" | "decline") {
    return perform(requestId, async () => {
      await decideFriendRequest(requestId, decision);
      await relationships.refresh();
    });
  }

  const friends = relationships.data?.friends;
  const inbox = relationships.data?.inbox;
  const visibleFriends = friends?.filter((friend) => friendView === "All friends" || friend.online);

  function relationship(person: DiscoveryResult): DiscoveryResult["relationship"] {
    if (!inbox || !friends) return person.relationship;
    if (friends.some((friend) => friend.account_id === person.account_id)) return "friend";
    if (inbox.incoming.some(({ account }) => account.account_id === person.account_id)) return "incoming";
    if (inbox.sent.some(({ account, status }) => status === "pending" && account.account_id === person.account_id)) return "sent";
    return "none";
  }

  function eligibleGroups(friend: Friend) {
    return groups.filter((group) => group.canManage && friend.invitable_group_ids.includes(group.id));
  }

  const invitee = friends?.find((friend) => friend.account_id === inviteeId);
  const choices = invitee ? eligibleGroups(invitee) : [];

  function openInvite(friend: Friend) {
    setInviteeId(friend.account_id);
    setInviteError("");
    setNotice("");
    inviteDialog.current?.showModal();
  }

  async function submitInvite(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const groupId = new FormData(event.currentTarget).get("group");
    const group = choices.find((choice) => choice.id === groupId);
    if (!group || !invitee) return;
    setInviteError("");
    if (await invite(group.id, invitee.account_id, setInviteError)) {
      setNotice("Invitation to " + group.name + " sent to @" + invitee.username + ".");
      inviteDialog.current?.close();
    }
  }

  function act(action: InvitationAction, item: Invitation) {
    setPeopleError("");
    void actOnInvitation(action, item, setPeopleError);
  }

  return (
    <section className="people" hidden={!page} aria-label={page}>
      <div className="workspace-tabs" role="group" aria-label="Friends views" hidden={page !== "Friends"}>
        {friendViews.map((name) => (
          <button key={name} type="button" aria-pressed={friendView === name} onClick={() => setFriendView(name)}>
            {name}
          </button>
        ))}
      </div>
      <div className="workspace-page">
        {(peopleError || loadError) && <p role="alert">{peopleError || loadError}</p>}
        {notice && <p role="status">{notice}</p>}
        <section aria-label="Discover users" className="people-panel" aria-busy={pending === "search"}
          hidden={page !== "Friends" || friendView !== "Add friends"}>
          <form className="friend-search" role="search" onSubmit={search}>
            <input name="username" type="search" aria-label="Search by username" placeholder="Search by username"
              autoComplete="off" maxLength={128} required />
            <button className="primary" disabled={pending !== null}>{pending === "search" ? "Searching…" : "Search"}</button>
          </form>
          {searchError && <p role="alert">{searchError}</p>}
          {results?.length === 0 && <p>No matching usernames were found.</p>}
          {Boolean(results?.length) && (
            <ul className="people-list" aria-label="Search results">
              {results?.map((person) => {
                const state = relationship(person);
                return (
                  <li key={person.account_id}>
                    <strong>@{person.username}</strong>
                    {state === "none" ? (
                      <button type="button" disabled={pending !== null} onClick={() => void send(person)}>
                        {pending === person.account_id ? "Sending…" : "Send request"}
                      </button>
                    ) : state === "incoming" ? (
                      <button type="button" onClick={openInbox}>{relationshipLabels.incoming}</button>
                    ) : <span className="people-state">{relationshipLabels[state]}</span>}
                  </li>
                );
              })}
            </ul>
          )}
        </section>
        <section aria-label={friendView === "Online" ? "Online friends" : "All friends"}
          hidden={page !== "Friends" || friendView === "Add friends"}>
          {friends === undefined && !loadError && <p>Loading friends…</p>}
          {friends?.length === 0 && <p>No friends yet.</p>}
          {Boolean(friends?.length) && visibleFriends?.length === 0 && <p>No friends are online.</p>}
          {Boolean(visibleFriends?.length) && (
            <ul className="people-list" aria-label="Friends">
              {visibleFriends?.map((friend) => (
                <li key={friend.account_id}>
                  <div>
                    <strong>@{friend.username}</strong>
                    <span className="people-state friend-presence" data-online={friend.online}>
                      {friend.online ? "Online" : "Offline"}
                    </span>
                  </div>
                  {eligibleGroups(friend).length > 0 && (
                    <button type="button" disabled={chatBusy} onClick={() => openInvite(friend)}>Invite to group</button>
                  )}
                </li>
              ))}
            </ul>
          )}
        </section>
        <div hidden={page !== "Inbox"}>
          <section className="people-panel" aria-labelledby="friend-requests-heading">
            <h2 id="friend-requests-heading">Friend requests</h2>
            {inbox === undefined && !loadError && <p>Loading friend requests…</p>}
            {inbox?.incoming.length === 0 && <p>No pending friend requests.</p>}
            {Boolean(inbox?.incoming.length) && (
              <ul className="people-list" aria-label="Incoming friend requests">
                {inbox?.incoming.map(({ request_id, account }) => (
                  <li key={request_id}>
                    <strong>@{account.username}</strong>
                    <div className="actions">
                      <button type="button" disabled={pending !== null} onClick={() => void decide(request_id, "accept")}>Accept</button>
                      <button type="button" disabled={pending !== null} onClick={() => void decide(request_id, "decline")}>Decline</button>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </section>
          <section className="people-panel" aria-labelledby="group-invitations-heading">
            <h2 id="group-invitations-heading">Group invitations</h2>
            <InvitationRows items={invitations.incoming} {...{ chatBusy, act }} />
          </section>
          <section className="people-panel" aria-labelledby="sent-heading">
            <h2 id="sent-heading">Sent</h2>
            <ul className="people-list" aria-label="Sent friend requests">
              {inbox?.sent.map(({ request_id, account, status }) => (
                <li key={request_id}><strong>@{account.username}</strong><span className="people-state">{requestStatus[status]}</span></li>
              ))}
            </ul>
            <InvitationRows items={invitations.outgoing} outgoing {...{ chatBusy, act }} />
          </section>
        </div>
      </div>
      <dialog ref={inviteDialog} aria-labelledby="friend-invite-title" onClose={() => setInviteeId(undefined)}>
        <h3 id="friend-invite-title">Invite to group</h3>
        {invitee && <p>Invite @{invitee.username}</p>}
        {inviteError && <p role="alert">{inviteError}</p>}
        {choices.length === 0 && <p>No eligible groups.</p>}
        <form onSubmit={(event) => void submitInvite(event)}>
          {choices.length > 0 && (
            <label>Group to invite to <select key={inviteeId} name="group" required defaultValue="">
              <option value="" disabled>Select a group</option>
              {choices.map((group) => <option key={group.id} value={group.id}>{group.name}</option>)}
            </select></label>
          )}
          <div className="actions">
            {choices.length > 0 && <button disabled={chatBusy}>Send invitation</button>}
            <button type="button" onClick={() => inviteDialog.current?.close()}>Cancel</button>
          </div>
        </form>
      </dialog>
    </section>
  );
}
