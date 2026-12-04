import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { Devices } from "./Devices";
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

const friendFilters = { all: "All friends", online: "Online", offline: "Offline" } as const;
const requestStatus = { pending: "Request pending", accepted: "Request accepted", declined: "Request declined" };
const invitationStatus = {
  pending: "Invitation pending",
  accepted: "Accepted, awaiting enrollment",
  claimed: "Accepted, awaiting enrollment",
  completed: "Enrollment complete",
  expired: "Invitation expired",
  declined: "Invitation declined",
};

type InvitationAction = "accept" | "decline" | "enroll";
type Report = (message: string) => void;

interface PeopleProps {
  session: BrowserSession;
  sessionEnded: () => void;
  view: ChatView;
  update: number;
  chatBusy: boolean;
  invite: (groupId: string, accountId: string, report: Report) => Promise<boolean>;
  actOnInvitation: (action: InvitationAction, item: Invitation, report: Report) => Promise<boolean>;
}

function InvitationRows({ items, outgoing, chatBusy, session, view, act }: {
  items: Invitation[];
  outgoing: boolean;
  chatBusy: boolean;
  session: BrowserSession;
  view: ChatView;
  act: (action: InvitationAction, item: Invitation) => void;
}) {
  if (!items.length) return <p>{outgoing ? "No sent group invitations." : "No group invitations received."}</p>;
  return (
    <ul className="people-list" aria-label={outgoing ? "Sent group invitations" : "Incoming group invitations"}>
      {items.map((item) => {
        const username = outgoing ? item.invitee_username : item.inviter_username;
        const device = outgoing ? item.invitee_user_id : item.inviter_user_id;
        const canDecide = !outgoing && item.status === "pending"
          && !view.groups.some((group) => group.id === item.group_id && group.epoch !== null);
        const canEnroll = outgoing && item.inviter_user_id === session.device_id
          && (item.status === "accepted" || item.status === "claimed");
        return (
          <li key={item.invitation_id}>
            <div>
              <strong>{item.group_name}</strong>
              <div>{outgoing ? "To " : "From "}{username ? "@" + username : device}</div>
              <span className="people-state">{invitationStatus[item.status]}</span>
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

export function People({ session, sessionEnded, view, update, chatBusy, invite, actOnInvitation }: PeopleProps) {
  const [results, setResults] = useState<DiscoveryResult[]>();
  const [relationships, setRelationships] = useState<{ friends: Friend[]; inbox: FriendRequestInbox }>();
  const [pending, setPending] = useState<string | null>(null);
  const [searchError, setSearchError] = useState("");
  const [peopleError, setPeopleError] = useState("");
  const [inviteError, setInviteError] = useState("");
  const [notice, setNotice] = useState("");
  const [filter, setFilter] = useState<keyof typeof friendFilters>("all");
  const [inviteeId, setInviteeId] = useState<string>();
  const inviteDialog = useRef<HTMLDialogElement>(null);
  const latestLoad = useRef(0);

  const loadRelationships = useCallback(async () => {
    const generation = ++latestLoad.current;
    const [friends, inbox] = await Promise.all([listFriends(), listFriendRequests()]);
    if (latestLoad.current === generation) setRelationships({ friends, inbox });
  }, []);

  const reportLoadError = useCallback((problem: unknown) => {
    // A background read can use the previous cookie during renewal. The live connection checks the current session.
    if (problem instanceof BrowserAuthError && problem.status === 401) return;
    setPeopleError(problem instanceof Error ? problem.message : "Could not reach the chat server.");
  }, []);

  useEffect(() => {
    void loadRelationships().catch(reportLoadError);
  }, [loadRelationships, reportLoadError, update]);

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
      await loadRelationships();
    }, setSearchError);
    else setSearchError("");
  }

  function send(person: DiscoveryResult) {
    return perform(person.account_id, async () => {
      const updated = await sendFriendRequest(person.account_id);
      setResults((current) => current?.map((item) => item.account_id === updated.account_id ? updated : item));
      await loadRelationships();
    }, setSearchError);
  }

  function decide(requestId: string, decision: "accept" | "decline") {
    return perform(requestId, async () => {
      await decideFriendRequest(requestId, decision);
      await loadRelationships();
    });
  }

  const friends = relationships?.friends;
  const inbox = relationships?.inbox;
  const visibleFriends = friends?.filter((friend) => filter === "all" || friend.online === (filter === "online"));

  function relationship(person: DiscoveryResult): DiscoveryResult["relationship"] {
    if (!inbox || !friends) return person.relationship;
    if (friends.some((friend) => friend.account_id === person.account_id)) return "friend";
    if (inbox.incoming.some(({ account }) => account.account_id === person.account_id)) return "incoming";
    if (inbox.sent.some(({ account, status }) => status === "pending" && account.account_id === person.account_id)) return "sent";
    return "none";
  }

  function eligibleGroups(friend: Friend) {
    return view.groups.filter((group) => group.canManage && friend.invitable_group_ids.includes(group.id));
  }

  const invitee = friends?.find((friend) => friend.account_id === inviteeId);
  const choices = invitee ? eligibleGroups(invitee) : [];
  const incoming = view.invitations.filter((item) => item.inviter_user_id !== session.device_id
    && (item.invitee_account_id ? item.invitee_account_id === session.account_id : item.invitee_user_id === session.device_id));
  const outgoing = view.invitations.filter((item) => item.inviter_user_id === session.device_id
    || (item.inviter_account_id && item.inviter_account_id === session.account_id && item.invitee_account_id !== session.account_id));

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
    <section className="people" aria-labelledby="people-heading">
      <div className="people-heading">
        <h2 id="people-heading">People</h2>
        <button type="button" disabled={pending !== null} onClick={() => void perform("refresh", loadRelationships)}>
          {pending === "refresh" ? "Refreshing people…" : "Refresh people"}
        </button>
      </div>
      {peopleError && <p role="alert">{peopleError}</p>}
      {notice && <p role="status">{notice}</p>}
      <div className="people-columns">
        <div>
          <section aria-labelledby="discover-heading" className="people-panel" aria-busy={pending === "search"}>
            <h3 id="discover-heading">Discover users</h3>
            <form className="people-search" role="search" onSubmit={search}>
              <label>Search by username <input name="username" type="search" autoComplete="off" maxLength={128} required /></label>
              <button disabled={pending !== null}>{pending === "search" ? "Searching…" : "Search"}</button>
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
                        <a href="#friend-inbox">{relationshipLabels.incoming}</a>
                      ) : <span className="people-state">{relationshipLabels[state]}</span>}
                    </li>
                  );
                })}
              </ul>
            )}
          </section>
          <section aria-labelledby="friends-heading" className="people-panel" aria-busy={pending === "refresh"}>
            <h3 id="friends-heading">Friends</h3>
            {friends === undefined && !peopleError && <p>Loading friends…</p>}
            {friends?.length === 0 && <p>No friends yet.</p>}
            {Boolean(friends?.length) && (
              <div className="actions" role="group" aria-label="Filter friends">
                {(Object.keys(friendFilters) as (keyof typeof friendFilters)[]).map((value) => (
                  <button key={value} type="button" aria-pressed={filter === value} onClick={() => setFilter(value)}>
                    {friendFilters[value]}
                  </button>
                ))}
              </div>
            )}
            {Boolean(friends?.length) && visibleFriends?.length === 0 && <p>No friends match this filter.</p>}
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
        </div>
        <div>
          <section id="friend-inbox" aria-labelledby="inbox-heading" className="people-panel" tabIndex={-1}
            aria-busy={pending === "refresh"}>
            <h3 id="inbox-heading">Inbox</h3>
            <h4>Friend requests</h4>
            {inbox === undefined && !peopleError && <p>Loading friend requests…</p>}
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
            <h4>Group invitations</h4>
            <InvitationRows items={incoming} outgoing={false} {...{ chatBusy, session, view, act }} />
            <h4>Sent</h4>
            <ul className="people-list" aria-label="Sent friend requests">
              {inbox?.sent.map(({ request_id, account, status }) => (
                <li key={request_id}><strong>@{account.username}</strong><span className="people-state">{requestStatus[status]}</span></li>
              ))}
            </ul>
            <InvitationRows items={outgoing} outgoing {...{ chatBusy, session, view, act }} />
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
      <Devices deviceId={session.device_id} sessionEnded={sessionEnded} />
    </section>
  );
}
