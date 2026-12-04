import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { Devices } from "./Devices";
import {
  decideFriendRequest, discoverUsers, listFriendRequests, listFriends, sendFriendRequest,
} from "./chat/people";
import type { DiscoveryResult, FriendRequestInbox, Person } from "./chat/people";

const relationshipLabels = {
  sent: "Request pending",
  incoming: "Respond in Inbox",
  friend: "Already friends",
};

export function People({ deviceId, sessionEnded }: { deviceId: string | null; sessionEnded: () => void }) {
  const [query, setQuery] = useState("");
  const [results, setResults] = useState<DiscoveryResult[]>();
  const [friends, setFriends] = useState<Person[]>();
  const [inbox, setInbox] = useState<FriendRequestInbox>();
  const [pending, setPending] = useState<string | null>("refresh");
  const [searchError, setSearchError] = useState("");
  const [peopleError, setPeopleError] = useState("");

  async function loadRelationships() {
    const [nextFriends, nextInbox] = await Promise.all([listFriends(), listFriendRequests()]);
    setFriends(nextFriends);
    setInbox(nextInbox);
  }

  async function perform(action: string, task: () => Promise<void>, report: (error: string) => void = setPeopleError) {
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

  useEffect(() => {
    void perform("refresh", loadRelationships);
  }, []);

  function search(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending !== null) return;
    const term = String(new FormData(event.currentTarget).get("username")).trim();
    setQuery(term);
    setResults(undefined);
    if (term) void perform("search", async () => {
      const matches = await discoverUsers(term);
      if (matches.some((person) => person.relationship === "incoming")) {
        setInbox(await listFriendRequests());
      }
      setResults(matches);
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
      if (query) await refreshSearch();
    });
  }

  async function refreshSearch() {
    setSearchError("");
    try {
      setResults(await discoverUsers(query));
    } catch (problem) {
      setSearchError(problem instanceof Error ? problem.message : "Could not refresh the search results.");
    }
  }

  return (
    <section className="people" aria-labelledby="people-heading">
      <div className="people-heading">
        <h2 id="people-heading">People</h2>
        <button type="button" disabled={pending !== null} onClick={() => void perform("refresh", async () => {
          await loadRelationships();
          if (query) await refreshSearch();
        })}>{pending === "refresh" ? "Refreshing people…" : "Refresh people"}</button>
      </div>
      {peopleError && <p role="alert">{peopleError}</p>}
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
                {results?.map((person) => (
                  <li key={person.account_id}>
                    <strong>@{person.username}</strong>
                    {person.relationship === "none" ? (
                      <button type="button" disabled={pending !== null} onClick={() => void send(person)}>
                        {pending === person.account_id ? "Sending…" : "Send request"}
                      </button>
                    ) : person.relationship === "incoming" ? (
                      <a href="#friend-inbox">{relationshipLabels.incoming}</a>
                    ) : (
                      <span className="people-state">{relationshipLabels[person.relationship]}</span>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </section>
          <section aria-labelledby="friends-heading" className="people-panel" aria-busy={pending === "refresh"}>
            <h3 id="friends-heading">Friends</h3>
            {friends === undefined && pending === "refresh" && <p>Loading friends…</p>}
            {friends?.length === 0 && <p>No friends yet.</p>}
            {Boolean(friends?.length) && (
              <ul className="people-list" aria-label="Friends">
                {friends?.map((friend) => <li key={friend.account_id}><strong>@{friend.username}</strong></li>)}
              </ul>
            )}
          </section>
        </div>
        <div>
          <section id="friend-inbox" aria-labelledby="inbox-heading" className="people-panel" tabIndex={-1}
            aria-busy={pending === "refresh"}>
            <h3 id="inbox-heading">Inbox</h3>
            <h4>Friend requests</h4>
            {inbox === undefined && pending === "refresh" && <p>Loading friend requests…</p>}
            {inbox?.incoming.length === 0 && <p>No pending friend requests.</p>}
            {Boolean(inbox?.incoming.length) && (
              <ul className="people-list" aria-label="Incoming friend requests">
                {inbox?.incoming.map(({ request_id, account }) => (
                  <li key={request_id}>
                    <strong>@{account.username}</strong>
                    <div className="actions">
                      <button type="button" disabled={pending !== null} onClick={() => void decide(request_id, "accept")}>Accept</button>
                      <button type="button" disabled={pending !== null} onClick={() => void decide(request_id, "decline")}>Decline</button>
                      {pending === request_id && <span>Saving…</span>}
                    </div>
                  </li>
                ))}
              </ul>
            )}
            <h4>Sent</h4>
            {inbox?.sent.length === 0 && <p>No sent friend requests.</p>}
            {Boolean(inbox?.sent.length) && (
              <ul className="people-list" aria-label="Sent friend requests">
                {inbox?.sent.map(({ request_id, account }) => (
                  <li key={request_id}><strong>@{account.username}</strong><span className="people-state">Request pending</span></li>
                ))}
              </ul>
            )}
          </section>
        </div>
      </div>
      <Devices deviceId={deviceId} sessionEnded={sessionEnded} />
    </section>
  );
}
