import { useRef, useState } from "react";
import type { FormEvent } from "react";
import type { Person } from "./chat/people";

export function CreateGroupDialog({ friends, busy, create }: {
  friends: Person[] | undefined;
  busy: boolean;
  create: (name: string, id: string, invitees: Person[], report: (message: string) => void) => Promise<boolean>;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [name, setName] = useState("");
  const [query, setQuery] = useState("");
  const [checked, setChecked] = useState(new Map<string, Person>());
  const [groupId, setGroupId] = useState<string>();
  const [error, setError] = useState("");

  const term = query.trim().toLowerCase().replace(/^@/, "");
  const matches = friends?.filter(({ username }) => username.toLowerCase().includes(term));

  function open() {
    setName("");
    setQuery("");
    setChecked(new Map());
    setGroupId(undefined);
    setError("");
    dialog.current?.showModal();
  }

  function toggle(friend: Person, selected: boolean) {
    setChecked((current) => {
      const next = new Map(current);
      if (selected) next.set(friend.account_id, friend);
      else next.delete(friend.account_id);
      return next;
    });
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const title = name.trim();
    if (!title) {
      setError("Enter a group name.");
      return;
    }

    const id = groupId ?? crypto.randomUUID();
    setGroupId(id);
    setError("");
    if (await create(title, id, [...checked.values()], setError)) dialog.current?.close();
  }

  return (
    <>
      <button className="add-group" type="button" aria-label="Create group chat" title="Create group chat"
        disabled={busy} onClick={open}>+</button>
      <dialog className="create-group" ref={dialog} aria-labelledby="create-group-title"
        onCancel={(event) => { if (busy) event.preventDefault(); }}>
        <h2 id="create-group-title">Create group chat</h2>
        {error && <p role="alert">{error}</p>}
        {groupId && error && <p>Retry to finish registering this group.</p>}
        <form onSubmit={(event) => void submit(event)}>
          <label>Group name <input required maxLength={80} value={name} readOnly={Boolean(groupId)} disabled={busy}
            onChange={(event) => setName(event.target.value)} /></label>
          <fieldset disabled={busy}>
            <legend>Choose friends</legend>
            <input type="search" aria-label="Search friends" placeholder="Search by username" autoComplete="off"
              value={query} onChange={(event) => setQuery(event.target.value)} />
            {matches?.length ? (
              <div className="friend-options">
                {matches.map((friend) => (
                  <label className="friend-option" key={friend.account_id}>
                    <input type="checkbox" checked={checked.has(friend.account_id)}
                      onChange={(event) => toggle(friend, event.target.checked)} />
                    @{friend.username}
                  </label>
                ))}
              </div>
            ) : (
              <p role="status">{friends === undefined ? "Loading friends…"
                : friends.length === 0 ? "No friends yet." : "No friends match your search."}</p>
            )}
            {checked.size > 0 && <p role="status">{checked.size} selected</p>}
          </fieldset>
          <div className="actions">
            <button type="button" disabled={busy} onClick={() => dialog.current?.close()}>Cancel</button>
            <button className="primary" disabled={busy}>
              {busy ? "Creating…" : groupId ? "Retry registration" : "Create"}
            </button>
          </div>
        </form>
      </dialog>
    </>
  );
}
