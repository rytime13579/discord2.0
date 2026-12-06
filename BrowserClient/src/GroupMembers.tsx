import { useEffect, useState } from "react";
import { request } from "./chat/browserAuth";
import type { BrowserSession } from "./chat/browserAuth";
import type { ChatView, GroupRoster } from "./chat/groupChat";

export function GroupMembers({ group, session, active, update, busy, removeMember, removeDevice }: {
  group: ChatView["groups"][number];
  session: BrowserSession;
  active: boolean;
  update: number;
  busy: boolean;
  removeMember: (accountId: string) => void;
  removeDevice: (deviceId: string) => void;
}) {
  const [roster, setRoster] = useState<GroupRoster>();
  const { id, epoch } = group;

  useEffect(() => {
    if (!active || epoch === null) return;
    const controller = new AbortController();
    void request<GroupRoster>("/api/groups/" + encodeURIComponent(id) + "/roster", "GET", undefined, controller.signal)
      .then((next) => {
        if (!controller.signal.aborted) setRoster(next);
      }, () => {
        if (!controller.signal.aborted) setRoster(undefined);
      });
    return () => controller.abort();
  }, [id, epoch, active, update]);

  const details = roster?.epoch === epoch ? roster : undefined;
  const accountGroup = group.policy === "equal-member";
  const accounts = accountGroup ? details?.accounts ?? [] : [];
  const accountIds = new Set(accounts.map(({ account_id }) => account_id));
  const members = new Map(details?.members.map((member) => [member.device_id, member]));
  const devices = epoch === null || (accountGroup && !details) ? [] : group.members.filter((deviceId) => {
    const accountId = members.get(deviceId)?.account_id;
    return !accountId || !accountIds.has(accountId);
  });
  const currentAccount = session.device_id ? members.get(session.device_id)?.account_id : undefined;
  return (
    <>
      <div className="member-heading">
        <h2 id="members-heading">Members</h2>
        <span className="people-state">{accountGroup && epoch !== null && !details ? "…" : accounts.length + devices.length}</span>
      </div>
      <ul className="people-list" aria-label={accountGroup ? "Group members" : "Group devices"}>
        {accounts.map(({ account_id, username, online }) => (
          <li key={account_id}>
            <div className="member-identity">
              <span className="workspace-avatar" aria-hidden="true">{username.slice(0, 2).toUpperCase()}</span>
              <strong>@{username}</strong>
            </div>
            <span className="member-presence" data-online={online}>{online ? "Online" : "Offline"}</span>
            {group.canManage && currentAccount !== account_id && (
              <button type="button" disabled={busy} onClick={() => removeMember(account_id)}>Remove member</button>
            )}
          </li>
        ))}
        {devices.map((deviceId) => {
          const current = deviceId === session.device_id;
          const member = members.get(deviceId);
          const username = current ? session.username : member?.username;
          return (
            <li key={deviceId}>
              <div className="member-identity">
                <span className="workspace-avatar" aria-hidden="true">{(username?.slice(0, 2) ?? deviceId.slice(-2)).toUpperCase()}</span>
                <div>
                  <strong>{username ? "@" + username : deviceId}</strong>
                  {username && <small>{deviceId}</small>}
                  {current && <small>Current device</small>}
                </div>
              </div>
              {member?.username && (
                <span className="member-presence" data-online={member.online}>{member.online ? "Online" : "Offline"}</span>
              )}
              {group.canManage && !current && (
                <button type="button" disabled={busy} onClick={() => removeDevice(deviceId)}>Remove device</button>
              )}
            </li>
          );
        })}
      </ul>
    </>
  );
}
