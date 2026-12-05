import { useEffect, useState } from "react";
import { request } from "./chat/browserAuth";
import type { BrowserSession } from "./chat/browserAuth";
import type { ChatView } from "./chat/groupChat";

interface Member {
  device_id: string;
  username: string | null;
  online: boolean;
}

interface Roster {
  epoch: number;
  members: Member[];
}

export function GroupMembers({ group, session, active, update, busy, remove }: {
  group: ChatView["groups"][number];
  session: BrowserSession;
  active: boolean;
  update: number;
  busy: boolean;
  remove: (deviceId: string) => void;
}) {
  const [roster, setRoster] = useState<Roster>();
  const { id, epoch } = group;

  useEffect(() => {
    if (!active || epoch === null) return;
    const controller = new AbortController();
    void request<Roster>("/api/groups/" + encodeURIComponent(id) + "/roster", "GET", undefined, controller.signal)
      .then((next) => {
        if (!controller.signal.aborted) setRoster(next);
      }, () => {
        if (!controller.signal.aborted) setRoster(undefined);
      });
    return () => controller.abort();
  }, [id, epoch, active, update]);

  // Use the locally verified roster for membership and management. Metadata can only decorate its matching epoch.
  const details = roster?.epoch === epoch ? roster.members : undefined;
  return (
    <ul className="people-list" aria-label="Group devices">
      {epoch !== null && group.members.map((deviceId) => {
        const current = deviceId === session.device_id;
        const member = details?.find((item) => item.device_id === deviceId);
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
              <button type="button" disabled={busy} onClick={() => remove(deviceId)}>Remove device</button>
            )}
          </li>
        );
      })}
    </ul>
  );
}
