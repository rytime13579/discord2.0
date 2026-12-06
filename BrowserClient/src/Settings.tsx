import { useId, useState } from "react";
import type { KeyboardEvent, ReactNode } from "react";
import { Devices } from "./Devices";

const tabs = [
  { id: "devices", label: "Manage devices" },
  { id: "history", label: "Recover history" },
] as const;

export function Settings({ visible, deviceId, sessionEnded, account, children }: {
  visible: boolean;
  deviceId: string | null;
  sessionEnded: () => void;
  account: ReactNode;
  children: ReactNode;
}) {
  const prefix = useId();
  const [active, select] = useState<(typeof tabs)[number]["id"]>("devices");

  function onTabKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    const key = event.key;
    if (key !== "ArrowLeft" && key !== "ArrowRight" && key !== "Home" && key !== "End") return;
    const next = key === "Home" || (key !== "End" && active === "history") ? "devices" : "history";
    event.preventDefault();
    select(next);
    document.getElementById(prefix + "-tab-" + next)?.focus();
  }

  return (
    <div className="settings-page" hidden={!visible}>
      <div className="workspace-tabs" role="tablist" aria-label="Settings" onKeyDown={onTabKeyDown}>
        {tabs.map(({ id, label }) => (
          <button key={id} type="button" role="tab" id={prefix + "-tab-" + id}
            aria-selected={active === id} aria-controls={prefix + "-panel-" + id}
            tabIndex={active === id ? 0 : -1} onClick={() => select(id)}>
            {label}
          </button>
        ))}
      </div>
      <section className="workspace-page" role="tabpanel" id={prefix + "-panel-devices"}
        aria-labelledby={prefix + "-tab-devices"} hidden={active !== "devices"}>
        <Devices deviceId={deviceId} visible={visible && active === "devices"} sessionEnded={sessionEnded} />
        {account}
      </section>
      <section className="workspace-page" role="tabpanel" id={prefix + "-panel-history"}
        aria-labelledby={prefix + "-tab-history"} hidden={active !== "history"}>
        {children}
      </section>
    </div>
  );
}
