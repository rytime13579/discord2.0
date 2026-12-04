import { createRoot } from "react-dom/client";
import { Account } from "./Account";
import { browserSecurityAvailable } from "./chat/chatService";
import "./styles.css";

const container = document.getElementById("root");
if (!container) throw new Error("Missing app root.");

const securityAvailable = browserSecurityAvailable();
createRoot(container).render(
  <main>
    <h1>Group Chat</h1>
    <p role="status">
      {securityAvailable
        ? "Browser encryption is ready."
        : "Browser encryption is unavailable."}
    </p>
    {securityAvailable && <Account />}
  </main>,
);
