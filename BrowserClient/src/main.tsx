import { createRoot } from "react-dom/client";
import { Account } from "./Account";
import { browserSecurityAvailable } from "./chat/chatService";
import "./styles.css";

const container = document.getElementById("root");
if (!container) throw new Error("Missing app root.");

createRoot(container).render(<Account securityAvailable={browserSecurityAvailable()} />);
