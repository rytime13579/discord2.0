export type GroupPolicy = "legacy" | "equal-member";

export function requirePolicy(policy: unknown): GroupPolicy {
  if (policy === "legacy" || policy === "equal-member") return policy;
  throw new Error("Unsupported group policy.");
}

export function requireCommitter(policy: GroupPolicy, sender: number, action: string, target: number | readonly number[] | null = null): void {
  if (requirePolicy(policy) === "legacy" && sender !== 0 && action !== "add") {
    throw new Error("Only the founder at leaf 0 may remove members or rotate the epoch under the legacy policy.");
  }
  if (Array.isArray(target) && policy !== "equal-member") {
    throw new Error("Removing multiple leaves requires equal-member policy.");
  }
  if (action === "remove" && (typeof target === "number" ? target === sender : target?.includes(sender))) throw new Error("A device cannot sign its own removal.");
}
