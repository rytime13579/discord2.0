import { request } from "./browserAuth";

export interface Person {
  account_id: string;
  username: string;
}

export interface DiscoveryResult extends Person {
  relationship: "none" | "sent" | "incoming" | "friend";
}

export interface Friend extends Person {
  online: boolean;
  invitable_group_ids: string[];
}

interface FriendRequest {
  request_id: string;
  account: Person;
  status: "pending" | "accepted" | "declined";
}

export interface FriendRequestInbox {
  incoming: FriendRequest[];
  sent: FriendRequest[];
}

const path = "/api/browser";

export function discoverUsers(query: string): Promise<DiscoveryResult[]> {
  return request(path + "/discover?q=" + encodeURIComponent(query));
}

export function listFriends(): Promise<Friend[]> {
  return request(path + "/friends");
}

export function listFriendRequests(): Promise<FriendRequestInbox> {
  return request(path + "/friend-requests");
}

export function sendFriendRequest(recipientId: string): Promise<DiscoveryResult> {
  return request(path + "/friend-requests", "POST", { recipient_id: recipientId });
}

export function decideFriendRequest(requestId: string, decision: "accept" | "decline"): Promise<void> {
  return request(path + "/friend-requests/" + encodeURIComponent(requestId) + "/decision", "PUT", { decision });
}
