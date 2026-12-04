import { bytesToHex } from "../../internal/bytes.ts";
import type { Bytes } from "../../internal/bytes.ts";

const cloneTree = Symbol("cloneTree");

export class TreeNode {
  readonly nodeIndex: number;
  publicKey: Bytes;
  parent: TreeNode | null;
  left: TreeNode | null;
  right: TreeNode | null;

  constructor(
    nodeIndex: number, publicKey: Bytes, parent: TreeNode | null = null,
    left: TreeNode | null = null, right: TreeNode | null = null,
  ) {
    this.nodeIndex = nodeIndex;
    this.publicKey = publicKey;
    this.parent = parent;
    this.left = left;
    this.right = right;
  }
  isLeaf(): boolean { return this.left === null && this.right === null; }
}

export class RatchetTree {
  root: TreeNode | null = null;
  #leaves: TreeNode[] = [];

  insertLeaf(publicKey: Bytes): number {
    const leafIndex = this.#leaves.length;
    const leaf = new TreeNode(2 * leafIndex, publicKey);
    if (this.root === null) {
      this.root = leaf;
    } else {
      const index = BigInt(leafIndex);
      const subtreeSize = Number(index & -index);
      const leftmost = 2 * (leafIndex - subtreeSize);
      let subtree = this.getLeaf(leafIndex - 1);
      while (subtree.parent !== null && subtree.parent.nodeIndex >= leftmost) subtree = subtree.parent;
      const previous = subtree.parent;
      const parent = new TreeNode(leaf.nodeIndex - 1, new Uint8Array(), previous, subtree, leaf);
      if (previous === null) this.root = parent;
      else previous.right = parent;
      subtree.parent = parent;
      leaf.parent = parent;
    }
    this.#leaves.push(leaf);
    return leafIndex;
  }

  getLeaf(leafIndex: number): TreeNode {
    const leaf = this.#leaves[leafIndex];
    if (leaf === undefined) throw new RangeError("Leaf index " + leafIndex + " is out of bounds.");
    return leaf;
  }

  iterLeaves(): IterableIterator<TreeNode> {
    return this.#leaves.values();
  }

  [cloneTree](): RatchetTree {
    const tree = new RatchetTree();
    const copies = new Map(Array.from(treeNodes(this), (node) => [node, new TreeNode(node.nodeIndex, new Uint8Array(node.publicKey))]));
    for (const [source, copy] of copies) {
      copy.left = source.left === null ? null : copies.get(source.left)!;
      copy.right = source.right === null ? null : copies.get(source.right)!;
      copy.parent = source.parent === null ? null : copies.get(source.parent)!;
    }
    tree.root = this.root === null ? null : copies.get(this.root)!;
    tree.#leaves = this.#leaves.map((leaf) => copies.get(leaf)!);
    return tree;
  }
}

export function blankLeaf(tree: RatchetTree, leafIndex: number): void {
  for (let node: TreeNode | null = tree.getLeaf(leafIndex); node !== null; node = node.parent) {
    node.publicKey = new Uint8Array();
  }
}

export function printTree(tree: RatchetTree): void {
  if (tree.root === null) {
    console.log("Ratchet tree is empty.");
    return;
  }
  function print(node: TreeNode, label: string, depth: number): void {
    let details = "node=" + node.nodeIndex;
    if (node.isLeaf()) details += ", leaf=" + node.nodeIndex / 2;
    const key = node.publicKey.length ? bytesToHex(node.publicKey) : "(unset)";
    console.log("    ".repeat(depth) + label + " [" + details + "] public_key=" + key);
    if (node.left !== null) print(node.left, "Left", depth + 1);
    if (node.right !== null) print(node.right, "Right", depth + 1);
  }
  print(tree.root, "Root", 0);
}

export function* treeNodes(tree: RatchetTree): IterableIterator<TreeNode> {
  const pending = tree.root === null ? [] : [tree.root];
  while (pending.length) {
    const node = pending.pop()!;
    yield node;
    if (node.left !== null) pending.push(node.left);
    if (node.right !== null) pending.push(node.right);
  }
}

export function copyTree(tree: RatchetTree): RatchetTree {
  return tree[cloneTree]();
}
