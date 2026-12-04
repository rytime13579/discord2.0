import { bytesToHex, concatBytes, hexToBytes } from "@noble/hashes/utils.js";

export { bytesToHex, concatBytes };
export type Bytes = Uint8Array;

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const utf16 = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u;

export function utf8(value: string): Bytes {
  if (utf16.test(value)) throw new TypeError("Cannot encode an unpaired UTF-16 surrogate.");
  return encoder.encode(value);
}

export function decodeUtf8(value: Uint8Array): string {
  return decoder.decode(value);
}

export function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (const [index, byte] of left.entries()) difference |= byte ^ right[index]!;
  return difference === 0;
}

export function uint32(value: number): Bytes {
  if (!Number.isInteger(value) || value < 0 || value > 0xffff_ffff) {
    throw new RangeError("Expected an unsigned 32-bit integer.");
  }
  const result = new Uint8Array(4);
  new DataView(result.buffer).setUint32(0, value);
  return result;
}

export function fromPythonHex(value: unknown): Bytes {
  // bytes.fromhex permits ASCII whitespace between full bytes.
  if (typeof value !== "string" || !/^(?:[ \t\r\n\v\f]*[a-fA-F0-9]{2})*[ \t\r\n\v\f]*$/.test(value)) {
    throw new TypeError("Invalid hexadecimal bytes.");
  }
  return hexToBytes(value.replace(/[ \t\r\n\v\f]/g, ""));
}
