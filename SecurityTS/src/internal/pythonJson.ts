import { decodeUtf8, utf8 } from "./bytes.ts";
import type { Bytes } from "./bytes.ts";

type Json = null | boolean | number | bigint | string | readonly Json[] | { readonly [key: string]: Json };
type JsonObject = Record<string, unknown>;

function quote(value: string): string {
  return JSON.stringify(value).replace(/[\u007f-\uffff]/g,
    (character) => "\\u" + character.charCodeAt(0).toString(16).padStart(4, "0"));
}

function compareCodePoints(left: string, right: string): number {
  const a = Array.from(left, (c) => c.codePointAt(0)!);
  const b = Array.from(right, (c) => c.codePointAt(0)!);
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    if (a[i] !== b[i]) return a[i]! - b[i]!;
  }
  return a.length - b.length;
}

function stringify(value: Json): string {
  if (typeof value === "string") return quote(value);
  if (typeof value === "number" && !Number.isSafeInteger(value)) {
    throw new RangeError("Protocol numbers must be safe integers.");
  }
  if (value === null || typeof value !== "object") return String(value);
  if (Array.isArray(value)) return "[" + value.map(stringify).join(",") + "]";
  const object = value as { readonly [key: string]: Json };
  // Build the object text directly. JSON.stringify enumerates integer-looking keys numerically.
  return "{" + Object.keys(object).sort(compareCodePoints)
    .map((key) => quote(key) + ":" + stringify(object[key]!)).join(",") + "}";
}

export function encodePythonJson(value: Json): Bytes {
  return utf8(stringify(value));
}

export function isJsonObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && Object.getPrototypeOf(value) === null;
}

export function parsePythonJson(bytes: Uint8Array, rejectDuplicates: boolean): unknown {
  return parse(decodeUtf8(bytes), rejectDuplicates);
}

/** Match Python json.loads(bytes), as used for signed Welcome bodies. */
export function parsePythonJsonBytes(bytes: Uint8Array): unknown {
  const [first, second, third, fourth] = bytes;
  if (first === 0 && second === 0 && third === 0xfe && fourth === 0xff) return parseWide(bytes, 4, false, 4);
  if (first === 0xff && second === 0xfe && third === 0 && fourth === 0) return parseWide(bytes, 4, true, 4);
  if (first === 0xfe && second === 0xff) return parseWide(bytes, 2, false, 2);
  if (first === 0xff && second === 0xfe) return parseWide(bytes, 2, true, 2);
  if (first === 0xef && second === 0xbb && third === 0xbf) return parseUtf8Bytes(bytes.subarray(3));
  if (bytes.length >= 4) {
    if (first === 0) return parseWide(bytes, second === 0 ? 4 : 2, false, 0);
    if (second === 0) return parseWide(bytes, third === 0 && fourth === 0 ? 4 : 2, true, 0);
  }
  if (bytes.length === 2 && (first === 0 || second === 0)) return parseWide(bytes, 2, first !== 0, 0);
  return parseUtf8Bytes(bytes);
}

function parseWide(bytes: Uint8Array, width: 2 | 4, littleEndian: boolean, offset: number): unknown {
  if ((bytes.length - offset) % width !== 0) throw new SyntaxError("Truncated JSON code unit.");
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let text = "";
  for (let index = offset; index < bytes.length; index += width) {
    const unit = width === 2 ? view.getUint16(index, littleEndian) : view.getUint32(index, littleEndian);
    text += String.fromCodePoint(unit);
  }
  return parse(text, false);
}

function parseUtf8Bytes(bytes: Uint8Array): unknown {
  // json.loads(bytes) uses surrogatepass. All remaining byte sequences are decoded strictly.
  let text = "";
  let start = 0;
  for (let index = 0; index < bytes.length - 2; index++) {
    if (bytes[index] !== 0xed) continue;
    const second = bytes[index + 1]!;
    const third = bytes[index + 2]!;
    if (second < 0xa0 || second > 0xbf || third < 0x80 || third > 0xbf) continue;
    text += decodeUtf8(bytes.subarray(start, index));
    text += String.fromCharCode(0xd000 | ((second & 63) << 6) | (third & 63));
    start = index + 3;
    index += 2;
  }
  return parse(text + decodeUtf8(bytes.subarray(start)), false);
}

function parse(input: string, rejectDuplicates: boolean): unknown {
  const token = /[ \t\n\r]*(?:(?<string>"(?:[^"\\\u0000-\u001f]|\\(?:["\\/bfnrt]|u[0-9A-Fa-f]{4}))*")|(?<number>-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)|(?<syntax>[{}\[\],:]|true|false|null|NaN|Infinity|-Infinity))/y;
  let offset = 0;

  function peek(): string | undefined {
    token.lastIndex = offset;
    return token.exec(input)?.[0]?.trimStart();
  }

  function take(): string {
    const value = peek();
    if (value === undefined) throw new SyntaxError("Invalid JSON token.");
    offset = token.lastIndex;
    return value;
  }

  function expect(value: string): void {
    if (take() !== value) throw new SyntaxError("Invalid JSON delimiter.");
  }

  function sequence(end: string, read: () => void): void {
    if (peek() !== end) {
      do {
        read();
        if (peek() === end) break;
        expect(",");
      } while (true);
    }
    expect(end);
  }

  function readValue(): unknown {
    const value = take();
    if (value === "{") {
      const object = Object.create(null) as JsonObject;
      sequence("}", () => {
        const quoted = take();
        if (!quoted.startsWith('"')) throw new SyntaxError("Invalid JSON property.");
        const key = JSON.parse(quoted) as string;
        expect(":");
        if (rejectDuplicates && Object.hasOwn(object, key)) throw new SyntaxError("Duplicate JSON property.");
        object[key] = readValue();
      });
      return object;
    }
    if (value === "[") {
      const array: unknown[] = [];
      sequence("]", () => array.push(readValue()));
      return array;
    }
    if (value.startsWith('"')) return JSON.parse(value) as string;
    if (value === "true") return true;
    if (value === "false") return false;
    if (value === "null") return null;
    if (/^-?(?:0|[1-9][0-9]*)$/.test(value)) {
      const result = Number(value);
      return Number.isSafeInteger(result) ? result : BigInt(value);
    }
    // Python loads distinguishes 0 from 0.0 and 0e0. A boxed float cannot pass integer validation.
    if (/^-?[0-9]|^(?:NaN|-?Infinity)$/.test(value)) return new Number(value);
    throw new SyntaxError("Invalid JSON value.");
  }

  const parsed = readValue();
  if (!/^[ \t\r\n]*$/.test(input.slice(offset))) throw new SyntaxError("Trailing JSON data.");
  return parsed;
}
