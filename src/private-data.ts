import { PrivateVaultError, type VaultKey } from "./private-vault.js";

export const PRIVATE_DATA_FORMAT = "quantaseal-private-data-v1";
const MAGIC = "QSPD1";
const SALT = 21;
const HEADER_LENGTH = 53;
const PREFIX = 57;
const BLOCK = 256;
const CHUNK = 1024 * 1024;
const TAG = 16;
const HEADER = 1;
const MIDDLE = 2;
const LAST = 3;
const LONGEST_NAME_HEADER = 512;
const DAMAGED = "The private data was changed or is damaged.";
const DIGIT_FORMATS = new Set(["ssn", "credit_card", "tfn", "medicare", "phone"]);
const OTHER_FORMATS: Record<string, string> = { email: "EML", custom: "CST" };
const encoder = new TextEncoder();

type Bytes = Uint8Array<ArrayBuffer>;
type Cipher = Awaited<ReturnType<typeof messageKey>>;
type Purpose = "data" | "file" | "token";
type Context = Record<string, unknown>;

export interface Label {
  name?: string;
  type?: string;
  context?: Context;
}

export interface PrivateData extends Label {
  data: Bytes;
  context: Context;
}

export interface TokenRequest {
  token: string;
  payload: string;
  lookup?: string;
}

export interface OpenedToken {
  value: string;
  format: string;
  contextTag: string | null;
}

function random(length: number): Bytes {
  return globalThis.crypto.getRandomValues(new Uint8Array(length));
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function encodeBase64(bytes: Uint8Array): string {
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i += 0x8000) {
    parts.push(String.fromCharCode(...bytes.subarray(i, i + 0x8000)));
  }
  return btoa(parts.join(""));
}

export function decodeBase64(text: unknown): Bytes {
  try {
    return Uint8Array.from(atob(text as string), (c) => c.charCodeAt(0));
  } catch {
    throw new PrivateVaultError(DAMAGED);
  }
}

function hkdf(purpose: string, salt: Bytes = new Uint8Array(0)) {
  const info = encoder.encode(`${PRIVATE_DATA_FORMAT} ${purpose}`);
  return { name: "HKDF", hash: "SHA-512", salt, info };
}

function messageKey(key: VaultKey, purpose: Purpose, salt: Bytes) {
  const aes = { name: "AES-GCM", length: 256 };
  return globalThis.crypto.subtle.deriveKey(hkdf(purpose, salt), key.handle, aes, false, [
    "encrypt",
    "decrypt",
  ]);
}

function gcm(part: number, counter: number, prefix: Bytes) {
  const iv = new Uint8Array(12);
  iv[0] = part;
  new DataView(iv.buffer).setBigUint64(4, BigInt(counter));
  return { name: "AES-GCM", iv, additionalData: prefix, tagLength: 128 };
}

function paddedLength(length: number): number {
  return Math.max(1, Math.ceil(length / BLOCK)) * BLOCK;
}

function join(parts: Uint8Array[]): Bytes {
  const joined = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let at = 0;
  for (const part of parts) {
    joined.set(part, at);
    at += part.length;
  }
  return joined;
}

export function isSealed(message: Uint8Array): boolean {
  return new TextDecoder().decode(message.subarray(0, MAGIC.length)) === MAGIC;
}

export async function sealData(
  key: VaultKey,
  data: Uint8Array,
  purpose: Purpose = "data",
  label: Label = {},
  salt: Bytes = random(32),
): Promise<Bytes> {
  const { name, type, context } = label;
  const inside = encoder.encode(JSON.stringify({ size: data.length, name, type, context }));
  const header = new Uint8Array(paddedLength(inside.length + 4));
  new DataView(header.buffer).setUint32(0, inside.length);
  header.set(inside, 4);
  if (purpose === "file" && header.length > LONGEST_NAME_HEADER) {
    throw new Error("The file name is too long.");
  }

  const prefix = new Uint8Array(PREFIX);
  prefix.set(encoder.encode(MAGIC));
  prefix.set(key.keyId.match(/../g)!.map((pair) => parseInt(pair, 16)), MAGIC.length);
  prefix.set(salt, SALT);
  new DataView(prefix.buffer).setUint32(HEADER_LENGTH, header.length + TAG);

  const cipher = await messageKey(key, purpose, salt);
  const encrypt = async (part: number, counter: number, block: Bytes) =>
    new Uint8Array(
      await globalThis.crypto.subtle.encrypt(gcm(part, counter, prefix), cipher, block),
    );
  const parts = [prefix, await encrypt(HEADER, 0, header)];
  const length = paddedLength(data.length);
  const last = Math.floor((length - 1) / CHUNK);
  for (let i = 0; i <= last; i++) {
    const block = new Uint8Array(Math.min(CHUNK, length - i * CHUNK));
    block.set(data.subarray(i * CHUNK, (i + 1) * CHUNK));
    parts.push(await encrypt(i === last ? LAST : MIDDLE, i, block));
  }
  return join(parts);
}

async function decrypt(
  cipher: Cipher,
  part: number,
  counter: number,
  message: Bytes,
  start: number,
  end: number,
): Promise<Bytes> {
  try {
    const algorithm = gcm(part, counter, message.slice(0, PREFIX));
    const block = message.subarray(start, end);
    return new Uint8Array(await globalThis.crypto.subtle.decrypt(algorithm, cipher, block));
  } catch {
    throw new PrivateVaultError(DAMAGED);
  }
}

async function openHeader(key: VaultKey, message: Bytes, purpose: Purpose) {
  if (message.length < PREFIX || !isSealed(message)) {
    throw new PrivateVaultError("This is not data that was encrypted with a vault key.");
  }
  if (toHex(message.subarray(MAGIC.length, SALT)) !== key.keyId) {
    throw new PrivateVaultError("This data was encrypted with a different vault key.");
  }
  const end = PREFIX + new DataView(message.buffer, message.byteOffset).getUint32(HEADER_LENGTH);
  const cipher = await messageKey(key, purpose, message.slice(SALT, HEADER_LENGTH));
  const framed = await decrypt(cipher, HEADER, 0, message, PREFIX, end);
  const size = new DataView(framed.buffer).getUint32(0);
  const header = JSON.parse(new TextDecoder().decode(framed.subarray(4, 4 + size))) as Label & {
    size: number;
  };
  return { cipher, header, end };
}

export async function openData(
  key: VaultKey,
  message: Bytes,
  purpose: Purpose = "data",
): Promise<PrivateData> {
  const { cipher, header, end } = await openHeader(key, message, purpose);
  const parts: Bytes[] = [];
  for (let start = end, i = 0; ; start += CHUNK + TAG, i++) {
    const stop = start + CHUNK + TAG;
    const last = stop >= message.length;
    parts.push(await decrypt(cipher, last ? LAST : MIDDLE, i, message, start, stop));
    if (last) break;
  }
  const content = join(parts);
  const { size, name, type, context = {} } = header;
  if (!Number.isSafeInteger(size) || size > content.length || content.length - size > BLOCK) {
    throw new PrivateVaultError(DAMAGED);
  }
  return { data: content.slice(0, size), name, type, context };
}

/** The name in the front part of a sealed file, which is all that a file list contains. */
export async function openFileName(key: VaultKey, label: string): Promise<string> {
  return (await openHeader(key, decodeBase64(label), "file")).header.name ?? "";
}

/** What QuantaSeal signs instead of the data: a salted digest that says nothing about it. */
export async function digestToSign(data: Uint8Array, salt: Uint8Array): Promise<Bytes> {
  const digest = await globalThis.crypto.subtle.digest("SHA-512", join([salt, data]));
  return join([encoder.encode("quantaseal-private-digest-v1\0"), new Uint8Array(digest)]);
}

function normalised(value: string, format: string): string {
  if (DIGIT_FORMATS.has(format)) return value.replace(/[^0-9]/g, "");
  const trimmed = value.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, "");
  return format === "email" ? trimmed.replace(/[A-Z]/g, (c) => c.toLowerCase()) : trimmed;
}

/** Keyed index under which the same value gets the same token. Only the vault key can compute it. */
export async function tokenIndex(
  key: VaultKey,
  value: string,
  format: string,
  contextTag?: string,
): Promise<string> {
  const { subtle } = globalThis.crypto;
  const hmac = { name: "HMAC", hash: "SHA-512" };
  const raw = await subtle.deriveBits(hkdf("token-index"), key.handle, 512);
  const indexKey = await subtle.importKey("raw", raw, hmac, false, ["sign"]);
  const text = [format, contextTag ?? "", normalised(value, format)].join("\x1f");
  const full = await subtle.sign("HMAC", indexKey, encoder.encode(text));
  return toHex(new Uint8Array(full, 0, 32));
}

export function luhnValid(digits: number[]): boolean {
  const sum = [...digits]
    .reverse()
    .reduce((total, d, i) => total + (i % 2 ? (d > 4 ? d * 2 - 9 : d * 2) : d), 0);
  return sum % 10 === 0;
}

function randomDigit(): number {
  for (;;) {
    const byte = random(1)[0]!;
    if (byte < 250) return byte % 10;
  }
}

/** A random token. Digit formats keep the shape of the value and, if asked, its last digits. */
export function newToken(value: string, format: string, preserveLast = 0): string {
  const prefix = Object.hasOwn(OTHER_FORMATS, format) ? OTHER_FORMATS[format] : undefined;
  if (prefix) {
    if (preserveLast) throw new Error("preserveLast applies to digit formats only");
    return `${prefix}-${toHex(random(16))}`;
  }
  if (!DIGIT_FORMATS.has(format)) throw new Error(`unknown token format: ${format}`);
  const original = Array.from(normalised(value, format), Number);
  const count = original.length;
  if (!Number.isInteger(preserveLast) || preserveLast < 0 || preserveLast > 4 || preserveLast >= count) {
    throw new Error("preserveLast must be 0 to 4 and leave at least one digit to replace");
  }
  const keepFrom = count - preserveLast;
  let digits: number[];
  do {
    digits = original.map((digit, i) => (i < keepFrom ? randomDigit() : digit));
    if (format === "ssn" && count === 9) digits[0] = 9;
    if (format === "credit_card" && count >= 13 && count <= 19) {
      while (!luhnValid(digits)) digits[keepFrom - 1] = (digits[keepFrom - 1]! + 1) % 10;
    }
  } while (digits.every((digit, i) => digit === original[i]));
  let next = 0;
  return value.replace(/[0-9]/g, () => String(digits[next++]));
}

/** One value on its way to a token: what is sent, and the check of what comes back. */
export class PrivateToken {
  constructor(
    private readonly key: VaultKey,
    private readonly value: string,
    private readonly format: string,
    private readonly options: {
      contextTag?: string;
      deterministic?: boolean;
      preserveLast?: number;
    },
  ) {}

  async request(): Promise<TokenRequest> {
    const { contextTag, deterministic, preserveLast } = this.options;
    const token = newToken(this.value, this.format, preserveLast);
    const context = { token, format: this.format, context_tag: contextTag ?? null };
    const sealed = await sealData(this.key, encoder.encode(this.value), "token", { context });
    return {
      token,
      payload: encodeBase64(sealed),
      lookup: deterministic
        ? await tokenIndex(this.key, this.value, this.format, contextTag)
        : undefined,
    };
  }

  async check(token: string, payload: unknown): Promise<string> {
    const opened = await openToken(this.key, token, payload);
    if (
      normalised(opened.value, this.format) !== normalised(this.value, this.format) ||
      opened.format !== this.format ||
      opened.contextTag !== (this.options.contextTag ?? null)
    ) {
      throw new PrivateVaultError("The server returned a token that belongs to another value.");
    }
    return token;
  }
}

/** The value behind a token, after checking that the ciphertext belongs to this very token. */
export async function openToken(
  key: VaultKey,
  token: string,
  payload: unknown,
): Promise<OpenedToken> {
  const { data, context } = await openData(key, decodeBase64(payload), "token");
  if (context.token !== token) {
    throw new PrivateVaultError("The server returned the value of a different token.");
  }
  return {
    value: new TextDecoder().decode(data),
    format: String(context.format),
    contextTag: (context.context_tag as string | null) ?? null,
  };
}
