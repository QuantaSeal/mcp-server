const CONTEXT = "quantaseal-private-vault-v2";
const BLOCK = 256;
const FORMAT = { v: 2, alg: "AES-256-GCM", kdf: "HKDF-SHA-512" } as const;
const ATTEMPTS = 5;
const ITEM_ID = /^[0-9a-f]{32}$/;
const SECRET_TEXT = /^(qsvk1|qsvi1)_([0-9a-f]{64})_([0-9a-f]{8})$/;
const encoder = new TextEncoder();

type Bytes = Uint8Array<ArrayBuffer>;
type Prefix = "qsvk1" | "qsvi1";
type HkdfKey = Awaited<ReturnType<typeof importHkdf>>;

type Purpose = "label" | "secret" | "manifest";

export interface SealedPart {
  nonce: string;
  ciphertext: string;
}

interface DeviceEncrypted {
  v: 2;
  alg: "AES-256-GCM";
  kdf: "HKDF-SHA-512";
  key_id: string;
  salt: string;
}

export interface PrivateLabel extends DeviceEncrypted {
  item_id: string;
  revision: number;
  label: SealedPart;
}

export interface PrivatePayload extends PrivateLabel {
  secret: SealedPart;
}

export interface SealedManifest extends DeviceEncrypted {
  version: number;
  content: SealedPart;
}

export interface EntryLabel {
  name: string;
  type: string;
  metadata: Record<string, unknown>;
}

export interface PrivateWrite {
  private_payload: PrivatePayload;
  write_proof: string;
}

export interface ManifestWrite {
  manifest: SealedManifest;
  write_proof: string;
}

export interface KeyRegistration extends ManifestWrite {
  key_id: string;
  recovery_kit_saved: true;
}

export interface WrappedVaultKey {
  nonce: string;
  ciphertext: string;
}

export interface AccessCodeRequest {
  invite_id: string;
  key_id: string;
  wrapped_key: WrappedVaultKey;
}

export class PrivateVaultError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PrivateVaultError";
  }
}

function random(length: number): Bytes {
  return globalThis.crypto.getRandomValues(new Uint8Array(length));
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function fromHex(hex: string): Bytes {
  return Uint8Array.from(hex.match(/../g) ?? [], (pair) => parseInt(pair, 16));
}

function toBase64(bytes: Uint8Array): string {
  let text = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    text += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(text);
}

function fromBase64(text: string): Bytes {
  try {
    return Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
  } catch {
    throw new PrivateVaultError("The private entry is damaged.");
  }
}

async function checksum(raw: Bytes): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest("SHA-256", raw);
  return toHex(new Uint8Array(digest)).slice(0, 8);
}

async function toText(prefix: Prefix, raw: Bytes): Promise<string> {
  return `${prefix}_${toHex(raw)}_${await checksum(raw)}`;
}

async function fromText(prefix: Prefix, text: string): Promise<Bytes> {
  const match = SECRET_TEXT.exec(text.trim());
  if (!match || match[1] !== prefix) {
    throw new PrivateVaultError("This is not a complete QuantaSeal vault key or access code.");
  }
  const raw = fromHex(match[2]!);
  if ((await checksum(raw)) !== match[3]) {
    throw new PrivateVaultError("The vault key or access code contains a typing error.");
  }
  return raw;
}

function importHkdf(raw: Bytes) {
  return globalThis.crypto.subtle.importKey("raw", raw, "HKDF", false, ["deriveBits", "deriveKey"]);
}

function hkdf(purpose: string, salt: Bytes = new Uint8Array(0)) {
  return { name: "HKDF", hash: "SHA-512", salt, info: encoder.encode(`${CONTEXT} ${purpose}`) };
}

async function derived(key: HkdfKey, purpose: string, bits: number): Promise<string> {
  return toHex(new Uint8Array(await globalThis.crypto.subtle.deriveBits(hkdf(purpose), key, bits)));
}

function identifier(key: HkdfKey, purpose: "key-id" | "invite-id"): Promise<string> {
  return derived(key, purpose, 128);
}

function aesKey(key: HkdfKey, purpose: Purpose | "invite-key", salt?: Bytes) {
  return globalThis.crypto.subtle.deriveKey(
    hkdf(purpose, salt),
    key,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

function gcm(nonce: Bytes, purpose: Purpose | "invite", ...parts: string[]) {
  const additionalData = encoder.encode([`${CONTEXT} ${purpose}`, ...parts].join("\0"));
  return { name: "AES-GCM", iv: nonce, additionalData, tagLength: 128 };
}

function isCounter(value: unknown): value is number {
  return Number.isSafeInteger(value) && (value as number) >= 1;
}

function revisions(value: unknown): Record<string, number> {
  const known = typeof value === "object" && value !== null && !Array.isArray(value);
  const pairs = known ? Object.entries(value) : [];
  if (!known || !pairs.every(([id, revision]) => ITEM_ID.test(id) && isCounter(revision))) {
    throw new PrivateVaultError("The sealed list of this vault is damaged.");
  }
  return Object.fromEntries(pairs);
}

export function itemId(entryId: string): string {
  return entryId.replaceAll("-", "").toLowerCase();
}

export class VaultManifest {
  constructor(
    readonly version = 1,
    readonly items: Record<string, number> = {},
    readonly deleted: Record<string, number> = {},
  ) {}

  after(id: string, revision: number, deleted = false): VaultManifest {
    const items = { ...this.items };
    const gone = { ...this.deleted };
    delete items[id];
    delete gone[id];
    (deleted ? gone : items)[id] = revision;
    return new VaultManifest(this.version + 1, items, gone);
  }

  without(ids: string[]): VaultManifest {
    const items = Object.entries(this.items);
    const isGone = ([id]: [string, number]) => ids.includes(id);
    return new VaultManifest(
      this.version + 1,
      Object.fromEntries(items.filter((item) => !isGone(item))),
      { ...this.deleted, ...Object.fromEntries(items.filter(isGone)) },
    );
  }

  problem(id: string, revision: number): string | null {
    if (Object.hasOwn(this.deleted, id)) {
      return "This entry was deleted, but the server still returns it.";
    }
    if (Object.hasOwn(this.items, id) && revision < this.items[id]!) {
      return "The server returned an older copy of this entry.";
    }
    return null;
  }

  missing(ids: string[]): string[] {
    const returned = new Set(ids);
    return Object.keys(this.items).filter((id) => !returned.has(id));
  }
}

export class VaultKey {
  private constructor(
    readonly keyId: string,
    readonly handle: HkdfKey,
  ) {}

  static async generate(): Promise<{ key: VaultKey; text: string }> {
    const raw = random(32);
    return { key: await VaultKey.fromRaw(raw), text: await toText("qsvk1", raw) };
  }

  static async fromText(text: string): Promise<VaultKey> {
    return VaultKey.fromRaw(await fromText("qsvk1", text));
  }

  static async fromHandle(handle: HkdfKey): Promise<VaultKey> {
    return new VaultKey(await identifier(handle, "key-id"), handle);
  }

  private static async fromRaw(raw: Bytes): Promise<VaultKey> {
    return VaultKey.fromHandle(await importHkdf(raw));
  }

  writeProof(): Promise<string> {
    return derived(this.handle, "write-proof", 256);
  }

  private async sealPart(
    purpose: Purpose,
    content: unknown,
    salt: Bytes,
    ...binding: string[]
  ): Promise<SealedPart> {
    const body = encoder.encode(JSON.stringify(content));
    const framed = new Uint8Array(Math.ceil((body.length + 4) / BLOCK) * BLOCK);
    new DataView(framed.buffer).setUint32(0, body.length);
    framed.set(body, 4);
    const nonce = random(12);
    const sealed = await globalThis.crypto.subtle.encrypt(
      gcm(nonce, purpose, this.keyId, ...binding),
      await aesKey(this.handle, purpose, salt),
      framed,
    );
    return { nonce: toBase64(nonce), ciphertext: toBase64(new Uint8Array(sealed)) };
  }

  private async openPart(
    purpose: Purpose,
    outer: DeviceEncrypted,
    part: SealedPart | undefined,
    ...binding: string[]
  ): Promise<Record<string, unknown>> {
    if (outer.v !== FORMAT.v || outer.alg !== FORMAT.alg || outer.kdf !== FORMAT.kdf) {
      throw new PrivateVaultError("This private entry needs another version of this client.");
    }
    if (outer.key_id !== this.keyId) {
      throw new PrivateVaultError("This entry was encrypted with a different vault key.");
    }
    if (!part) {
      throw new PrivateVaultError("The private entry is damaged.");
    }
    const key = await aesKey(this.handle, purpose, fromBase64(outer.salt));
    const nonce = fromBase64(part.nonce);
    const sealed = fromBase64(part.ciphertext);
    let framed: ArrayBuffer;
    try {
      framed = await globalThis.crypto.subtle.decrypt(
        gcm(nonce, purpose, this.keyId, ...binding),
        key,
        sealed,
      );
    } catch {
      throw new PrivateVaultError("The private entry was changed or is damaged.");
    }
    const size = new DataView(framed).getUint32(0);
    const opened: unknown = JSON.parse(new TextDecoder().decode(new Uint8Array(framed, 4, size)));
    if (typeof opened !== "object" || opened === null || Array.isArray(opened)) {
      throw new PrivateVaultError("The private entry is damaged.");
    }
    return opened as Record<string, unknown>;
  }

  async seal(
    label: EntryLabel,
    secret: Record<string, unknown>,
    at: { itemId: string; revision: number } = { itemId: toHex(random(16)), revision: 1 },
  ): Promise<PrivatePayload> {
    const salt = random(32);
    const bound = [at.itemId, String(at.revision)];
    return {
      ...FORMAT,
      key_id: this.keyId,
      item_id: at.itemId,
      revision: at.revision,
      salt: toBase64(salt),
      label: await this.sealPart("label", label, salt, ...bound),
      secret: await this.sealPart("secret", secret, salt, ...bound),
    };
  }

  async openLabel(entry: PrivateLabel): Promise<EntryLabel> {
    const bound = [entry.item_id, String(entry.revision)];
    const { name, type, metadata } = await this.openPart("label", entry, entry.label, ...bound);
    if (typeof name !== "string" || typeof type !== "string") {
      throw new PrivateVaultError("The private entry is damaged.");
    }
    return { name, type, metadata: (metadata ?? {}) as Record<string, unknown> };
  }

  open(entry: PrivatePayload): Promise<Record<string, unknown>> {
    const bound = [entry.item_id, String(entry.revision)];
    return this.openPart("secret", entry, entry.secret, ...bound);
  }

  async sealManifest(manifest: VaultManifest): Promise<SealedManifest> {
    const salt = random(32);
    const { version, items, deleted } = manifest;
    const content = await this.sealPart("manifest", { items, deleted }, salt, String(version));
    return { ...FORMAT, key_id: this.keyId, version, salt: toBase64(salt), content };
  }

  async openManifest(sealed: SealedManifest): Promise<VaultManifest> {
    const { version, content } = sealed;
    const opened = await this.openPart("manifest", sealed, content, String(version));
    if (!isCounter(version)) {
      throw new PrivateVaultError("The sealed list of this vault is damaged.");
    }
    return new VaultManifest(version, revisions(opened.items), revisions(opened.deleted));
  }

  async registration(): Promise<KeyRegistration> {
    return {
      key_id: this.keyId,
      recovery_kit_saved: true,
      write_proof: await this.writeProof(),
      manifest: await this.sealManifest(new VaultManifest()),
    };
  }
}

export interface ManifestStore {
  read(): Promise<SealedManifest | null>;
  write(body: ManifestWrite): Promise<"saved" | "conflict">;
}

export interface VersionMemory {
  get(keyId: string): number;
  set(keyId: string, version: number): void;
}

export function inMemory(): VersionMemory {
  const seen = new Map<string, number>();
  return { get: (keyId) => seen.get(keyId) ?? 0, set: (keyId, version) => seen.set(keyId, version) };
}

export interface ListedEntry {
  id: string;
  is_active: boolean;
  is_private?: boolean;
  private_label?: PrivateLabel | null;
}

export interface OpenedLabel {
  label: EntryLabel | null;
  problem: string | null;
}

export class PrivateVault {
  constructor(
    readonly key: VaultKey,
    private readonly store: ManifestStore,
    private readonly memory: VersionMemory = inMemory(),
  ) {}

  async manifest(): Promise<VaultManifest | null> {
    const sealed = await this.store.read();
    const seen = this.memory.get(this.key.keyId);
    if (!sealed) {
      if (seen) {
        throw new PrivateVaultError("The server no longer returns the sealed vault list.");
      }
      return null;
    }
    const opened = await this.key.openManifest(sealed);
    if (opened.version < seen) {
      throw new PrivateVaultError("The server returned an older list of this vault.");
    }
    this.memory.set(this.key.keyId, opened.version);
    return opened;
  }

  record(change: PrivateLabel, deleted = false): Promise<void> {
    return this.update((current) => current.after(change.item_id, change.revision, deleted));
  }

  forget(ids: string[]): Promise<void> {
    return this.update((current) => current.without(ids));
  }

  private async update(change: (current: VaultManifest) => VaultManifest): Promise<void> {
    for (let attempt = 0; attempt < ATTEMPTS; attempt += 1) {
      const current = await this.manifest();
      if (!current) {
        throw new PrivateVaultError("The server did not return the sealed list of this vault.");
      }
      const next = change(current);
      const saved = await this.store.write({
        manifest: await this.key.sealManifest(next),
        write_proof: await this.key.writeProof(),
      });
      if (saved === "saved") {
        this.memory.set(this.key.keyId, next.version);
        return;
      }
    }
    throw new PrivateVaultError("The vault is being changed by others. Try again in a moment.");
  }

  async seal(
    label: EntryLabel,
    secret: Record<string, unknown>,
    replaces?: PrivateLabel | null,
  ): Promise<PrivateWrite> {
    const at = replaces && { itemId: replaces.item_id, revision: replaces.revision + 1 };
    return {
      private_payload: await this.key.seal(label, secret, at ?? undefined),
      write_proof: await this.key.writeProof(),
    };
  }

  async open(
    entryId: string,
    entry: PrivatePayload,
    manifest: VaultManifest | null,
  ): Promise<{ label: EntryLabel; secret: Record<string, unknown> }> {
    const label = await this.key.openLabel(entry);
    const secret = await this.key.open(entry);
    if (entry.item_id !== itemId(entryId)) {
      throw new PrivateVaultError("The server returned a different entry than the one asked for.");
    }
    if (!manifest) {
      throw new PrivateVaultError("The server did not return the sealed list of this vault.");
    }
    const problem = manifest.problem(entry.item_id, entry.revision);
    if (problem) {
      throw new PrivateVaultError(problem);
    }
    return { label, secret };
  }

  async label(entry: ListedEntry, manifest: VaultManifest | null): Promise<OpenedLabel> {
    const sealed = entry.private_label;
    if (!sealed) {
      return { label: null, problem: "The private entry is damaged." };
    }
    let label: EntryLabel;
    try {
      label = await this.key.openLabel(sealed);
    } catch (error) {
      return { label: null, problem: (error as Error).message };
    }
    if (sealed.item_id !== itemId(entry.id)) {
      return { label, problem: "The server returned this entry under another id." };
    }
    if (!entry.is_active) {
      return { label, problem: null };
    }
    if (!manifest) {
      return { label, problem: "The server did not return the sealed list of this vault." };
    }
    return { label, problem: manifest.problem(sealed.item_id, sealed.revision) };
  }

  async missing(entries: ListedEntry[], before: VaultManifest | null): Promise<string[]> {
    const active = entries.filter((entry) => entry.is_active).map((entry) => itemId(entry.id));
    const gone = before ? before.missing(active) : [];
    if (!gone.length) return [];
    const after = await this.manifest();
    return gone.filter((id) => after !== null && Object.hasOwn(after.items, id));
  }
}

export async function createAccessCode(
  vaultKeyText: string,
): Promise<{ code: string; request: AccessCodeRequest }> {
  const vaultKey = await fromText("qsvk1", vaultKeyText);
  const keyId = await identifier(await importHkdf(vaultKey), "key-id");
  const code = random(32);
  const codeKey = await importHkdf(code);
  const inviteId = await identifier(codeKey, "invite-id");
  const nonce = random(12);
  const sealed = await globalThis.crypto.subtle.encrypt(
    gcm(nonce, "invite", keyId, inviteId),
    await aesKey(codeKey, "invite-key"),
    vaultKey,
  );
  return {
    code: await toText("qsvi1", code),
    request: {
      invite_id: inviteId,
      key_id: keyId,
      wrapped_key: { nonce: toBase64(nonce), ciphertext: toBase64(new Uint8Array(sealed)) },
    },
  };
}

export async function accessCodeId(code: string): Promise<string> {
  return identifier(await importHkdf(await fromText("qsvi1", code)), "invite-id");
}

export async function openAccessCode(
  code: string,
  claimed: { key_id: string; wrapped_key: WrappedVaultKey },
): Promise<string> {
  const codeKey = await importHkdf(await fromText("qsvi1", code));
  const inviteId = await identifier(codeKey, "invite-id");
  const nonce = fromBase64(claimed.wrapped_key.nonce);
  const sealed = fromBase64(claimed.wrapped_key.ciphertext);
  let raw: Bytes;
  try {
    raw = new Uint8Array(
      await globalThis.crypto.subtle.decrypt(
        gcm(nonce, "invite", claimed.key_id, inviteId),
        await aesKey(codeKey, "invite-key"),
        sealed,
      ),
    );
  } catch {
    throw new PrivateVaultError("The access code does not open this vault key.");
  }
  if ((await identifier(await importHkdf(raw), "key-id")) !== claimed.key_id) {
    throw new PrivateVaultError("The access code does not open this vault key.");
  }
  return toText("qsvk1", raw);
}
