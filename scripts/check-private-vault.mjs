import assert from "node:assert";
import { spawn } from "node:child_process";
import { createRequire } from "node:module";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { VaultKey } from "../dist/private-vault.js";

const { FakeServer } = createRequire(import.meta.url)("./fake-server.cjs");
const SERVER = fileURLToPath(new URL("../dist/server.js", import.meta.url));

function start(baseUrl, vaultKey) {
  const env = { ...process.env, QUANTASEAL_API_KEY: "qa-dummy-key", QUANTASEAL_BASE_URL: baseUrl };
  if (vaultKey) env.QUANTASEAL_VAULT_KEY = vaultKey;
  const child = spawn(process.execPath, [SERVER], { env, stdio: ["pipe", "pipe", "ignore"] });
  const pending = new Map();
  createInterface({ input: child.stdout }).on("line", (line) => {
    const message = JSON.parse(line);
    pending.get(message.id)?.(message);
  });
  let nextId = 1;
  const rpc = (method, params) =>
    new Promise((resolve, reject) => {
      const id = nextId++;
      const timer = setTimeout(() => reject(new Error(`timeout waiting for ${method}`)), 15_000);
      pending.set(id, (message) => {
        clearTimeout(timer);
        resolve(message);
      });
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    });
  const ready = rpc("initialize", {
    protocolVersion: "2024-11-05",
    capabilities: {},
    clientInfo: { name: "private-vault-check", version: "1" },
  });
  return {
    stop: () => child.kill(),
    tool: async (name, args = {}) => {
      await ready;
      const { result, error } = await rpc("tools/call", { name, arguments: args });
      const text = result?.content?.[0]?.text ?? error?.message ?? "";
      return result && !result.isError ? JSON.parse(text) : { failed: text };
    },
  };
}

const api = new FakeServer();
const baseUrl = await api.listen();
const { key, text } = await VaultKey.generate();
const { manifest, write_proof } = await key.registration();
Object.assign(api, { manifest, proof: write_proof, keyId: key.keyId, conflicts: 1 });
const withKey = start(baseUrl, text);
const withoutKey = start(baseUrl);

try {
  const secret = { password: "never-in-the-clear" };
  const entry = { name: "payroll-login", credential_type: "basic_auth", plaintext: secret };
  const { entry_id } = await withKey.tool("vault_seal", { ...entry, metadata: { owner: "finance" } });
  const unsealed = await withKey.tool("vault_unseal", { entry_id });
  assert.deepEqual(unsealed.plaintext, secret);
  assert.equal(unsealed.name, entry.name);
  const [listed] = await withKey.tool("vault_list");
  assert.equal(listed.name, entry.name);
  assert.equal(listed.credential_type, entry.credential_type);
  assert.equal(listed.private_label, undefined);
  const sent = api.sent.join("\n");
  for (const word of [entry.name, entry.credential_type, "finance", secret.password, text.split("_")[1]]) {
    assert.ok(!sent.includes(word), `the server received ${word}`);
  }

  assert.match((await withoutKey.tool("vault_seal", entry)).failed, /private vault/);
  assert.match((await withoutKey.tool("vault_unseal", { entry_id })).failed, /private vault/);
  const [hidden] = await withoutKey.tool("vault_list");
  assert.equal(hidden.credential_type, "private");
  assert.equal(hidden.private_label, undefined);

  const removed = api.rows.get(entry_id);
  api.rows.delete(entry_id);
  const id = entry_id.replaceAll("-", "");
  assert.deepEqual((await withKey.tool("vault_list")).missing_entry_ids, [id]);
  api.rows.set(entry_id, removed);
  await withKey.tool("vault_delete", { entry_id });
  assert.deepEqual(await withKey.tool("vault_list"), []);
  api.rows.set(entry_id, removed);
  assert.match((await withKey.tool("vault_unseal", { entry_id })).failed, /was deleted/);
  api.manifest = manifest;
  assert.match((await withKey.tool("vault_list")).failed, /older list/);

  api.sent.length = 0;
  const { envelope, encrypted_locally } = await withKey.tool("encrypt", { plaintext: secret.password });
  assert.ok(encrypted_locally);
  const plain = await withKey.tool("decrypt", { envelope });
  assert.equal(plain.plaintext_decoded, secret.password);
  assert.deepEqual(api.sent, []);
  assert.match((await withoutKey.tool("decrypt", { envelope })).failed, /private vault/);
  const signed = await withKey.tool("sign", { data: secret.password });
  const { valid } = await withKey.tool("verify_signature", { data: secret.password, ...signed });
  const other = await withKey.tool("verify_signature", { data: "other", ...signed });
  assert.deepEqual([valid, other.valid], [true, false]);
  assert.ok(!api.sent.join().includes(Buffer.from(secret.password).toString("base64")));
  console.log("private vault: names, secrets and data stay local, a cheating server is noticed");
} finally {
  withKey.stop();
  withoutKey.stop();
  api.close();
}
