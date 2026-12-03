// Enforces the connector-directory rules on the BUILT server (run `npm run build` first). It needs no network and no API key.
//
//   node scripts/check-tool-contract.mjs
//
// 1. Every tool has a title, a name of 64 characters or fewer, and either readOnlyHint:true (read-only tools) or
//    destructiveHint:true (tools that modify or delete data).
// 2. Bad input is reported as a normal tool result with isError set and a specific, actionable message. It is never a
//    protocol error, never a bare "Bad Request", and never raw exception text.
// 3. Valid input is not rejected by the validation (it gets as far as calling the API, which is unreachable here).
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";

const SERVER = fileURLToPath(new URL("../dist/server.js", import.meta.url));
if (!existsSync(SERVER)) {
  console.error("dist/server.js not found: run `npm run build` first.");
  process.exit(1);
}

const failures = [];
const fail = (message) => failures.push(message);

const child = spawn(process.execPath, [SERVER], {
  env: { ...process.env, QUANTASEAL_API_KEY: "qa-dummy-key", QUANTASEAL_BASE_URL: "http://127.0.0.1:9" },
  stdio: ["pipe", "pipe", "ignore"],
});
const pending = new Map();
createInterface({ input: child.stdout }).on("line", (line) => {
  try {
    const message = JSON.parse(line);
    pending.get(message.id)?.(message);
  } catch {
    /* not a JSON-RPC line */
  }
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

try {
  await rpc("initialize", { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "contract-check", version: "1" } });
  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");

  // 1. annotations and names
  const listed = await rpc("tools/list", {});
  const tools = listed.result?.tools ?? [];
  if (tools.length === 0) fail("tools/list returned no tools");
  for (const tool of tools) {
    const a = tool.annotations ?? {};
    if (!(tool.title || a.title)) fail(`${tool.name}: no title`);
    if (tool.name.length > 64) fail(`${tool.name}: name longer than 64 characters`);
    if (a.readOnlyHint !== true && a.destructiveHint !== true) {
      fail(`${tool.name}: needs readOnlyHint:true (read-only) or destructiveHint:true (modifies data)`);
    }
    if (a.readOnlyHint === true && a.destructiveHint === true) fail(`${tool.name}: cannot be both read-only and destructive`);
  }

  // 1b. Directory rule: descriptions must not instruct about other tools, and must hold no hidden or encoded text.
  const names = tools.map((t) => t.name);
  for (const tool of tools) {
    const texts = [
      ["description", tool.description ?? ""],
      ...Object.entries(tool.inputSchema?.properties ?? {}).map(([key, value]) => [`parameter ${key}`, value.description ?? ""]),
    ];
    for (const [where, text] of texts) {
      for (const other of names) {
        if (other !== tool.name && new RegExp(`(?<![\\w.])${other}(?!\\w|\\.\\w)`).test(text)) {
          fail(`${tool.name} (${where}): names another tool (${other}); say what the tool does, not which tool to call`);
        }
      }
      if (/[\u200b-\u200f\u202a-\u202e\u2060\ufeff]/.test(text)) fail(`${tool.name} (${where}): hidden characters`);
      if (/<!--|<script|base64,/i.test(text)) fail(`${tool.name} (${where}): markup or encoded text`);
    }
  }

  // 2 and 3. error behaviour
  const call = async (name, args) => {
    const reply = await rpc("tools/call", { name, arguments: args });
    if (reply.error) return { protocolError: reply.error.message, text: "" };
    const result = reply.result ?? {};
    return { isError: result.isError === true, text: (result.content ?? []).map((c) => c.text ?? "").join("") };
  };
  const RAW = /toLowerCase|Buffer|undefined|TypeError|\n\s+at /;
  const expectToolError = async (label, name, args, mustInclude) => {
    const r = await call(name, args);
    if (r.protocolError) return fail(`${label}: protocol error instead of a tool result (${r.protocolError})`);
    if (!r.isError) return fail(`${label}: expected isError:true`);
    if (!r.text.includes(mustInclude)) fail(`${label}: message should mention "${mustInclude}", got: ${r.text.slice(0, 120)}`);
    if (RAW.test(r.text)) fail(`${label}: raw exception text leaked: ${r.text.slice(0, 120)}`);
  };
  await expectToolError("missing required argument", "get_compliance_score", {}, "framework is required");
  await expectToolError("value not in the allowed list", "get_compliance_score", { framework: "NOPE" }, "must be one of");
  await expectToolError("missing id", "vault_unseal", {}, "entry_id is required");
  await expectToolError("malformed id", "vault_unseal", { entry_id: "not-a-uuid" }, "must be a UUID");
  await expectToolError("missing data", "sign", {}, "data is required");
  await expectToolError("missing envelope", "decrypt", {}, "envelope is required");
  await expectToolError("wrong type", "vault_seal", { name: "x", credential_type: "api_key", plaintext: "text" }, "plaintext must be an object");
  await expectToolError("number out of range", "vault_seal", { name: "x", credential_type: "api_key", plaintext: {}, ttl_days: 9999 }, "at most 365");
  // valid input must pass validation and reach the (unreachable) API
  await expectToolError("valid input reaches the API", "get_compliance_score", { framework: "SOC2" }, "Cannot reach QuantaSeal API");
  await expectToolError("no-argument tool reaches the API", "vault_list", {}, "Cannot reach QuantaSeal API");
} catch (error) {
  fail(`test run aborted: ${error.message}`);
} finally {
  child.kill();
}

if (failures.length > 0) {
  console.error(`FAILED (${failures.length}):\n - ${failures.join("\n - ")}`);
  process.exit(1);
}
console.log("ok: every tool has a title and a read-only or destructive hint; bad input gives specific tool errors with no raw exception text");
