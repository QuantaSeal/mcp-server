import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { createServer } from "node:net";
import { fileURLToPath } from "node:url";

const SERVER = fileURLToPath(new URL("../dist/server.js", import.meta.url));
if (!existsSync(SERVER)) {
  console.error("dist/server.js not found: run `npm run build` first.");
  process.exit(1);
}

const failures = [];
const check = (name, ok, detail = "") => {
  if (!ok) failures.push(`${name}${detail ? ` (${detail})` : ""}`);
};

const freePort = () =>
  new Promise((resolve, reject) => {
    const s = createServer();
    s.once("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });

const port = await freePort();
const base = `http://127.0.0.1:${port}`;
const child = spawn(process.execPath, [SERVER, "--transport", "streamable-http", "--port", String(port)], {
  env: { ...process.env, MCP_PUBLIC_URL: base, QUANTASEAL_API_KEY: "qa-env-key-must-never-be-used", QUANTASHIELD_API_KEY: "" },
  stdio: "ignore",
});
const stop = () => child.kill();
process.on("exit", stop);

try {
  for (let i = 0; i < 50; i++) {
    try {
      if ((await fetch(`${base}/health`)).ok) break;
    } catch {
    }
    await new Promise((r) => setTimeout(r, 200));
  }

  const CLAUDE = "https://claude.ai/api/mcp/auth_callback";
  const verifier = `v-${"x".repeat(43)}`;
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const authorizeUrl = (redirect) =>
    `${base}/authorize?response_type=code&code_challenge=${challenge}&code_challenge_method=S256&redirect_uri=${encodeURIComponent(redirect)}`;
  const form = (obj) => new URLSearchParams(obj).toString();
  const post = (path, body, headers = {}) =>
    fetch(`${base}${path}`, { method: "POST", body, headers, redirect: "manual" });
  const formHeaders = { "Content-Type": "application/x-www-form-urlencoded" };
  const signIn = (apiKey) =>
    post(
      "/authorize?x=1",
      form({ api_key: apiKey, redirect_uri: CLAUDE, code_challenge: challenge, state: "s" }),
      formHeaders,
    );

  check("attacker redirect_uri is refused", (await fetch(authorizeUrl("https://evil.example/cb"))).status === 400);
  const page = await fetch(authorizeUrl(CLAUDE));
  check("Claude's callback gets the sign-in page", page.status === 200);
  check("sign-in page is not cached", page.headers.get("cache-control") === "no-store");
  check("sign-in page forbids framing", (page.headers.get("content-security-policy") ?? "").includes("frame-ancestors 'none'"));
  const ok = await signIn("qa-test-key-1");
  const code = new URL(ok.headers.get("location") ?? "http://x/").searchParams.get("code");
  check("legitimate sign-in redirects with a code", ok.status === 302 && Boolean(code));
  const tokenBody = (c) => form({ grant_type: "authorization_code", code: c ?? "", code_verifier: verifier, redirect_uri: CLAUDE });
  const tok = await post("/token", tokenBody(code), formHeaders);
  check("the code is exchanged for the key", tok.status === 200 && (await tok.json()).access_token === "qa-test-key-1");
  check("a code works once", (await post("/token", tokenBody(code), formHeaders)).status === 400);
  const basic = Buffer.from("quantaseal-mcp-public:qa-basic-secret").toString("base64");
  const viaBasic = await post("/token", "", { Authorization: `Basic ${basic}` });
  check("a Basic credential yields its secret, not the base64 blob", (await viaBasic.json()).access_token === "qa-basic-secret");

  const big = "a".repeat(20_000);
  check("/token refuses a 20 KB body", (await post("/token", form({ grant_type: "client_credentials", client_secret: big }), formHeaders)).status === 413);
  check("/register refuses a 20 KB body", (await post("/register", JSON.stringify({ x: big }), { "Content-Type": "application/json" })).status === 413);
  check("/authorize refuses a 20 KB body", (await post("/authorize?x=1", form({ api_key: big, redirect_uri: CLAUDE, code_challenge: challenge }), formHeaders)).status === 413);
  const rpc = (method, extra = {}) => JSON.stringify({ jsonrpc: "2.0", id: 1, method, params: extra });
  const json = { "Content-Type": "application/json", Accept: "application/json, text/event-stream" };
  check("/mcp without a key refuses a 100 KB body", (await post("/mcp", rpc("x", { p: "a".repeat(100_000) }), json)).status === 413);
  check("/mcp without a key still answers tools/list", (await post("/mcp", rpc("tools/list"), json)).status === 200);

  check("a key with whitespace is refused", (await signIn("bad key")).status === 400);
  check("a 600-character key is refused", (await signIn("k".repeat(600))).status === 400);
  let last = 0;
  for (let i = 0; i < 1001; i++) last = (await signIn(`qa-flood-${i}`)).status;
  check("the pending sign-in store has a ceiling", last === 503, `last status ${last}`);

  const init = await post(
    "/mcp",
    rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "qa", version: "0" } }),
    { ...json, Authorization: "Bearer qa-key-A" },
  );
  const sid = init.headers.get("mcp-session-id");
  await init.text();
  check("a keyed initialize opens a session", init.status === 200 && Boolean(sid));
  const ping = async (key) =>
    (await post("/mcp", rpc("ping"), { ...json, Authorization: `Bearer ${key}`, "Mcp-Session-Id": sid ?? "" })).status;
  const del = async (key) =>
    (await fetch(`${base}/mcp`, { method: "DELETE", headers: { ...(key ? { Authorization: `Bearer ${key}` } : {}), "Mcp-Session-Id": sid ?? "" } })).status;
  check("the owner can use the session", (await ping("qa-key-A")) === 200);
  check("another key cannot use the session", (await ping("qa-key-B")) === 404);
  check("another key's DELETE answers 204 ...", (await del("qa-key-B")) === 204);
  check("... but does not end the session", (await ping("qa-key-A")) === 200);
  check("a keyless DELETE does not end the session", (await del(null)) === 204 && (await ping("qa-key-A")) === 200);
  check("the owner can end the session", (await del("qa-key-A")) === 204 && (await ping("qa-key-A")) === 404);

  const anon = await post(
    "/mcp",
    rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "qa", version: "0" } }),
    json,
  );
  check("a caller with no key is refused even when the server's environment holds one", anon.status === 401, `status ${anon.status}`);
  check("no session is opened for that caller", !anon.headers.get("mcp-session-id"));
} finally {
  stop();
}

if (failures.length > 0) {
  console.error(`FAIL: ${failures.length} hosted-server hardening check(s) failed:`);
  for (const f of failures) console.error(`  - ${f}`);
  process.exit(1);
}
console.log("ok: sign-in redirects, body and key limits, the pending-code ceiling and session ownership all hold on the hosted server");
