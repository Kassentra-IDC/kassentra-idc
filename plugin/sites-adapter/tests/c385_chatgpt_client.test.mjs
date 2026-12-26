import test from "node:test";
import assert from "node:assert/strict";
import worker from "../server/entry.js";

// C385: ChatGPT (CIMD) is known even when its metadata document cannot be fetched; look-alikes are not.
const env = { IDC_FETCH_CLIENT_METADATA: "0", DB: { prepare: () => ({ bind: () => ({ first: async () => null }) }) } };
async function authorize(clientId, redirect) {
  const u = new URL("https://idc.example.com/oauth/authorize");
  for (const [k, v] of Object.entries({ response_type: "code", client_id: clientId, redirect_uri: redirect,
    code_challenge: "x".repeat(43), code_challenge_method: "S256", state: "s", scope: "idc", resource: "https://idc.example.com/mcp" })) u.searchParams.set(k, v);
  const r = await worker.fetch(new Request(u, { headers: { "accept-language": "en" } }), env);
  return await r.text();
}
test("ChatGPT stable client id is known", async () => {
  const t = await authorize("https://chatgpt.com/oauth/client.json", "https://chatgpt.com/connector_platform_oauth_redirect");
  assert.ok(!t.includes("Unknown app"));
});
test("ChatGPT per-callback client id is known with its own callback", async () => {
  const t = await authorize("https://chatgpt.com/oauth/BpZIpxL-aggt/client.json", "https://chatgpt.com/connector/oauth/BpZIpxL-aggt");
  assert.ok(!t.includes("Unknown app"));
});
test("look-alike hosts stay unknown", async () => {
  for (const id of ["https://chatgpt.com.evil.example/oauth/client.json", "https://evil.example/oauth/client.json", "https://chatgpt.com/oauth/x/../client.json"]) {
    const t = await authorize(id, "https://chatgpt.com/connector_platform_oauth_redirect");
    assert.ok(t.includes("Unknown app"), id);
  }
});
