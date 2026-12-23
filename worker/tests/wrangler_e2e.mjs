// Reproducible cross-platform end-to-end test suite running the compiled
// Cloudflare Worker locally via Wrangler (Miniflare + KV + SQLite Durable Object).
//
// Usage: `node worker/tests/wrangler_e2e.mjs` (or from `worker/`: `node tests/wrangler_e2e.mjs`)

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WORKER_DIR = path.resolve(__dirname, "..");

const TEST_HOST_SECRET = "e2e-test-host-token-secret-at-least-32-bytes-long";
const TEST_OFFICIAL_SECRET = "e2e-test-official-token-secret-at-least-32-bytes";
const REQUIRED_SECURITY_HEADERS = [
  "x-content-type-options",
  "x-frame-options",
  "referrer-policy",
  "cache-control",
  "content-security-policy",
  "strict-transport-security",
];

function getFreePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      server.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

function stopProcessTree(proc) {
  if (!proc || proc.exitCode !== null) return;
  if (process.platform === "win32") {
    spawnSync("taskkill.exe", ["/PID", String(proc.pid), "/T", "/F"], {
      stdio: "ignore",
    });
  } else {
    try {
      proc.kill("SIGTERM");
    } catch {
      // Process already terminated.
    }
  }
}

async function waitForHealth(baseUrl, proc, stderrChunks, timeoutMs = 90_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (proc.exitCode !== null) {
      throw new Error(
        `wrangler dev exited early (code ${proc.exitCode}):\n${stderrChunks.join("")}`,
      );
    }
    try {
      const res = await fetch(`${baseUrl}/api/v1/health`);
      if (res.status === 200) return;
    } catch {
      // Server not ready yet.
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(
    `wrangler dev did not become ready within ${timeoutMs}ms:\n${stderrChunks.join("")}`,
  );
}

function assertSecurityHeaders(res, label) {
  for (const name of REQUIRED_SECURITY_HEADERS) {
    assert.ok(res.headers.get(name), `[${label}] missing security header: ${name}`);
  }
  assert.match(
    res.headers.get("content-type") ?? "",
    /^application\/json/i,
    `[${label}] expected JSON content-type`,
  );
}

async function requestJson(baseUrl, method, route, { body, headers = {}, expectedStatus, label }) {
  const reqHeaders = { ...headers };
  let payload;
  if (body !== undefined) {
    reqHeaders["content-type"] = "application/json";
    payload = typeof body === "string" ? body : JSON.stringify(body);
  }
  const res = await fetch(`${baseUrl}${route}`, {
    method,
    headers: reqHeaders,
    body: payload,
  });
  const text = await res.text();
  assert.equal(
    res.status,
    expectedStatus,
    `[${label}] expected HTTP ${expectedStatus}, got ${res.status} (${text})`,
  );
  assertSecurityHeaders(res, label);
  return { res, json: JSON.parse(text) };
}

async function runSuite(baseUrl) {
  // 1. Health endpoint and security headers.
  const health = await requestJson(baseUrl, "GET", "/api/v1/health", {
    expectedStatus: 200,
    label: "health",
  });
  assert.deepEqual(health.json, {
    status: "ok",
    api_version: "v1",
    protocol_version: 1,
  });

  // 2. Routing and protocol version guards.
  const notFound = await requestJson(baseUrl, "GET", "/api/v1/unknown", {
    expectedStatus: 404,
    label: "unknown-404",
  });
  assert.equal(notFound.json.code, "server_not_found");

  const methodNotAllowed = await requestJson(baseUrl, "POST", "/api/v1/health", {
    expectedStatus: 405,
    label: "method-405",
  });
  assert.equal(methodNotAllowed.json.code, "invalid_request");

  const mismatch = await requestJson(baseUrl, "GET", "/api/v1/health", {
    headers: { "x-rivals-protocol-version": "99" },
    expectedStatus: 426,
    label: "proto-426",
  });
  assert.equal(mismatch.json.code, "protocol_mismatch");

  // 3. Oversized JSON payload guard (413 Payload Too Large).
  const oversized = await requestJson(baseUrl, "POST", "/api/v1/servers", {
    body: JSON.stringify({ pad: "x".repeat(20 * 1024) }),
    headers: { "x-forwarded-for": "198.51.100.1" },
    expectedStatus: 413,
    label: "oversized-413",
  });
  assert.equal(oversized.json.code, "invalid_request");

  // 4. Invalid iroh EndpointId rejection (400 Bad Request).
  const badEndpoint = await requestJson(baseUrl, "POST", "/api/v1/servers", {
    body: {
      name: "InvalidEndpointSrv",
      visibility: "public",
      max_players: 6,
      endpoint: { endpoint_id: "not-hex", relay_only: false, alpn: "rivals-revive/1" },
      protocol_version: 1,
    },
    headers: { "x-forwarded-for": "198.51.100.2" },
    expectedStatus: 400,
    label: "invalid-endpoint-400",
  });
  assert.equal(badEndpoint.json.code, "invalid_request");

  // 5. Official Durable Object lifecycle and relay_only enforcement.
  const officialEp = "f".repeat(64);
  await requestJson(baseUrl, "POST", "/api/v1/official/heartbeat", {
    body: {
      id: "off_e2e_main",
      name: "Official E2E EU",
      current_players: 1,
      max_players: 12,
      active_sessions: 1,
      status: "online",
      endpoint: { endpoint_id: officialEp, relay_only: true, alpn: "rivals-revive/1" },
      protocol_version: 1,
    },
    headers: { authorization: "Bearer wrong-official-token" },
    expectedStatus: 401,
    label: "official-bad-token-401",
  });

  await requestJson(baseUrl, "POST", "/api/v1/official/heartbeat", {
    body: {
      id: "off_e2e_main",
      name: "Official E2E EU",
      current_players: 1,
      max_players: 12,
      active_sessions: 1,
      status: "online",
      endpoint: { endpoint_id: officialEp, relay_only: false, alpn: "rivals-revive/1" },
      protocol_version: 1,
    },
    headers: { authorization: `Bearer ${TEST_OFFICIAL_SECRET}` },
    expectedStatus: 400,
    label: "official-non-relay-only-400",
  });

  const offHb = await requestJson(baseUrl, "POST", "/api/v1/official/heartbeat", {
    body: {
      id: "off_e2e_main",
      name: "Official E2E EU",
      current_players: 18,
      max_players: 0,
      active_sessions: 3,
      status: "online",
      endpoint: { endpoint_id: officialEp, relay_only: true, alpn: "rivals-revive/1" },
      protocol_version: 1,
    },
    headers: { authorization: `Bearer ${TEST_OFFICIAL_SECRET}` },
    expectedStatus: 200,
    label: "official-heartbeat-200",
  });
  assert.equal(offHb.json.ok, true);
  assert.equal(offHb.json.next_ttl_secs, 150);

  // 6. Community public server flow, conflict check, forged heartbeat, and unified ordering.
  const pubEp = "a".repeat(64);
  const pubReg = await requestJson(baseUrl, "POST", "/api/v1/servers", {
    body: {
      name: "Community E2E",
      visibility: "public",
      max_players: 6,
      endpoint: { endpoint_id: pubEp, relay_only: false, alpn: "rivals-revive/1" },
      protocol_version: 1,
    },
    headers: { "x-forwarded-for": "198.51.100.10" },
    expectedStatus: 201,
    label: "register-public-201",
  });

  await requestJson(baseUrl, "POST", "/api/v1/servers", {
    body: {
      name: "community e2e",
      visibility: "public",
      max_players: 6,
      endpoint: { endpoint_id: pubEp, relay_only: false, alpn: "rivals-revive/1" },
      protocol_version: 1,
    },
    headers: { "x-forwarded-for": "198.51.100.11" },
    expectedStatus: 409,
    label: "duplicate-name-409",
  });

  await requestJson(baseUrl, "POST", `/api/v1/servers/${pubReg.json.server_id}/heartbeat`, {
    body: { current_players: 2, status: "online" },
    headers: { authorization: "Bearer forged-host-token" },
    expectedStatus: 401,
    label: "forged-heartbeat-401",
  });

  const pubHb = await requestJson(
    baseUrl,
    "POST",
    `/api/v1/servers/${pubReg.json.server_id}/heartbeat`,
    {
      body: { current_players: 2, status: "online" },
      headers: { authorization: `Bearer ${pubReg.json.host_token}` },
      expectedStatus: 200,
      label: "public-heartbeat-200",
    },
  );
  assert.equal(pubHb.json.next_ttl_secs, 150);

  const unified = await requestJson(baseUrl, "GET", "/api/v1/servers/public", {
    headers: { "x-forwarded-for": "198.51.100.20" },
    expectedStatus: 200,
    label: "unified-public-list-200",
  });
  assert.equal(unified.json.servers.length, 2);
  assert.equal(unified.json.servers[0].id, "off_e2e_main");
  assert.equal(unified.json.servers[0].official, true);
  assert.equal(unified.json.servers[0].current_players, 18);
  assert.equal(unified.json.servers[0].max_players, 0);
  assert.equal(unified.json.servers[0].status, "online");
  assert.equal(unified.json.servers[0].endpoint.relay_only, true);
  assert.equal(unified.json.servers[1].id, pubReg.json.server_id);
  assert.equal(unified.json.servers[1].current_players, 2);

  // 7. Private server isolation, WASM Argon2id password check, and brute-force 429.
  const prvEp = "b".repeat(64);
  const prvReg = await requestJson(baseUrl, "POST", "/api/v1/servers", {
    body: {
      name: "Private E2E Room",
      visibility: "private",
      max_players: 4,
      password: "StrongE2ePassword!9",
      endpoint: { endpoint_id: prvEp, relay_only: false, alpn: "rivals-revive/1" },
      protocol_version: 1,
    },
    headers: { "x-forwarded-for": "198.51.100.30" },
    expectedStatus: 201,
    label: "register-private-201",
  });

  const afterPrv = await requestJson(baseUrl, "GET", "/api/v1/servers/public", {
    headers: { "x-forwarded-for": "198.51.100.20" },
    expectedStatus: 200,
    label: "private-isolation-check",
  });
  assert.equal(
    afterPrv.json.servers.some((s) => s.id === prvReg.json.server_id || s.name === "Private E2E Room"),
    false,
    "private server must never appear in public list",
  );

  const okJoin = await requestJson(baseUrl, "POST", "/api/v1/servers/private/join", {
    body: {
      server_name: "Private E2E Room",
      password: "StrongE2ePassword!9",
      protocol_version: 1,
    },
    headers: { "x-forwarded-for": "198.51.100.40" },
    expectedStatus: 200,
    label: "private-join-ok-200",
  });
  assert.equal(okJoin.json.endpoint.endpoint_id, prvEp);

  // Miniflare always populates `cf-connecting-ip: 127.0.0.1`, which takes precedence
  // over `x-forwarded-for` (anti-spoofing). Counting `okJoin` (#1) + 4 wrong guesses
  // (#2..#5) exhausts the 5/min per-IP quota, so the 5th wrong guess (#6) hits 429.
  for (let i = 1; i <= 4; i += 1) {
    const wrong = await requestJson(baseUrl, "POST", "/api/v1/servers/private/join", {
      body: {
        server_name: "Private E2E Room",
        password: "WrongGuessPassword",
        protocol_version: 1,
      },
      expectedStatus: 403,
      label: `private-wrong-pw-${i}`,
    });
    assert.equal(wrong.json.code, "invalid_password");
  }

  const rateLimited = await requestJson(baseUrl, "POST", "/api/v1/servers/private/join", {
    body: {
      server_name: "Private E2E Room",
      password: "WrongGuessPassword",
      protocol_version: 1,
    },
    expectedStatus: 429,
    label: "private-brute-force-429",
  });
  assert.equal(rateLimited.json.code, "rate_limited");
  assert.ok(rateLimited.json.retry_after_secs > 0);
  assert.ok(Number(rateLimited.res.headers.get("retry-after")) > 0);

  // 8. Clean deregistration and empty final listing.
  await requestJson(baseUrl, "DELETE", `/api/v1/servers/${pubReg.json.server_id}`, {
    headers: { authorization: `Bearer ${pubReg.json.host_token}` },
    expectedStatus: 200,
    label: "delete-public-200",
  });
  await requestJson(baseUrl, "DELETE", `/api/v1/servers/${prvReg.json.server_id}`, {
    headers: { authorization: `Bearer ${prvReg.json.host_token}` },
    expectedStatus: 200,
    label: "delete-private-200",
  });
  await requestJson(baseUrl, "DELETE", "/api/v1/official/servers/off_e2e_main", {
    headers: { authorization: `Bearer ${TEST_OFFICIAL_SECRET}` },
    expectedStatus: 200,
    label: "delete-official-200",
  });

  const finalList = await requestJson(baseUrl, "GET", "/api/v1/servers/public", {
    headers: { "x-forwarded-for": "198.51.100.20" },
    expectedStatus: 200,
    label: "final-empty-list-200",
  });
  assert.deepEqual(finalList.json.servers, []);
}

async function main() {
  const port = await getFreePort();
  const persistDir = fs.mkdtempSync(path.join(os.tmpdir(), "rr-worker-e2e-"));
  const wranglerArgs = [
    "dev",
    "--local",
    "--port",
    String(port),
    "--persist-to",
    persistDir,
    "--var",
    `HOST_TOKEN_SECRET:${TEST_HOST_SECRET}`,
    "--var",
    `OFFICIAL_HOST_TOKEN:${TEST_OFFICIAL_SECRET}`,
  ];

  const proc =
    process.platform === "win32"
      ? spawn("cmd.exe", ["/d", "/s", "/c", "wrangler.cmd", ...wranglerArgs], {
          cwd: WORKER_DIR,
          stdio: ["ignore", "pipe", "pipe"],
        })
      : spawn("wrangler", wranglerArgs, {
          cwd: WORKER_DIR,
          stdio: ["ignore", "pipe", "pipe"],
        });
  const stderrChunks = [];
  proc.stderr.on("data", (chunk) => stderrChunks.push(chunk.toString()));

  const baseUrl = `http://127.0.0.1:${port}`;
  try {
    await waitForHealth(baseUrl, proc, stderrChunks);
    await runSuite(baseUrl);
    console.log("ALL WRANGLER E2E TESTS PASSED (8 scenarios, live KV + SQLite DO + WASM Argon2id)");
  } finally {
    stopProcessTree(proc);
    fs.rmSync(persistDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
