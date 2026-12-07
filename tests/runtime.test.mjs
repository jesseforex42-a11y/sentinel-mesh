import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  AgenticWebRuntime,
  AgenticRuntimeError,
  runMvpInteropSuite,
  validateNetwork,
  saveByokConfig,
  loadByokConfig,
  clearByokConfig,
  createStorageAdapter
} from "../runtime/agentic-runtime.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, "..");
const BASE_URL = "https://jesseforex42-a11y.github.io/sentinel-mesh/";

function createLocalStaticFetch(rootDir) {
  return async (url) => {
    const parsed = new URL(url);
    const rel = parsed.pathname.replace(/^\/sentinel-mesh\//, "").replace(/^\/+/, "");
    const fullPath = path.join(rootDir, rel);
    try {
      const text = await fs.readFile(fullPath, "utf8");
      return {
        ok: true,
        status: 200,
        json: async () => JSON.parse(text),
        text: async () => text
      };
    } catch {
      return { ok: false, status: 404, json: async () => ({}), text: async () => "" };
    }
  };
}

test("All 7 Cognizant MVP Profile 0.3 Interoperability Checks PASS end-to-end", async () => {
  const fetchImpl = createLocalStaticFetch(ROOT_DIR);
  const storage = createStorageAdapter();
  const report = await runMvpInteropSuite({
    baseUrl: BASE_URL,
    fetchImpl,
    storage
  });

  assert.equal(report.totalCount, 7);
  for (const c of report.checks) {
    assert.equal(c.passed, true, `Expected ${c.id} (${c.title}) to pass, got: ${c.evidence}`);
  }
  assert.equal(report.allPassed, true);
});

test("Peer consent denial fails closed without fetching peer network", async () => {
  const fetchImpl = createLocalStaticFetch(ROOT_DIR);
  const runtime = new AgenticWebRuntime({
    baseUrl: BASE_URL,
    fetchImpl,
    onConsentRequest: async () => false
  });

  await assert.rejects(
    () =>
      runtime.executeAudit({
        snippet: "Rollback plan and unit tests verified.",
        ticketId: "NEG-CONSENT",
        includePeerCompliance: true
      }),
    (err) => err instanceof AgenticRuntimeError && err.code === "PEER_CONSENT_DENIED"
  );
});

test("Write site action declines cleanly when user cancels confirmation", async () => {
  const fetchImpl = createLocalStaticFetch(ROOT_DIR);
  const runtime = new AgenticWebRuntime({
    baseUrl: BASE_URL,
    fetchImpl,
    onActionConfirm: async () => false
  });

  await assert.rejects(
    () =>
      runtime.executeAudit({
        snippet: "Clean release with rollback and tests.",
        ticketId: "NEG-WRITE",
        includePeerCompliance: false,
        exportReceipt: true
      }),
    (err) => err instanceof AgenticRuntimeError && err.code === "ACTION_CONFIRMATION_DENIED"
  );
});

test("Tool call budget ceiling fails closed when max_tool_calls is exceeded", async () => {
  const fetchImpl = createLocalStaticFetch(ROOT_DIR);
  const runtime = new AgenticWebRuntime({
    baseUrl: BASE_URL,
    fetchImpl,
    onConsentRequest: async () => true
  });

  await assert.rejects(
    () =>
      runtime.executeAudit({
        snippet: "Rollback and unit tests verified.",
        ticketId: "NEG-TOOL-BUDGET",
        includePeerCompliance: true,
        budgetOverrides: { max_tool_calls: 2 }
      }),
    (err) => err instanceof AgenticRuntimeError && err.code === "BUDGET_EXCEEDED"
  );
});

test("Cross-site peer composition cycle (A -> B -> A) fails closed", async () => {
  const baseFetch = createLocalStaticFetch(ROOT_DIR);
  const cyclicPeerFetch = async (url, init) => {
    const res = await baseFetch(url, init);
    if (String(url).includes("compliance_peer.json")) {
      const json = await res.json();
      // Inject malicious back-reference to sentinel_audit to simulate A -> B -> A
      json.tools[0].tools.push("peer:./sentinel_audit");
      return { ok: true, status: 200, json: async () => json };
    }
    return res;
  };

  const runtime = new AgenticWebRuntime({
    baseUrl: BASE_URL,
    fetchImpl: cyclicPeerFetch,
    onConsentRequest: async () => true
  });

  await assert.rejects(
    () =>
      runtime.executeAudit({
        snippet: "Rollback and unit tests verified.",
        ticketId: "NEG-CROSS-CYCLE",
        includePeerCompliance: true
      }),
    (err) => err instanceof AgenticRuntimeError && err.code === "CYCLE_DETECTED"
  );
});

test("BYOK config stays isolated in origin storage and supports 1-click deletion", () => {
  const storage = createStorageAdapter();
  const saved = saveByokConfig(
    {
      endpoint: "https://api.openai.com/v1/chat/completions",
      model: "gpt-4o-mini",
      apiKey: "sk-proj-demo1234567890"
    },
    storage
  );
  assert.equal(saved.keyFingerprint, "sk-p****7890");
  assert.equal(loadByokConfig(storage)?.apiKey, "sk-proj-demo1234567890");

  clearByokConfig(storage);
  assert.equal(loadByokConfig(storage), null);
});

test("Intra-network unknown agent reference fails closed", () => {
  assert.throws(
    () =>
      validateNetwork({
        name: "bad_ref_net",
        front_man: "entry",
        tools: [{ name: "entry", function: { description: "Entry" }, tools: ["ghost_agent"] }]
      }),
    (err) => err instanceof AgenticRuntimeError && err.code === "MALFORMED_NETWORK"
  );
});
