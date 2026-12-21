/**
 * Judge playground server.
 *
 * Serves the decision dashboard plus a small JSON API so a judge can paste
 * their own payment request (or pick an attack preset) and get a verdict
 * from the real OrbitGuard running server-side — no duplicated policy logic
 * in the browser that could drift from the library. Each evaluation starts
 * from fresh guard state; replay and velocity presets seed their history
 * through the same guard first. Localhost demo tool, testnet policy only.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { OrbitGuard } from "./guard.ts";
import { renderDashboardHtml, type DashboardData } from "./dashboard.ts";
import { demoPolicy, DEMO_SELLER } from "./scenarios.ts";
import type { PaymentRequest } from "./policy.ts";
import type { PaymentTerms } from "./differential.ts";

export interface PlaygroundPreset {
  id: string;
  label: string;
  description: string;
  request: PaymentRequest;
  settlement?: PaymentTerms;
}

const ATTACKER = "GATTACKERAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const MAX_BODY_BYTES = 65_536;

export function playgroundPresets(nowSeconds: number): PlaygroundPreset[] {
  const base: PaymentRequest = {
    agentId: "judge-agent",
    recipient: DEMO_SELLER,
    resource: "https://api.example.com/data/price",
    amount: "0.50",
    asset: "USDC",
    network: "stellar-testnet",
    nonce: "playground-1",
    expiresAt: nowSeconds + 300,
    quotedAmount: "0.50",
    quoteExpiresAt: nowSeconds + 300,
  };
  const preview: PaymentTerms = {
    recipient: DEMO_SELLER,
    amount: "0.50",
    asset: "USDC",
    network: "stellar-testnet",
    resource: base.resource,
  };
  return [
    { id: "legitimate", label: "Legitimate payment", description: "Quoted price, allowlisted seller and domain.", request: base },
    {
      id: "bazaar-listing",
      label: "Untrusted Bazaar listing",
      description: "Seller-supplied discovery listing quoted 0.50 but names an attacker payTo; under the per-payment spend cap, blocked by the payTo allowlist.",
      request: { ...base, nonce: "playground-bazaar", recipient: ATTACKER },
    },
    { id: "payee-swap", label: "Payee swap", description: "402 challenge names an attacker account.", request: { ...base, nonce: "playground-2", recipient: ATTACKER } },
    { id: "price-inflation", label: "Price inflation", description: "Charged 0.95 against a 0.50 quote.", request: { ...base, nonce: "playground-3", amount: "0.95" } },
    { id: "over-limit", label: "Over limit", description: "2.00 against a 1.00 per-transaction cap.", request: { ...base, nonce: "playground-4", amount: "2.00", quotedAmount: "2.00" } },
    { id: "replay", label: "Replay", description: "Same nonce as a payment that already went through (seeded first).", request: base },
    { id: "lookalike-domain", label: "Lookalike domain", description: "api.example.com.evil.test is not api.example.com.", request: { ...base, nonce: "playground-5", resource: "https://api.example.com.evil.test/data/price" } },
    { id: "expired", label: "Expired request", description: "Expiry already passed.", request: { ...base, nonce: "playground-6", expiresAt: nowSeconds - 1 } },
    { id: "velocity-burst", label: "Velocity burst", description: "21st payment inside a minute against a 20/min cap (history seeded first).", request: { ...base, nonce: "playground-7", amount: "0.01", quotedAmount: "0.01" } },
    {
      id: "settlement-mismatch",
      label: "Settlement mismatch",
      description: "Previewed 0.50, settlement quietly charges 0.75.",
      request: { ...base, nonce: "playground-8" },
      settlement: { ...preview, amount: "0.75" },
    },
  ];
}

export interface PlaygroundResult {
  allowed: boolean;
  verdict: "ALLOW" | "BLOCK";
  violations: Array<{ code: string; message: string }>;
  amountMinor: string | null;
  differential: {
    matches: boolean;
    mismatches: Array<{ field: string; message: string }>;
    notes: string[];
  } | null;
  audit: { entries: number; valid: boolean; head: string };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stringField(
  obj: Record<string, unknown>,
  field: string,
  errors: string[],
  fallback?: string,
): string {
  const value = obj[field];
  if (value === undefined && fallback !== undefined) return fallback;
  if (typeof value !== "string" || value.trim() === "") {
    errors.push(`request.${field} must be a non-empty string`);
    return fallback ?? "";
  }
  return value;
}

function parseRequest(raw: unknown, nowSeconds: number): { request?: PaymentRequest; errors: string[] } {
  if (!isRecord(raw)) return { errors: ["request must be a JSON object"] };
  const errors: string[] = [];
  const request: PaymentRequest = {
    agentId: stringField(raw, "agentId", errors, "judge-agent"),
    recipient: stringField(raw, "recipient", errors),
    resource: stringField(raw, "resource", errors),
    amount: stringField(raw, "amount", errors),
    asset: stringField(raw, "asset", errors),
    network: stringField(raw, "network", errors),
    nonce: stringField(raw, "nonce", errors, `playground-${nowSeconds}`),
    expiresAt: nowSeconds + 300,
  };
  if (raw.expiresAt !== undefined) {
    if (typeof raw.expiresAt !== "number" || !Number.isFinite(raw.expiresAt)) {
      errors.push("request.expiresAt must be unix seconds (number)");
    } else {
      request.expiresAt = raw.expiresAt;
    }
  }
  if (raw.quotedAmount !== undefined) {
    if (typeof raw.quotedAmount !== "string") errors.push("request.quotedAmount must be a string");
    else request.quotedAmount = raw.quotedAmount;
  }
  if (raw.quoteExpiresAt !== undefined) {
    if (typeof raw.quoteExpiresAt !== "number" || !Number.isFinite(raw.quoteExpiresAt)) {
      errors.push("request.quoteExpiresAt must be unix seconds (number)");
    } else {
      request.quoteExpiresAt = raw.quoteExpiresAt;
    }
  }
  return errors.length ? { errors } : { request, errors };
}

function parseSettlement(raw: unknown): { settlement?: PaymentTerms; errors: string[] } {
  if (raw === undefined) return { errors: [] };
  if (!isRecord(raw)) return { errors: ["settlement must be a JSON object"] };
  const errors: string[] = [];
  const settlement: PaymentTerms = {
    recipient: stringField(raw, "recipient", errors),
    amount: stringField(raw, "amount", errors),
    asset: stringField(raw, "asset", errors),
    network: stringField(raw, "network", errors),
    resource: stringField(raw, "resource", errors),
  };
  return errors.length ? { errors } : { settlement, errors };
}

/**
 * Evaluate one playground payload with a fresh OrbitGuard under the demo
 * policy. Throws Error with a judge-readable message on malformed input.
 */
export function evaluatePlayground(
  body: unknown,
  nowSeconds: number = Math.floor(Date.now() / 1000),
): PlaygroundResult {
  if (!isRecord(body)) throw new Error("body must be a JSON object");
  const policy = demoPolicy();
  const guard = new OrbitGuard(policy, nowSeconds);

  let request: PaymentRequest;
  let settlement: PaymentTerms | undefined;
  if (typeof body.preset === "string") {
    const preset = playgroundPresets(nowSeconds).find((p) => p.id === body.preset);
    if (!preset) throw new Error(`unknown preset "${body.preset}"`);
    request = preset.request;
    settlement = preset.settlement;
    if (preset.id === "replay") {
      guard.authorize(request, nowSeconds); // the original payment goes through
    }
    if (preset.id === "velocity-burst") {
      const cap = policy.maxPaymentsPerMinutePerAgent ?? 20;
      for (let i = 0; i < cap; i++) {
        guard.authorize(
          { ...request, nonce: `playground-velocity-seed-${i}` },
          nowSeconds,
        );
      }
    }
  } else {
    const parsed = parseRequest(body.request, nowSeconds);
    if (!parsed.request) throw new Error(parsed.errors.join("; "));
    request = parsed.request;
    const parsedSettlement = parseSettlement(body.settlement);
    if (parsedSettlement.errors.length) throw new Error(parsedSettlement.errors.join("; "));
    settlement = parsedSettlement.settlement;
  }

  const decision = guard.authorize(request, nowSeconds);
  let differential: PlaygroundResult["differential"] = null;
  if (settlement) {
    const preview: PaymentTerms = {
      recipient: request.recipient,
      amount: request.amount,
      asset: request.asset,
      network: request.network,
      resource: request.resource,
    };
    const result = guard.verifySettlement(
      preview,
      settlement,
      { agentId: request.agentId, nonce: request.nonce },
      nowSeconds,
    );
    differential = {
      matches: result.matches,
      mismatches: result.mismatches.map((m) => ({ field: m.field, message: m.message })),
      notes: result.notes,
    };
  }
  const verification = guard.verifyAuditLog();
  return {
    allowed: decision.allowed,
    verdict: decision.allowed ? "ALLOW" : "BLOCK",
    violations: decision.violations.map((v) => ({ code: v.code, message: v.message })),
    amountMinor: decision.amountMinor?.toString() ?? null,
    differential,
    audit: { entries: guard.auditLog.length, valid: verification.valid, head: guard.auditHead() },
  };
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  res.writeHead(status, { "content-type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(payload));
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > MAX_BODY_BYTES) throw new Error("request body too large (64KB max)");
    chunks.push(chunk as Buffer);
  }
  return Buffer.concat(chunks).toString("utf8");
}

/** Dashboard + playground API server. Caller listens on 127.0.0.1. */
export function createDashboardServer(data: DashboardData): Server {
  const html = renderDashboardHtml(data, { playground: true });
  return createServer((req, res) => {
    void (async () => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      try {
        if (req.method === "GET" && url.pathname === "/") {
          res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
          res.end(html);
        } else if (req.method === "GET" && url.pathname === "/api/presets") {
          sendJson(res, 200, { presets: playgroundPresets(Math.floor(Date.now() / 1000)) });
        } else if (req.method === "GET" && url.pathname === "/api/policy") {
          sendJson(res, 200, { policy: demoPolicy() });
        } else if (req.method === "POST" && url.pathname === "/api/evaluate") {
          let body: unknown;
          try {
            body = JSON.parse(await readBody(req));
          } catch (err) {
            sendJson(res, 400, { error: `invalid JSON body: ${(err as Error).message}` });
            return;
          }
          try {
            sendJson(res, 200, evaluatePlayground(body));
          } catch (err) {
            sendJson(res, 400, { error: (err as Error).message });
          }
        } else {
          sendJson(res, 404, { error: "not found" });
        }
      } catch (err) {
        sendJson(res, 500, { error: (err as Error).message });
      }
    })();
  });
}
