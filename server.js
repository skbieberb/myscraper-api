import crypto from "crypto";
import dns from "dns";
import net from "net";
import { fetch as undiciFetch, Agent } from "undici";
import express from "express";
import Database from "better-sqlite3";
import * as cheerio from "cheerio";
import TurndownService from "turndown";
import {
  handleAccessRequest,
  deriveCreditDelta,
  shouldApply,
  isServiceable,
  formatMoneyUsd,
} from "@zeroclickai/sellers/stateful";

const app = express();
const db = new Database(process.env.DB_PATH || "/data/accounts.db");
const turndown = new TurndownService({ headingStyle: "atx" });

const blocked = new net.BlockList();
[
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4],
].forEach(([net_, bits]) => blocked.addSubnet(net_, bits, "ipv4"));
[
  ["::", 128],
  ["::1", 128],
  ["fc00::", 7],
  ["fe80::", 10],
  ["ff00::", 8],
].forEach(([net_, bits]) => blocked.addSubnet(net_, bits, "ipv6"));

function isBlockedAddress(addr) {
  const mapped = addr.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  if (mapped) addr = mapped[1];
  const family = net.isIP(addr);
  if (!family) return true;
  return blocked.check(addr, family === 4 ? "ipv4" : "ipv6");
}

// Checks every address at connect time (covers redirects and DNS rebinding).
const safeAgent = new Agent({
  connect: {
    lookup(hostname, options, cb) {
      dns.lookup(hostname, { ...options, all: true }, (err, addrs) => {
        if (err) return cb(err);
        if (addrs.some((a) => isBlockedAddress(a.address))) {
          return cb(new Error("Target address is not allowed"));
        }
        if (options && options.all) return cb(null, addrs);
        cb(null, addrs[0].address, addrs[0].family);
      });
    },
  },
});

async function safeFetch(url, init) {
  let current = url;
  for (let i = 0; i < 5; i++) {
    const u = new URL(current);
    if (u.protocol !== "http:" && u.protocol !== "https:") {
      throw new Error("Target address is not allowed");
    }
    const host = u.hostname.replace(/^\[|\]$/g, "");
    if (net.isIP(host) && isBlockedAddress(host)) {
      throw new Error("Target address is not allowed");
    }
    const resp = await undiciFetch(current, {
      ...init,
      dispatcher: safeAgent,
      redirect: "manual",
    });
    if (resp.status >= 300 && resp.status < 400 && resp.headers.get("location")) {
      current = new URL(resp.headers.get("location"), current).toString();
      continue;
    }
    return resp;
  }
  throw new Error("Too many redirects");
}

const SIGNING_SECRET = process.env.ZEROCLICK_SIGNING_SECRET;
const SIGNING_SECRET_KID = process.env.ZEROCLICK_SIGNING_SECRET_KID;

const SCRAPE_PRICE_USD = process.env.SCRAPE_PRICE_USD || "0.01";
const priceMatch = SCRAPE_PRICE_USD.match(/^(\d+)(?:\.(\d{1,6}))?$/);
const PRICE_MICROS = priceMatch
  ? Number(priceMatch[1]) * 1e6 + Number((priceMatch[2] || "").padEnd(6, "0"))
  : 0;
if (!(PRICE_MICROS > 0)) {
  throw new Error("SCRAPE_PRICE_USD must be a positive amount, like 0.01");
}

// Money is stored as integer millionths of a dollar. has_credit = 0 means the
// plan has no credit component (flat subscription), so scrapes are not metered.
db.exec(`
  CREATE TABLE IF NOT EXISTS zc_accounts (
    access_id TEXT PRIMARY KEY,
    state_version INTEGER NOT NULL,
    status TEXT NOT NULL,
    period_end TEXT,
    has_credit INTEGER NOT NULL,
    granted_micros INTEGER,
    reversed_micros INTEGER,
    balance_micros INTEGER NOT NULL,
    plan_slug TEXT,
    buyer_email TEXT
  );

  CREATE TABLE IF NOT EXISTS zc_api_keys (
    key_hash TEXT PRIMARY KEY,
    access_id TEXT NOT NULL REFERENCES zc_accounts(access_id),
    created_at TEXT NOT NULL
  );
`);

const getAccount = db.prepare("SELECT * FROM zc_accounts WHERE access_id = ?");

app.get("/health", (_req, res) => {
  try {
    db.prepare("SELECT 1").get();
    return res.status(200).json({ status: "ok" });
  } catch {
    return res.status(503).json({ status: "unavailable" });
  }
});

function hashKey(rawKey) {
  return crypto.createHash("sha256").update(rawKey).digest("hex");
}

function serviceable(account) {
  return (
    !!account &&
    isServiceable({ status: account.status, period: { end: account.period_end } })
  );
}

const applyWrite = db.transaction(({ accessId, entitlement, buyerEmail }) => {
  const existing = getAccount.get(accessId);
  if (!shouldApply(existing?.state_version, entitlement.stateVersion)) return;

  const delta = deriveCreditDelta(
    existing
      ? {
          stateVersion: existing.state_version,
          lifetimeCreditGrantedUsdMicros: existing.granted_micros,
          lifetimeCreditReversedUsdMicros: existing.reversed_micros,
        }
      : null,
    entitlement
  );
  let balance = existing ? existing.balance_micros : 0;
  if (delta.outcome === "credit") balance += delta.deltaUsdMicros;
  if (delta.outcome === "debit") balance = Math.max(0, balance - delta.deltaUsdMicros);

  db.prepare(`
    INSERT INTO zc_accounts (
      access_id, state_version, status, period_end, has_credit,
      granted_micros, reversed_micros, balance_micros, plan_slug, buyer_email
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(access_id) DO UPDATE SET
      state_version = excluded.state_version,
      status = excluded.status,
      period_end = excluded.period_end,
      has_credit = excluded.has_credit,
      granted_micros = excluded.granted_micros,
      reversed_micros = excluded.reversed_micros,
      balance_micros = excluded.balance_micros,
      plan_slug = excluded.plan_slug,
      buyer_email = COALESCE(excluded.buyer_email, zc_accounts.buyer_email)
  `).run(
    accessId,
    entitlement.stateVersion,
    entitlement.status,
    entitlement.period.end,
    entitlement.lifetimeCreditGrantedUsdMicros === null ? 0 : 1,
    delta.next.lifetimeCreditGrantedUsdMicros,
    delta.next.lifetimeCreditReversedUsdMicros ?? null,
    balance,
    entitlement.plan.slug,
    buyerEmail
  );

  if (entitlement.status === "closed") {
    db.prepare("DELETE FROM zc_api_keys WHERE access_id = ?").run(accessId);
  }
});

const accessHandlers = {
  onWrite(input) {
    applyWrite(input);
    return { lifecycle: "active" };
  },
  onMint({ accessId }) {
    if (!getAccount.get(accessId)) return { unknown: true };
    const apiKey = `sk_live_${crypto.randomBytes(32).toString("hex")}`;
    db.prepare(
      "INSERT INTO zc_api_keys (key_hash, access_id, created_at) VALUES (?, ?, ?)"
    ).run(hashKey(apiKey), accessId, new Date().toISOString());
    return { apiKey };
  },
};

// ZeroClick's account and key calls. The signature covers the raw bytes, so
// these routes must not go through a JSON body parser first.
app.post(
  ["/zeroclick/access", "/zeroclick/access/:accessId/keys"],
  express.raw({ type: () => true }),
  async (req, res, next) => {
    if (!SIGNING_SECRET || !SIGNING_SECRET_KID) {
      return res.status(503).json({ error: "Billing is not configured" });
    }
    try {
      const result = await handleAccessRequest(
        {
          method: req.method,
          pathAndQuery: req.originalUrl,
          rawBody: Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0),
          headers: req.headers,
        },
        accessHandlers,
        {
          basePath: "/zeroclick/access",
          remintPolicy: "additive",
          secrets: { [SIGNING_SECRET_KID]: SIGNING_SECRET },
          onHandlerError: (err, operation) =>
            console.error(`ZeroClick ${operation} failed:`, err),
        }
      );
      if (!result) return next();
      return res.status(result.status).set(result.headers || {}).json(result.body);
    } catch (err) {
      return next(err);
    }
  }
);

app.use(express.json());

app.post("/v1/scrape", async (req, res) => {
  const authHeader = req.get("authorization") || "";
  const token = authHeader.replace(/^Bearer\s+/i, "").trim();

  if (!token) {
    return res.status(401).json({ error: "Missing Bearer API key" });
  }

  const keyRecord = db
    .prepare("SELECT access_id FROM zc_api_keys WHERE key_hash = ?")
    .get(hashKey(token));

  if (!keyRecord) {
    return res.status(401).json({ error: "Invalid API key" });
  }

  const account = getAccount.get(keyRecord.access_id);

  if (!serviceable(account)) {
    return res.status(403).json({ error: "Account inactive or expired" });
  }

  const { url } = req.body || {};
  if (!url || !/^https?:\/\//i.test(url)) {
    return res.status(400).json({ error: "Provide a valid http/https url" });
  }

  const cost = account.has_credit ? PRICE_MICROS : 0;
  const charged = db
    .prepare(
      "UPDATE zc_accounts SET balance_micros = balance_micros - ? WHERE access_id = ? AND balance_micros >= ?"
    )
    .run(cost, account.access_id, cost);
  if (!charged.changes) {
    return res.status(402).json({ error: "Out of credits" });
  }
  const refund = () =>
    db
      .prepare("UPDATE zc_accounts SET balance_micros = balance_micros + ? WHERE access_id = ?")
      .run(cost, account.access_id);

  try {
    const response = await safeFetch(url, {
      headers: { "User-Agent": "Mozilla/5.0 (compatible; MarkdownScraper/1.0)" },
      signal: AbortSignal.timeout(10000),
    });

    if (!response.ok) {
      refund();
      return res.status(502).json({ error: `Target returned ${response.status}` });
    }

    const html = await response.text();
    const $ = cheerio.load(html);

    $("script, style, nav, footer, iframe, noscript, svg").remove();
    const title = $("title").text().trim();
    const cleanHtml = $("main").html() || $("article").html() || $("body").html() || "";
    const markdown = turndown.turndown(cleanHtml).trim();

    return res.json({
      url,
      title,
      markdown,
      ...(cost && {
        creditsRemainingUsd: formatMoneyUsd(getAccount.get(account.access_id).balance_micros),
      }),
    });
  } catch (err) {
    refund();
    if (/not allowed/.test(err.message) || /not allowed/.test(String(err.cause && err.cause.message))) {
      return res.status(400).json({ error: "Target address is not allowed" });
    }
    return res.status(502).json({ error: "Failed to fetch URL", details: err.message });
  }
});

const PORT = process.env.PORT || 3000;
const server = app.listen(PORT, () =>
  console.log(`Scraper API running on http://localhost:${PORT}`)
);

function shutdown(signal) {
  console.log(`${signal} received, shutting down`);
  const force = setTimeout(() => process.exit(1), 10000);
  force.unref();
  server.close(() => {
    try {
      db.close();
    } catch (err) {
      console.error("Error closing database:", err);
    }
    process.exit(0);
  });
}

process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
