import crypto from "crypto";
import dns from "dns";
import net from "net";
import { fetch as undiciFetch, Agent } from "undici";
import express from "express";
import Database from "better-sqlite3";
import * as cheerio from "cheerio";
import TurndownService from "turndown";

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

const SIGNING_SECRET = process.env.ZEROCLICK_SIGNING_SECRET || "dev_secret";

db.exec(`
  CREATE TABLE IF NOT EXISTS accounts (
    access_id TEXT PRIMARY KEY,
    state_version INTEGER NOT NULL DEFAULT 0,
    lifecycle TEXT NOT NULL DEFAULT 'active',
    period_end TEXT,
    credits_granted INTEGER NOT NULL DEFAULT 0,
    credits_reversed INTEGER NOT NULL DEFAULT 0,
    credits_balance INTEGER NOT NULL DEFAULT 0,
    plan_id TEXT,
    buyer_email TEXT
  );

  CREATE TABLE IF NOT EXISTS api_keys (
    key_hash TEXT PRIMARY KEY,
    access_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (access_id) REFERENCES accounts(access_id)
  );
`);

app.get("/health", (_req, res) => {
  try {
    db.prepare("SELECT 1").get();
    return res.status(200).json({ status: "ok" });
  } catch {
    return res.status(503).json({ status: "unavailable" });
  }
});

app.use(
  express.json({
    verify: (req, _res, buf) => {
      req.rawBody = buf;
    },
  })
);

function hashKey(rawKey) {
  return crypto.createHash("sha256").update(rawKey).digest("hex");
}

function verifyZeroClickSignature(req) {
  const sigHeader = req.get("x-zeroclick-signature") || "";
  if (!req.rawBody || !sigHeader) return false;

  const expected = crypto
    .createHmac("sha256", SIGNING_SECRET)
    .update(req.rawBody)
    .digest("hex");

  try {
    return crypto.timingSafeEqual(
      Buffer.from(sigHeader),
      Buffer.from(expected)
    );
  } catch {
    return false;
  }
}

function isServiceable(account) {
  if (!account || account.lifecycle !== "active") return false;
  if (account.period_end && new Date(account.period_end) < new Date()) {
    return false;
  }
  return account.credits_balance > 0;
}

app.post("/zeroclick/access", (req, res) => {
  if (!verifyZeroClickSignature(req)) {
    return res.status(401).json({ error: "Invalid signature" });
  }

  const {
    accessId,
    stateVersion,
    lifecycle = "active",
    periodEnd = null,
    planId = null,
    buyerEmail = null,
    creditsGranted = 0,
    creditsReversed = 0,
  } = req.body;

  if (!accessId || typeof stateVersion !== "number") {
    return res.status(400).json({ error: "Missing accessId or stateVersion" });
  }

  try {
    const applyState = db.transaction(() => {
      const existing = db
        .prepare("SELECT * FROM accounts WHERE access_id = ?")
        .get(accessId);

      if (existing && stateVersion <= existing.state_version) {
        return existing;
      }

      const prevGranted = existing ? existing.credits_granted : 0;
      const prevReversed = existing ? existing.credits_reversed : 0;
      const delta = (creditsGranted - prevGranted) - (creditsReversed - prevReversed);
      const newBalance = Math.max(0, (existing ? existing.credits_balance : 0) + delta);

      db.prepare(`
        INSERT INTO accounts (
          access_id, state_version, lifecycle, period_end,
          credits_granted, credits_reversed, credits_balance, plan_id, buyer_email
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(access_id) DO UPDATE SET
          state_version = excluded.state_version,
          lifecycle = excluded.lifecycle,
          period_end = excluded.period_end,
          credits_granted = excluded.credits_granted,
          credits_reversed = excluded.credits_reversed,
          credits_balance = excluded.credits_balance,
          plan_id = excluded.plan_id,
          buyer_email = COALESCE(excluded.buyer_email, accounts.buyer_email)
      `).run(
        accessId,
        stateVersion,
        lifecycle,
        periodEnd,
        creditsGranted,
        creditsReversed,
        newBalance,
        planId,
        buyerEmail
      );

      return db.prepare("SELECT * FROM accounts WHERE access_id = ?").get(accessId);
    });

    const updated = applyState();
    return res.status(200).json({
      accessId: updated.access_id,
      lifecycle: updated.lifecycle,
      creditsBalance: updated.credits_balance,
    });
  } catch (err) {
    console.error("DB error:", err);
    return res.status(503).json({ error: "Temporary storage error" });
  }
});

app.post("/zeroclick/access/:accessId/keys", (req, res) => {
  if (!verifyZeroClickSignature(req)) {
    return res.status(401).json({ error: "Invalid signature" });
  }

  const { accessId } = req.params;
  const account = db
    .prepare("SELECT * FROM accounts WHERE access_id = ?")
    .get(accessId);

  if (!account) {
    return res.status(404).json({ error: "Account not found" });
  }

  const plaintextKey = `sk_live_${crypto.randomBytes(24).toString("hex")}`;
  const keyHash = hashKey(plaintextKey);

  db.prepare(
    "INSERT INTO api_keys (key_hash, access_id, created_at) VALUES (?, ?, ?)"
  ).run(keyHash, accessId, new Date().toISOString());

  return res.status(200).json({
    apiKey: plaintextKey,
    prefix: plaintextKey.slice(0, 14),
  });
});

app.post("/v1/scrape", async (req, res) => {
  const authHeader = req.get("authorization") || "";
  const token = authHeader.replace(/^Bearer\s+/i, "").trim();

  if (!token) {
    return res.status(401).json({ error: "Missing Bearer API key" });
  }

  const keyRecord = db
    .prepare("SELECT access_id FROM api_keys WHERE key_hash = ?")
    .get(hashKey(token));

  if (!keyRecord) {
    return res.status(401).json({ error: "Invalid API key" });
  }

  const account = db
    .prepare("SELECT * FROM accounts WHERE access_id = ?")
    .get(keyRecord.access_id);

  if (!isServiceable(account)) {
    return res.status(403).json({ error: "Account inactive, expired, or out of credits" });
  }

  const { url } = req.body;
  if (!url || !/^https?:\/\//i.test(url)) {
    return res.status(400).json({ error: "Provide a valid http/https url" });
  }

  try {
    const response = await safeFetch(url, {
      headers: { "User-Agent": "Mozilla/5.0 (compatible; MarkdownScraper/1.0)" },
      signal: AbortSignal.timeout(10000),
    });

    if (!response.ok) {
      return res.status(502).json({ error: `Target returned ${response.status}` });
    }

    const html = await response.text();
    const $ = cheerio.load(html);

    $("script, style, nav, footer, iframe, noscript, svg").remove();
    const title = $("title").text().trim();
    const cleanHtml = $("main").html() || $("article").html() || $("body").html() || "";
    const markdown = turndown.turndown(cleanHtml).trim();

    db.prepare(
      "UPDATE accounts SET credits_balance = credits_balance - 1 WHERE access_id = ? AND credits_balance > 0"
    ).run(account.access_id);

    return res.json({
      url,
      title,
      markdown,
      creditsRemaining: account.credits_balance - 1,
    });
  } catch (err) {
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
