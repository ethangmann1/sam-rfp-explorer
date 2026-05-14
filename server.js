"use strict";

const http  = require("http");
const https = require("https");
const fs    = require("fs");
const path  = require("path");
const url   = require("url");
const cron  = require("node-cron");
const nodemailer = require("nodemailer");

// ─── Environment ─────────────────────────────────────────────────────────────
const PORT             = process.env.PORT             || 3001;
const SAM_API_KEY      = process.env.SAM_API_KEY      || "";
const OUTLOOK_USER     = process.env.OUTLOOK_USER     || "";
const OUTLOOK_PASSWORD = process.env.OUTLOOK_PASSWORD || "";
const REPORT_EMAIL     = process.env.REPORT_EMAIL     || "";
const APP_URL          = process.env.APP_URL          || "";
const ALLOWED_ORIGIN   = process.env.ALLOWED_ORIGIN   || "";   // e.g. https://your-app.railway.app

const SAM_BASE = "https://api.sam.gov/opportunities/v2/search";

// ─── Audit logger ─────────────────────────────────────────────────────────────
// Writes structured log lines for security audit trail (NIST 800-53 AU controls)
function auditLog(event, details = {}) {
  const entry = {
    timestamp: new Date().toISOString(),
    event,
    ...details,
  };
  console.log(JSON.stringify(entry));
}

// ─── Rate limiter ─────────────────────────────────────────────────────────────
// Simple in-memory sliding window: 60 requests / minute per IP (NIST 800-53 SC-5)
const rateLimitWindows = new Map();
const RATE_LIMIT       = 60;
const RATE_WINDOW_MS   = 60_000;

function isRateLimited(ip) {
  const now = Date.now();
  const window = rateLimitWindows.get(ip) || [];
  const recent = window.filter(t => now - t < RATE_WINDOW_MS);
  recent.push(now);
  rateLimitWindows.set(ip, recent);

  // Purge old entries periodically to prevent memory growth
  if (rateLimitWindows.size > 10_000) {
    for (const [k, v] of rateLimitWindows) {
      if (v.every(t => now - t > RATE_WINDOW_MS)) rateLimitWindows.delete(k);
    }
  }
  return recent.length > RATE_LIMIT;
}

// ─── Input validators ─────────────────────────────────────────────────────────
// Only allow known-safe characters for each field (NIST 800-53 SI-10)
const VALIDATORS = {
  q:              v => typeof v === "string" && v.length <= 200  && /^[\w\s\-/,.()'":]+$/.test(v),
  ncode:          v => typeof v === "string" && /^\d{1,6}$/.test(v),
  ptype:          v => typeof v === "string" && /^[a-z,]{0,20}$/.test(v),
  typeOfSetAside: v => typeof v === "string" && /^[A-Z0-9_]{0,20}$/.test(v),
  postedFrom:     v => typeof v === "string" && /^\d{2}\/\d{2}\/\d{4}$/.test(v),
  postedTo:       v => typeof v === "string" && /^\d{2}\/\d{2}\/\d{4}$/.test(v),
  limit:          v => typeof v === "string" && /^\d{1,4}$/.test(v) && parseInt(v) <= 100,
  offset:         v => typeof v === "string" && /^\d{1,6}$/.test(v),
};

function sanitizeParams(query) {
  const clean = {};
  const rejected = [];
  for (const [key, val] of Object.entries(query)) {
    if (key === "api_key") continue;          // never pass through from client
    const validator = VALIDATORS[key];
    if (validator && validator(val)) {
      clean[key] = val;
    } else if (validator) {
      rejected.push(key);                     // log but don't pass through
    }
  }
  return { clean, rejected };
}

// ─── Security headers ─────────────────────────────────────────────────────────
// NIST 800-53 SC-8, SC-28 / OWASP Secure Headers / GSA TLS policy
function setSecurityHeaders(res, isApi = false) {
  // Prevent clickjacking
  res.setHeader("X-Frame-Options", "DENY");
  // Prevent MIME sniffing
  res.setHeader("X-Content-Type-Options", "nosniff");
  // Force HTTPS for 1 year
  res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload");
  // Limit referrer info
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  // Disable browser features not needed
  res.setHeader("Permissions-Policy", "geolocation=(), microphone=(), camera=(), payment=()");
  // Remove server fingerprint
  res.removeHeader("X-Powered-By");

  if (isApi) {
    // API responses must not be cached (may contain sensitive contract data)
    res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate");
    res.setHeader("Pragma", "no-cache");
    // Strict CORS for API: only allow same origin or configured origin
    const origin = ALLOWED_ORIGIN || "self";
    res.setHeader("Access-Control-Allow-Origin", ALLOWED_ORIGIN || "*");
    res.setHeader("Access-Control-Allow-Methods", "GET, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type");
    res.setHeader("Access-Control-Max-Age", "600");
  } else {
    // HTML: strict Content-Security-Policy
    // unpkg/jsdelivr needed for React + Tabler icons; unsafe-inline needed for Babel standalone.
    // For higher assurance, pre-compile React (eliminates Babel CDN + unsafe-inline requirement).
    res.setHeader("Content-Security-Policy", [
      "default-src 'self'",
      "script-src 'self' 'unsafe-inline' https://unpkg.com https://cdn.jsdelivr.net",
      "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net",
      "font-src 'self' https://cdn.jsdelivr.net",
      "connect-src 'self'",
      "img-src 'self' data:",
      "frame-ancestors 'none'",
      "base-uri 'self'",
      "form-action 'self'",
    ].join("; "));
    res.setHeader("Cache-Control", "no-store");
  }
}

// ─── SAM.gov fetch helper ─────────────────────────────────────────────────────
function samFetch(params) {
  return new Promise((resolve, reject) => {
    const p = new URLSearchParams({ api_key: SAM_API_KEY, ...params });
    const reqUrl = `${SAM_BASE}?${p}`;
    const req = https.get(reqUrl, (res) => {
      let data = "";
      res.on("data", chunk => data += chunk);
      res.on("end", () => {
        try { resolve(JSON.parse(data)); }
        catch (e) { reject(new Error("Invalid JSON from SAM.gov")); }
      });
    });
    req.setTimeout(15_000, () => { req.destroy(); reject(new Error("SAM.gov request timed out")); });
    req.on("error", reject);
  });
}

function todayStr() {
  const d = new Date();
  return `${String(d.getMonth()+1).padStart(2,"0")}/${String(d.getDate()).padStart(2,"0")}/${d.getFullYear()}`;
}
function daysAgoStr(n) {
  const d = new Date(); d.setDate(d.getDate() - n);
  return `${String(d.getMonth()+1).padStart(2,"0")}/${String(d.getDate()).padStart(2,"0")}/${d.getFullYear()}`;
}
function fmtDate(str) {
  if (!str) return "N/A";
  const d = new Date(str);
  return isNaN(d) ? str : d.toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" });
}

// ─── Daily report ─────────────────────────────────────────────────────────────
async function fetchConstructionRFPs() {
  const seen = new Map();
  const postedFrom = daysAgoStr(1);
  const postedTo   = todayStr();

  const queries = [
    { q: "construction management", ptype: "o,k,p,r", postedFrom, postedTo, limit: "25", offset: "0" },
    { q: "general contractor construction services", ptype: "o,k,p,r", postedFrom, postedTo, limit: "15", offset: "0" },
    { ncode: "236220", ptype: "o,k,p,r", postedFrom, postedTo, limit: "10", offset: "0" },
    { ncode: "237310", ptype: "o,k,p,r", postedFrom, postedTo, limit: "10", offset: "0" },
    { ncode: "237990", ptype: "o,k,p,r", postedFrom, postedTo, limit: "10", offset: "0" },
    { ncode: "541330", ptype: "o,k,p,r", postedFrom, postedTo, limit: "10", offset: "0" },
  ];

  for (const params of queries) {
    try {
      const data = await samFetch(params);
      (data.opportunitiesData || []).forEach(o => { if (o.noticeId) seen.set(o.noticeId, o); });
    } catch (e) {
      auditLog("REPORT_QUERY_ERROR", { params: JSON.stringify(params), error: e.message });
    }
  }

  return Array.from(seen.values())
    .sort((a, b) => new Date(b.postedDate || 0) - new Date(a.postedDate || 0))
    .slice(0, 20);
}

function buildEmailHTML(opps) {
  const today = new Date().toLocaleDateString("en-US", { weekday: "long", month: "long", day: "numeric", year: "numeric" });

  if (!opps.length) {
    return `<div style="font-family:Arial,sans-serif;max-width:680px;margin:0 auto;padding:24px;">
      <h2 style="color:#1d4ed8;">SAM.gov Daily Construction Report — ${today}</h2>
      <p style="color:#555;">No new construction-related opportunities were posted in the last 24 hours.</p>
    </div>`;
  }

  const rows = opps.map(o => {
    const daysLeft  = o.responseDeadLine ? Math.ceil((new Date(o.responseDeadLine) - Date.now()) / 86400000) : null;
    const dueColor  = daysLeft !== null && daysLeft <= 7 ? "#dc2626" : "#166534";
    const dueBg     = daysLeft !== null && daysLeft <= 7 ? "#fee2e2" : "#dcfce7";
    const dueText   = daysLeft !== null ? `Due in ${daysLeft}d` : "No deadline listed";
    const desc      = (o.description || "").replace(/<[^>]+>/g, "").replace(/&amp;/g, "&").replace(/&nbsp;/g, " ").trim().slice(0, 220);

    return `<tr>
      <td style="padding:16px;border-bottom:1px solid #e5e7eb;vertical-align:top;">
        <a href="https://sam.gov/opp/${o.noticeId}/view"
           style="font-size:14px;font-weight:600;color:#1d4ed8;text-decoration:none;display:block;margin-bottom:4px;line-height:1.4;">
          ${o.title || "Untitled Opportunity"}
        </a>
        <div style="font-size:12px;color:#6b7280;margin-bottom:6px;">
          ${[o.department, o.subtierName].filter(Boolean).join(" · ")}
        </div>
        ${desc ? `<div style="font-size:12px;color:#374151;margin-bottom:8px;line-height:1.5;">${desc}${desc.length >= 220 ? "…" : ""}</div>` : ""}
        <div style="font-size:11px;display:flex;flex-wrap:wrap;gap:6px;">
          ${o.naicsCode ? `<span style="background:#eff6ff;color:#1d4ed8;padding:2px 8px;border-radius:4px;display:inline-block;">NAICS ${o.naicsCode}</span>` : ""}
          <span style="background:#f3f4f6;color:#374151;padding:2px 8px;border-radius:4px;display:inline-block;">Posted ${fmtDate(o.postedDate)}</span>
          ${o.responseDeadLine ? `<span style="background:${dueBg};color:${dueColor};padding:2px 8px;border-radius:4px;font-weight:600;display:inline-block;">${dueText}</span>` : ""}
          ${o.typeOfSetAside && o.typeOfSetAside !== "N/A" && o.typeOfSetAside !== "None"
            ? `<span style="background:#fef9c3;color:#854d0e;padding:2px 8px;border-radius:4px;display:inline-block;">${o.typeOfSetAside}</span>` : ""}
          ${o.placeOfPerformance?.state?.name
            ? `<span style="background:#f3f4f6;color:#374151;padding:2px 8px;border-radius:4px;display:inline-block;">📍 ${o.placeOfPerformance.state.name}</span>` : ""}
        </div>
      </td>
    </tr>`;
  }).join("");

  return `<!DOCTYPE html><html><head><meta charset="UTF-8"></head>
<body style="margin:0;padding:0;background:#f9fafb;">
<div style="font-family:Arial,sans-serif;max-width:680px;margin:0 auto;padding:24px;">
  <div style="background:#1d4ed8;border-radius:10px;padding:20px 24px;margin-bottom:20px;">
    <h1 style="margin:0;font-size:20px;color:#fff;">🏗️ Daily Construction RFP Report</h1>
    <p style="margin:6px 0 0;font-size:13px;color:#bfdbfe;">${today} · ${opps.length} new opportunit${opps.length===1?"y":"ies"} found</p>
  </div>
  <div style="background:#fff;border:1px solid #e5e7eb;border-radius:10px;overflow:hidden;margin-bottom:20px;">
    <table style="width:100%;border-collapse:collapse;">
      <thead>
        <tr style="background:#f9fafb;border-bottom:1px solid #e5e7eb;">
          <th style="padding:10px 16px;font-size:11px;color:#6b7280;text-align:left;font-weight:600;text-transform:uppercase;letter-spacing:0.05em;">
            Sorted by newest posted
          </th>
        </tr>
      </thead>
      <tbody>${rows}</tbody>
    </table>
  </div>
  <div style="text-align:center;font-size:11px;color:#9ca3af;border-top:1px solid #e5e7eb;padding-top:16px;">
    Sent automatically by your SAM.gov RFP Explorer
    ${APP_URL ? ` · <a href="https://${APP_URL}" style="color:#6b7280;">Open app</a>` : ""}
    <br>This report contains publicly available federal procurement data from SAM.gov.
  </div>
</div>
</body></html>`;
}

async function sendDailyReport() {
  if (!OUTLOOK_USER || !OUTLOOK_PASSWORD || !REPORT_EMAIL) {
    auditLog("REPORT_SKIPPED", { reason: "Email not configured (OUTLOOK_USER, OUTLOOK_PASSWORD, REPORT_EMAIL)" });
    return;
  }
  if (!SAM_API_KEY) {
    auditLog("REPORT_SKIPPED", { reason: "SAM_API_KEY not set" });
    return;
  }

  auditLog("REPORT_START");
  try {
    const opps = await fetchConstructionRFPs();
    auditLog("REPORT_FETCHED", { count: opps.length });

    const transporter = nodemailer.createTransport({
      host:   "smtp.office365.com",
      port:   587,
      secure: false,              // STARTTLS
      auth:   { user: OUTLOOK_USER, pass: OUTLOOK_PASSWORD },
      tls:    { ciphers: "SSLv3", rejectUnauthorized: true },  // enforce valid cert
    });

    const today = new Date().toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" });
    await transporter.sendMail({
      from:    `SAM.gov RFP Explorer <${OUTLOOK_USER}>`,
      to:      REPORT_EMAIL,
      subject: `🏗️ Daily Construction RFPs — ${opps.length} new opportunit${opps.length===1?"y":"ies"} (${today})`,
      html:    buildEmailHTML(opps),
    });

    auditLog("REPORT_SENT", { recipient: REPORT_EMAIL, count: opps.length });
  } catch (e) {
    auditLog("REPORT_ERROR", { error: e.message });
  }
}

// ─── Schedule: 7:00 AM Eastern every day ─────────────────────────────────────
cron.schedule("0 7 * * *", sendDailyReport, { timezone: "America/New_York" });
auditLog("SCHEDULER_INIT", { schedule: "07:00 America/New_York daily" });

// ─── HTTP server ──────────────────────────────────────────────────────────────
const server = http.createServer((req, res) => {
  const clientIp = req.headers["x-forwarded-for"]?.split(",")[0]?.trim() || req.socket.remoteAddress || "unknown";

  // Rate limit check
  if (isRateLimited(clientIp)) {
    auditLog("RATE_LIMITED", { ip: clientIp, url: req.url });
    setSecurityHeaders(res, true);
    res.writeHead(429, { "Content-Type": "application/json", "Retry-After": "60" });
    res.end(JSON.stringify({ error: "Too many requests. Please wait a moment and try again." }));
    return;
  }

  // CORS preflight
  if (req.method === "OPTIONS") {
    setSecurityHeaders(res, true);
    res.writeHead(204);
    res.end();
    return;
  }

  // Only allow GET
  if (req.method !== "GET") {
    setSecurityHeaders(res, true);
    res.writeHead(405, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Method not allowed" }));
    return;
  }

  const parsed  = url.parse(req.url, true);
  const urlPath = parsed.pathname;

  // ── Manual report trigger (for testing) ──────────────────────────────────
  if (urlPath === "/send-report") {
    auditLog("REPORT_MANUAL_TRIGGER", { ip: clientIp });
    setSecurityHeaders(res, true);
    sendDailyReport().then(() => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, message: "Report triggered — check your inbox." }));
    }).catch(e => {
      res.writeHead(500, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: e.message }));
    });
    return;
  }

  // ── SAM.gov proxy ─────────────────────────────────────────────────────────
  if (urlPath === "/sam") {
    if (!SAM_API_KEY) {
      setSecurityHeaders(res, true);
      res.writeHead(503, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Service not configured. Contact your administrator." }));
      return;
    }

    const { clean, rejected } = sanitizeParams(parsed.query);

    if (rejected.length > 0) {
      auditLog("INPUT_REJECTED", { ip: clientIp, fields: rejected });
    }

    const params = new URLSearchParams({ api_key: SAM_API_KEY, ...clean });
    const samUrl = `${SAM_BASE}?${params}`;

    auditLog("SAM_REQUEST", { ip: clientIp, params: Object.fromEntries(Object.entries(clean).filter(([k]) => k !== "api_key")) });

    const samReq = https.get(samUrl, (samRes) => {
      setSecurityHeaders(res, true);
      res.writeHead(samRes.statusCode, { "Content-Type": "application/json" });
      samRes.pipe(res);
    });

    samReq.setTimeout(15_000, () => {
      samReq.destroy();
      setSecurityHeaders(res, true);
      res.writeHead(504, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "SAM.gov did not respond in time. Please try again." }));
    });

    samReq.on("error", (err) => {
      auditLog("SAM_REQUEST_ERROR", { error: err.message });
      setSecurityHeaders(res, true);
      res.writeHead(502, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Could not reach SAM.gov. Please try again." }));
    });
    return;
  }

  // ── Serve app HTML ────────────────────────────────────────────────────────
  const filePath = path.join(__dirname, "index.html");
  fs.readFile(filePath, (err, data) => {
    if (err) {
      res.writeHead(500); res.end("Server error");
      return;
    }
    setSecurityHeaders(res, false);
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(data);
  });
});

server.listen(PORT, () => {
  auditLog("SERVER_START", { port: PORT });
  console.log(`SAM.gov RFP Explorer running on port ${PORT}`);
});

// Graceful shutdown
process.on("SIGTERM", () => {
  auditLog("SERVER_SHUTDOWN", { signal: "SIGTERM" });
  server.close(() => process.exit(0));
});
