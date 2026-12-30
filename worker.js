/* =====================================================================
   CLOUDFLARE WORKER — PATREON OAUTH 2.0 GATE (WITH STATIC ASSETS)
   Place at: worker.js in the root of your postfun/library repo.

   Required Cloudflare Worker variables/secrets:
     - PATREON_CLIENT_ID     (from Patreon Clients & API Keys)
     - PATREON_CLIENT_SECRET (mark as Secret)
     - PATREON_CAMPAIGN_ID   (numeric ID of your Patreon campaign)
     - SESSION_SECRET        (any long random string, mark as Secret)

   Optional Cloudflare Worker variables:
     - PATREON_TIER_ID       (comma-separated tier IDs to require)
     - PATREON_MIN_CENTS     (minimum monthly cents, e.g. 500 for $5)
     - ADMIN_PATREON_IDS     (comma-separated Patreon user IDs, e.g. yours)
     - PATREON_URL           (link for "Join on Patreon" button)
   ===================================================================== */

const SESSION_COOKIE = "patreon_session";
const STATE_COOKIE = "patreon_state";
const SESSION_TTL_SEC = 60 * 60 * 24 * 7; // 7 days

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/**
 * Main Cloudflare Worker entry point.
 * Runs before static assets because run_worker_first is true in wrangler.jsonc.
 */
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    // 1. Clear auth cookies on logout
    if (path === "/auth/logout") {
      const headers = new Headers({ Location: "/" });
      headers.append("Set-Cookie", expireCookie(SESSION_COOKIE));
      headers.append("Set-Cookie", expireCookie(STATE_COOKIE));
      return new Response(null, { status: 302, headers });
    }

    // 2. Verify required environment variables before running auth flows
    const required = [
      "PATREON_CLIENT_ID",
      "PATREON_CLIENT_SECRET",
      "PATREON_CAMPAIGN_ID",
      "SESSION_SECRET",
    ];
    const missing = required.filter((k) => !env[k] || !String(env[k]).trim());
    if (missing.length > 0) {
      return htmlResponse(
        renderPage({
          title: "Setup Needed",
          heading: "CONFIG INCOMPLETE",
          body: `Add these variables in Cloudflare Worker → Settings → Variables and Secrets, then redeploy: ${missing.join(", ")}`,
        }),
        500
      );
    }

    // 3. OAuth routes
    if (path === "/auth/login") {
      return handleLogin(url, env);
    }

    if (path === "/auth/callback") {
      return handleCallback(request, url, env);
    }

    // 4. Verify session cookie before serving any static library files
    const cookies = parseCookies(request.headers.get("Cookie") || "");
    const session = await verifySession(cookies[SESSION_COOKIE], env.SESSION_SECRET);
    if (session) {
      if (!env.ASSETS || typeof env.ASSETS.fetch !== "function") {
        return htmlResponse(
          renderPage({
            title: "Setup Needed",
            heading: "ASSETS BINDING MISSING",
            body: 'Ensure wrangler.jsonc includes "binding": "ASSETS" inside the "assets" block, then redeploy.',
          }),
          500
        );
      }
      return env.ASSETS.fetch(request);
    }

    // 5. Return JSON 401 for non-HTML background requests (API/fetch calls)
    const accept = request.headers.get("Accept") || "";
    if (accept && !accept.includes("text/html") && !accept.includes("*/*")) {
      return new Response(JSON.stringify({ error: "Authentication required" }), {
        status: 401,
        headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
      });
    }

    // 6. Show e-ink Patreon login screen
    const patreonUrl = safeHttpUrl(env.PATREON_URL);
    return htmlResponse(
      renderPage({
        title: "Library — Sign In",
        heading: "PATRON LIBRARY",
        body: "Sign in with a free or paid Patreon membership to open the reading shelf.",
        ctaHref: "/auth/login",
        ctaText: "Log in with Patreon",
        secondaryHref: patreonUrl,
        secondaryText: patreonUrl ? "Join on Patreon" : "",
      }),
      401
    );
  },
};

/* ---------------------------------------------------------------------
   OAUTH STEP 1: Redirect visitor to Patreon consent screen
   --------------------------------------------------------------------- */
function handleLogin(url, env) {
  const state = randomHex(16);
  const redirectUri = `${url.origin}/auth/callback`;
  const authUrl = new URL("https://www.patreon.com/oauth2/authorize");
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("client_id", String(env.PATREON_CLIENT_ID).trim());
  authUrl.searchParams.set("redirect_uri", redirectUri);
  authUrl.searchParams.set("scope", "identity identity.memberships");
  authUrl.searchParams.set("state", state);

  // Encode spaces as %20 for strictest compatibility with Patreon
  const location = authUrl.toString().replace(/\+/g, "%20");
  const headers = new Headers({ Location: location });
  headers.append(
    "Set-Cookie",
    `${STATE_COOKIE}=${state}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600`
  );
  return new Response(null, { status: 302, headers });
}

/* ---------------------------------------------------------------------
   OAUTH STEP 2: Exchange code, verify active membership, issue cookie
   --------------------------------------------------------------------- */
async function handleCallback(request, url, env) {
  const clearState = expireCookie(STATE_COOKIE);
  const fail = (heading, body, status = 403, detail = "", showJoin = false) => {
    const patreonUrl = showJoin ? safeHttpUrl(env.PATREON_URL) : "";
    return htmlResponse(
      renderPage({
        title: "Library — Access Denied",
        heading,
        body,
        detail,
        ctaHref: "/auth/login",
        ctaText: "Try another account",
        secondaryHref: patreonUrl,
        secondaryText: patreonUrl ? "Join on Patreon" : "",
      }),
      status,
      [clearState]
    );
  };

  if (url.searchParams.get("error")) {
    return fail("SIGN-IN CANCELLED", "Patreon sign-in was cancelled. Tap below to try again.", 401);
  }

  const code = url.searchParams.get("code") || "";
  const state = url.searchParams.get("state") || "";
  const cookies = parseCookies(request.headers.get("Cookie") || "");
  const savedState = cookies[STATE_COOKIE] || "";

  // Constant-time CSRF state check
  if (!code || !state || !savedState || !timingSafeEqual(state, savedState)) {
    return fail("SESSION EXPIRED", "Your login request expired or could not be verified. Please try again.", 400);
  }

  // Exchange authorization code for Patreon access token
  let tokenData;
  try {
    const tokenRes = await fetch("https://www.patreon.com/api/oauth2/token", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
      },
      body: new URLSearchParams({
        code,
        grant_type: "authorization_code",
        client_id: String(env.PATREON_CLIENT_ID).trim(),
        client_secret: String(env.PATREON_CLIENT_SECRET).trim(),
        redirect_uri: `${url.origin}/auth/callback`,
      }).toString(),
    });

    if (!tokenRes.ok) {
      return fail(
        "AUTH ERROR",
        "Could not verify your login with Patreon. Check your Client ID, Client Secret, and Redirect URI.",
        502
      );
    }
    tokenData = await tokenRes.json();
  } catch {
    return fail("NETWORK ERROR", "Could not reach Patreon to finish sign-in. Please try again.", 502);
  }

  if (!tokenData || !tokenData.access_token) {
    return fail("AUTH ERROR", "Patreon did not return an access token. Please try again.", 502);
  }

  // Fetch user identity and memberships for this campaign
  const tierIds = parseCsvSet(env.PATREON_TIER_ID);
  const includes =
    tierIds.size > 0
      ? "memberships.campaign,memberships.currently_entitled_tiers"
      : "memberships.campaign";

  const identityUrl =
    `https://www.patreon.com/api/oauth2/v2/identity` +
    `?include=${includes}` +
    `&fields%5Bmember%5D=patron_status,currently_entitled_amount_cents`;

  let identity;
  try {
    const idRes = await fetch(identityUrl, {
      headers: {
        Authorization: `Bearer ${tokenData.access_token}`,
        Accept: "application/json",
      },
    });

    if (!idRes.ok) {
      return fail("AUTH ERROR", "Could not read your membership status from Patreon. Please try again.", 502);
    }
    identity = await idRes.json();
  } catch {
    return fail("NETWORK ERROR", "Could not reach Patreon to check membership. Please try again.", 502);
  }

  const userId = String(identity?.data?.id || "");
  const adminIds = parseCsvSet(env.ADMIN_PATREON_IDS);
  let allowed = Boolean(userId && adminIds.has(userId));

  // Allow any campaign member (free or paid) unless tier or minimum pledge rules are set
  if (!allowed) {
    const campaignId = String(env.PATREON_CAMPAIGN_ID).trim();
    const included = Array.isArray(identity?.included) ? identity.included : [];
    const member = included.find(
      (item) =>
        item &&
        item.type === "member" &&
        String(item.relationships?.campaign?.data?.id || "") === campaignId
    );

    if (member) {
      const minCents = Number(env.PATREON_MIN_CENTS || 0);
      const requiresPaid = tierIds.size > 0 || minCents > 0;

      if (!requiresPaid) {
        // Free members have patron_status: null; paid members have "active_patron"
        allowed = true;
      } else if (member.attributes?.patron_status === "active_patron") {
        allowed = true;

        if (tierIds.size > 0) {
          const entitled = member.relationships?.currently_entitled_tiers?.data || [];
          allowed = entitled.some((t) => tierIds.has(String(t.id)));
        }

        if (allowed && minCents > 0) {
          const cents = Number(member.attributes?.currently_entitled_amount_cents || 0);
          allowed = cents >= minCents;
        }
      }
    }
  }

  if (!allowed) {
    return fail(
      "MEMBERSHIP REQUIRED",
      "Your Patreon account is not a member of this campaign yet. Join for free or paid on Patreon to open the library.",
      403,
      userId ? `Patreon User ID: ${userId}` : "",
      true
    );
  }

  // Issue signed HttpOnly session cookie (7 days)
  const payload = { uid: userId, exp: Date.now() + SESSION_TTL_SEC * 1000 };
  const token = await signSession(payload, env.SESSION_SECRET);

  const headers = new Headers({ Location: "/" });
  headers.append("Set-Cookie", clearState);
  headers.append(
    "Set-Cookie",
    `${SESSION_COOKIE}=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${SESSION_TTL_SEC}`
  );
  return new Response(null, { status: 302, headers });
}

/* ---------------------------------------------------------------------
   CRYPTO & COOKIE HELPERS (Web Crypto API — zero dependencies)
   --------------------------------------------------------------------- */
async function importHmacKey(secret) {
  return crypto.subtle.importKey(
    "raw",
    encoder.encode(String(secret)),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

async function signSession(payload, secret) {
  const payloadB64 = toBase64Url(encoder.encode(JSON.stringify(payload)));
  const key = await importHmacKey(secret);
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(payloadB64));
  return `${payloadB64}.${toBase64Url(new Uint8Array(sig))}`;
}

async function verifySession(cookieVal, secret) {
  if (!cookieVal || typeof cookieVal !== "string") return null;
  const parts = cookieVal.split(".");
  if (parts.length !== 2) return null;
  const [payloadB64, sigB64] = parts;
  try {
    const key = await importHmacKey(secret);
    const sigBytes = fromBase64Url(sigB64);
    const ok = await crypto.subtle.verify("HMAC", key, sigBytes, encoder.encode(payloadB64));
    if (!ok) return null;
    const payload = JSON.parse(decoder.decode(fromBase64Url(payloadB64)));
    if (!payload || typeof payload.exp !== "number" || Date.now() >= payload.exp) return null;
    return payload;
  } catch {
    return null;
  }
}

function toBase64Url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(str) {
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function randomHex(byteLen) {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqual(a, b) {
  const ab = encoder.encode(String(a));
  const bb = encoder.encode(String(b));
  if (ab.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ab.length; i++) diff |= ab[i] ^ bb[i];
  return diff === 0;
}

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) out[k] = v;
  }
  return out;
}

function expireCookie(name) {
  return `${name}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0`;
}

function parseCsvSet(value) {
  return new Set(
    String(value || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
  );
}

function safeHttpUrl(raw) {
  const str = String(raw || "").trim();
  if (!str) return "";
  try {
    const u = new URL(str);
    return u.protocol === "https:" || u.protocol === "http:" ? u.toString() : "";
  } catch {
    return "";
  }
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function htmlResponse(html, status = 200, extraCookies = []) {
  const headers = new Headers({
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
  });
  for (const c of extraCookies) headers.append("Set-Cookie", c);
  return new Response(html, { status, headers });
}

/* ---------------------------------------------------------------------
   MATCHING E-INK LOGIN / ACCESS PAGE
   --------------------------------------------------------------------- */
function renderPage({ title, heading, body, ctaHref = "", ctaText = "", secondaryHref = "", secondaryText = "", detail = "" }) {
  const cta = ctaHref && ctaText
    ? `<a class="btn btn-primary" href="${escapeHtml(ctaHref)}">${escapeHtml(ctaText)}</a>`
    : "";
  const secondary = secondaryHref && secondaryText
    ? `<a class="btn" href="${escapeHtml(secondaryHref)}" target="_blank" rel="noopener">${escapeHtml(secondaryText)}</a>`
    : "";
  const detailEl = detail ? `<p class="detail">${escapeHtml(detail)}</p>` : "";

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${escapeHtml(title)}</title>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Syne+Mono&family=Workbench&display=swap" rel="stylesheet" />
  <script>
    try {
      var p = JSON.parse(localStorage.getItem("eink_prefs") || "{}");
      if (p.darkMode) document.documentElement.dataset.theme = "dark";
    } catch (e) {}
  </script>
  <style>
    :root { --paper:#f2f1eb; --paper-edge:#dcdad0; --ink:#1a1a18; --muted:#5b5a53; --rule:#2c2c28; }
    html[data-theme="dark"] { --paper:#171715; --paper-edge:#2c2c28; --ink:#dcdad1; --muted:#98968b; --rule:#9f9d92; }
    * { box-sizing: border-box; }
    html, body {
      margin: 0; min-height: 100%; background: var(--paper); color: var(--ink);
      font-family: "Syne Mono", monospace; display: flex; align-items: center; justify-content: center; padding: 20px;
    }
    .card {
      width: 100%; max-width: 420px; border: 1.5px solid var(--rule);
      padding: 28px 24px; background: var(--paper);
      box-shadow: 4px 4px 0 var(--paper-edge), 5px 5px 0 var(--rule);
    }
    h1 {
      margin: 0 0 12px; font-family: "Workbench", monospace; font-weight: 400;
      font-size: 26px; letter-spacing: 0.04em; text-transform: uppercase;
    }
    p { margin: 0 0 20px; font-size: 13px; line-height: 1.5; color: var(--muted); }
    .actions { display: flex; flex-wrap: wrap; gap: 10px; }
    .btn {
      display: inline-flex; align-items: center; justify-content: center;
      padding: 10px 16px; border: 1px solid var(--rule); color: var(--ink);
      text-decoration: none; font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em;
    }
    .btn-primary { background: var(--ink); color: var(--paper); border-color: var(--ink); }
    .btn:hover { opacity: 0.86; }
    .detail { margin: 18px 0 0; font-size: 11px; opacity: 0.8; border-top: 1px solid var(--paper-edge); padding-top: 10px; }
  </style>
</head>
<body>
  <main class="card">
    <h1>${escapeHtml(heading)}</h1>
    <p>${escapeHtml(body)}</p>
    <div class="actions">${cta}${secondary}</div>
    ${detailEl}
  </main>
</body>
</html>`;
}