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

   Optional podcast list file:
     - podcasts.txt          (one RSS, Apple Podcasts, Spotify, or site URL per line)
   ===================================================================== */

const SESSION_COOKIE = "patreon_session";
const STATE_COOKIE = "patreon_state";
const SESSION_TTL_SEC = 60 * 60 * 24 * 7; // 7 days

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === "/auth/logout") {
      const headers = new Headers({ Location: "/" });
      headers.append("Set-Cookie", expireCookie(SESSION_COOKIE));
      headers.append("Set-Cookie", expireCookie(STATE_COOKIE));
      return new Response(null, { status: 302, headers });
    }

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

    if (path === "/auth/login") {
      return handleLogin(url, env);
    }

    if (path === "/auth/callback") {
      return handleCallback(request, url, env);
    }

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
      if (path === "/api/podcasts") {
        return handlePodcastsApi(url, env);
      }
      return env.ASSETS.fetch(request);
    }

    const accept = request.headers.get("Accept") || "";
    if (accept && !accept.includes("text/html") && !accept.includes("*/*")) {
      return new Response(JSON.stringify({ error: "Authentication required" }), {
        status: 401,
        headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
      });
    }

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

  if (!code || !state || !savedState || !timingSafeEqual(state, savedState)) {
    return fail("SESSION EXPIRED", "Your login request expired or could not be verified. Please try again.", 400);
  }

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
   LIGHTWEIGHT PODCAST SHELF ENDPOINT (/api/podcasts)
   Reads podcasts.txt and returns only cover art, title, author & website link.
   --------------------------------------------------------------------- */
const MAX_PODCASTS = 30;
const PODCAST_CACHE_TTL_SEC = 1800; // 30 minutes

async function handlePodcastsApi(url, env) {
  const forceRefresh = url.searchParams.get("refresh") === "1";

  let rawList = "";
  try {
    const listRes = await env.ASSETS.fetch(new Request(new URL("/podcasts.txt", url.origin).toString()));
    if (listRes.status === 404) {
      return jsonResponse(JSON.stringify({ podcasts: [], missing: true }), 200);
    }
    if (!listRes.ok) {
      return jsonResponse(JSON.stringify({ error: `Could not read podcasts.txt (${listRes.status})` }), 502);
    }
    rawList = await listRes.text();
  } catch {
    return jsonResponse(JSON.stringify({ error: "Could not read podcasts.txt" }), 502);
  }

  const seen = new Set();
  const urls = [];
  for (const line of rawList.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("//")) continue;
    const safe = isSafePublicUrl(trimmed);
    if (safe && !seen.has(safe)) {
      seen.add(safe);
      urls.push(safe);
      if (urls.length >= MAX_PODCASTS) break;
    }
  }

  if (!urls.length) {
    return jsonResponse(JSON.stringify({ podcasts: [], missing: false }), 200);
  }

  const listHash = fnv1aHex(urls.join("\n"));
  const cacheKey = new Request(`${url.origin}/__internal/podcasts-shelf/${listHash}`, { method: "GET" });
  let cache = null;
  try { cache = caches.default; } catch {}

  if (cache && !forceRefresh) {
    try {
      const cached = await cache.match(cacheKey);
      if (cached) return jsonResponse(await cached.text(), 200);
    } catch {}
  }

  const results = await Promise.allSettled(urls.map((u) => fetchPodcastCard(u)));
  const podcasts = results.map((res, idx) => {
    if (res.status === "fulfilled") return res.value;
    const fallbackUrl = urls[idx];
    let host = fallbackUrl;
    try { host = new URL(fallbackUrl).hostname.replace(/^www\./, ""); } catch {}
    return {
      sourceUrl: fallbackUrl,
      title: host,
      author: "",
      cover: "",
      link: fallbackUrl,
      error: res.reason?.message || "Could not load",
    };
  });

  const body = JSON.stringify({ podcasts, missing: false });

  if (cache && podcasts.some((p) => !p.error)) {
    try {
      await cache.put(
        cacheKey,
        new Response(body, {
          status: 200,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": `public, max-age=${PODCAST_CACHE_TTL_SEC}`,
          },
        })
      );
    } catch {}
  }

  return jsonResponse(body, 200);
}

async function fetchPodcastCard(rawUrl) {
  // 1. Apple Podcasts URL -> iTunes lookup (+ RSS header to grab official website <link>)
  const appleMatch = rawUrl.match(/^https?:\/\/(?:podcasts|itunes)\.apple\.com\/[^?#]*\/id(\d+)/i);
  if (appleMatch) {
    const lookup = await fetchJson(`https://itunes.apple.com/lookup?id=${appleMatch[1]}&entity=podcast`);
    const info = Array.isArray(lookup?.results) ? lookup.results[0] : null;
    if (!info) throw new Error("Apple Podcasts show not found");

    const base = {
      sourceUrl: rawUrl,
      title: cleanText(info.collectionName || info.trackName, 140) || "Untitled Podcast",
      author: cleanText(info.artistName, 100),
      cover: safeHttpUrl(info.artworkUrl600 || info.artworkUrl100),
      link: safeHttpUrl(info.collectionViewUrl) || rawUrl,
    };

    const feedUrl = safeHttpUrl(info.feedUrl);
    if (feedUrl) {
      try {
        const rss = await fetchHeaderText(feedUrl);
        const parsed = parseFeedHeader(rss.text, rss.finalUrl);
        return {
          sourceUrl: rawUrl,
          title: parsed.title || base.title,
          author: parsed.author || base.author,
          cover: parsed.cover || base.cover,
          link: parsed.link || base.link,
        };
      } catch {
        return base;
      }
    }
    return base;
  }

  // 2. Spotify show URL -> oEmbed cover + title
  if (/^https?:\/\/open\.spotify\.com\/show\//i.test(rawUrl)) {
    const oembed = await fetchJson(`https://open.spotify.com/oembed?url=${encodeURIComponent(rawUrl)}`);
    return {
      sourceUrl: rawUrl,
      title: cleanText(oembed?.title, 140) || "Spotify Podcast",
      author: "Spotify",
      cover: safeHttpUrl(oembed?.thumbnail_url),
      link: rawUrl,
    };
  }

  // 3. RSS/Atom feed OR regular website (reads header only)
  const fetched = await fetchHeaderText(rawUrl);
  const head = fetched.text.trimStart().slice(0, 600);
  const looksXml =
    fetched.contentType.includes("xml") ||
    fetched.contentType.includes("rss") ||
    fetched.contentType.includes("atom") ||
    /^<\?xml|^<rss\b|^<feed\b/i.test(head);

  if (looksXml) {
    const parsed = parseFeedHeader(fetched.text, fetched.finalUrl);
    return {
      sourceUrl: rawUrl,
      title: parsed.title || new URL(fetched.finalUrl).hostname.replace(/^www\./, ""),
      author: parsed.author,
      cover: parsed.cover,
      link: parsed.link || fetched.finalUrl,
    };
  }

  const meta = parseHtmlMeta(fetched.text, fetched.finalUrl);
  if (meta.rssUrl) {
    try {
      const rss = await fetchHeaderText(meta.rssUrl);
      const parsed = parseFeedHeader(rss.text, rss.finalUrl);
      return {
        sourceUrl: rawUrl,
        title: parsed.title || meta.title,
        author: parsed.author,
        cover: parsed.cover || meta.cover,
        link: parsed.link || fetched.finalUrl,
      };
    } catch {}
  }

  return {
    sourceUrl: rawUrl,
    title: meta.title || new URL(fetched.finalUrl).hostname.replace(/^www\./, ""),
    author: "",
    cover: meta.cover,
    link: fetched.finalUrl,
  };
}

async function fetchJson(targetUrl, timeoutMs = 5500) {
  const safe = isSafePublicUrl(targetUrl);
  if (!safe) throw new Error("Blocked URL");
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(safe, {
      redirect: "follow",
      signal: ctrl.signal,
      headers: {
        "User-Agent": "BaroneZoneLibrary/1.0 (+https://library.baronly.fans)",
        Accept: "application/json",
      },
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

async function fetchHeaderText(targetUrl, maxBytes = 64000, timeoutMs = 5500) {
  const safe = isSafePublicUrl(targetUrl);
  if (!safe) throw new Error("Blocked URL");
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(safe, {
      redirect: "follow",
      signal: ctrl.signal,
      headers: {
        "User-Agent": "BaroneZoneLibrary/1.0 (+https://library.baronly.fans)",
        Accept: "application/rss+xml, application/atom+xml, application/xml, text/xml, text/html;q=0.8, */*;q=0.5",
      },
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const finalUrl = res.url || safe;
    if (!isSafePublicUrl(finalUrl)) throw new Error("Blocked redirect");
    const contentType = (res.headers.get("content-type") || "").toLowerCase();

    if (!res.body || typeof res.body.getReader !== "function") {
      return { text: (await res.text()).slice(0, maxBytes), contentType, finalUrl };
    }

    const reader = res.body.getReader();
    const td = new TextDecoder("utf-8", { fatal: false });
    let text = "";
    let bytes = 0;

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      text += td.decode(value, { stream: true });
      // Stop right at the first episode entry or </head> to keep fetches tiny & fast
      if (/<(?:item|entry)\b/i.test(text) || /<\/head\s*>/i.test(text) || bytes >= maxBytes) {
        try { await reader.cancel(); } catch {}
        break;
      }
    }
    text += td.decode();
    return { text, contentType, finalUrl };
  } finally {
    clearTimeout(timer);
  }
}

function parseFeedHeader(xml, feedUrl) {
  const isAtom = /<feed[\s>]/i.test(xml) && !/<rss[\s>]/i.test(xml);
  const header = xml.split(isAtom ? /<entry\b[^>]*>/i : /<item\b[^>]*>/i)[0] || "";

  let authorRaw = getTagText(header, "itunes:author") || getTagText(header, "author") || getTagText(header, "managingEditor");
  const atomName = getTagText(authorRaw, "name");
  if (atomName) authorRaw = atomName;

  const imageBlock = getTagText(header, "image");
  const rawCover =
    getAttrValue(header, "itunes:image", "href") ||
    getTagText(imageBlock, "url") ||
    getTagText(header, "logo") ||
    getTagText(header, "icon") ||
    getAttrValue(header, "media:thumbnail", "url");

  const rawLink = isAtom
    ? (getAtomLink(header) || getTagText(header, "link"))
    : (getTagText(header, "link") || getAtomLink(header));

  return {
    title: cleanText(getTagText(header, "title"), 140),
    author: cleanText(authorRaw, 100),
    cover: resolveHttpUrl(rawCover, feedUrl),
    link: resolveHttpUrl(cleanText(rawLink, 500), feedUrl),
  };
}

function parseHtmlMeta(html, pageUrl) {
  let rssUrl = "";
  const linkRe = /<link\b([^>]*)>/ig;
  let m;
  while ((m = linkRe.exec(html)) !== null) {
    const attrs = m[1] || "";
    const rel = readAttr(attrs, "rel").toLowerCase();
    const type = readAttr(attrs, "type").toLowerCase();
    if (rel.includes("alternate") && (type.includes("rss") || type.includes("atom"))) {
      const href = readAttr(attrs, "href");
      if (href) {
        rssUrl = resolveHttpUrl(href, pageUrl);
        break;
      }
    }
  }
  const title = cleanText(getMetaContent(html, "og:title") || getTagText(html, "title"), 140);
  const cover = resolveHttpUrl(getMetaContent(html, "og:image") || getMetaContent(html, "twitter:image"), pageUrl);
  return { rssUrl, title, cover };
}

function getTagText(src, tag) {
  if (!src) return "";
  const openRe = new RegExp(`<${tag}(?:\\s([^>]*))?>`, "ig");
  const closeRe = new RegExp(`<\\/${tag}\\s*>`, "ig");
  let om;
  while ((om = openRe.exec(src)) !== null) {
    if ((om[1] || "").trim().endsWith("/")) continue;
    const start = openRe.lastIndex;
    closeRe.lastIndex = start;
    const cm = closeRe.exec(src);
    if (cm) return src.slice(start, cm.index);
    return "";
  }
  return "";
}

function getAtomLink(src) {
  const re = /<link\b([^>]*)>/ig;
  let fallback = "";
  let m;
  while ((m = re.exec(src)) !== null) {
    const attrs = m[1] || "";
    const href = readAttr(attrs, "href");
    if (!href) continue;
    const rel = readAttr(attrs, "rel").toLowerCase();
    const type = readAttr(attrs, "type").toLowerCase();
    if (rel === "self" || type.includes("xml") || type.includes("rss") || type.includes("atom")) continue;
    if (rel === "alternate") return href;
    if (!rel && !fallback) fallback = href;
  }
  return fallback;
}

function getMetaContent(html, key) {
  const re = /<meta\b([^>]*)>/ig;
  let m;
  while ((m = re.exec(html)) !== null) {
    const attrs = m[1] || "";
    const prop = (readAttr(attrs, "property") || readAttr(attrs, "name")).toLowerCase();
    if (prop === key.toLowerCase()) {
      const content = readAttr(attrs, "content");
      if (content) return content;
    }
  }
  return "";
}

function getAttrValue(src, tag, attr) {
  if (!src) return "";
  const re = new RegExp(`<${tag}\\b([^>]*)>`, "ig");
  let m;
  while ((m = re.exec(src)) !== null) {
    const val = readAttr(m[1] || "", attr);
    if (val) return val;
  }
  return "";
}

function readAttr(attrs, name) {
  const re = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'=<>]+))`, "i");
  const m = re.exec(attrs || "");
  return m ? decodeEntities(stripCdata(m[1] || m[2] || m[3] || "")).trim() : "";
}

function stripCdata(s) {
  return String(s || "").replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1");
}

function decodeEntities(s) {
  return String(s || "")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&apos;/gi, "'")
    .replace(/&#x([0-9a-f]+);/gi, (_, hex) => {
      const code = parseInt(hex, 16);
      return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : "";
    })
    .replace(/&#(\d+);/g, (_, dec) => {
      const code = parseInt(dec, 10);
      return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : "";
    });
}

function cleanText(raw, maxLen = 0) {
  if (!raw) return "";
  let s = decodeEntities(stripCdata(raw));
  s = s.replace(/<[^>]*>/g, " ");
  s = decodeEntities(s).replace(/\s+/g, " ").trim();
  if (maxLen > 0 && s.length > maxLen) {
    s = s.slice(0, maxLen - 1).replace(/\s+\S*$/, "").trim() + "…";
  }
  return s;
}

function resolveHttpUrl(raw, baseUrl) {
  const clean = String(raw || "").trim();
  if (!clean) return "";
  try {
    const u = new URL(clean, baseUrl);
    return u.protocol === "https:" || u.protocol === "http:" ? u.toString() : "";
  } catch {
    return "";
  }
}

function isSafePublicUrl(raw) {
  const clean = safeHttpUrl(raw);
  if (!clean) return "";
  try {
    const h = new URL(clean).hostname.toLowerCase();
    if (
      h === "localhost" ||
      h.endsWith(".localhost") ||
      h.endsWith(".local") ||
      h.endsWith(".internal") ||
      h === "0.0.0.0" ||
      h === "[::1]" ||
      /^127\./.test(h) ||
      /^10\./.test(h) ||
      /^192\.168\./.test(h) ||
      /^169\.254\./.test(h) ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(h) ||
      /^\[?(fc|fd|fe80)/i.test(h)
    ) {
      return "";
    }
    return clean;
  } catch {
    return "";
  }
}

function fnv1aHex(str) {
  let hash = 0x811c9dc5;
  for (let i = 0; i < str.length; i++) {
    hash ^= str.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(16);
}

function jsonResponse(body, status = 200) {
  return new Response(body, {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "private, no-store",
    },
  });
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