// Lesskilningur – API fyrir aðganga og framvindu.
// Static skrár (public/) eru þjónustaðar af Cloudflare; þessi Worker sér um /api/*.

const SESSION_DAYS = 90;
const PBKDF2_ITER = 100000; // hámark sem Workers leyfa
const MAX_PROGRESS_BYTES = 200_000;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_FAILS = 10;

const enc = new TextEncoder();

const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers },
  });
const err = (msg, status = 400) => json({ error: msg }, status);

const toHex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const randHex = (n) => toHex(crypto.getRandomValues(new Uint8Array(n)));

async function hashPassword(password, saltHex) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const salt = new Uint8Array(saltHex.match(/../g).map((h) => parseInt(h, 16)));
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITER }, key, 256);
  return toHex(bits);
}

function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

function getCookie(req, name) {
  const c = req.headers.get("cookie") || "";
  const m = c.match(new RegExp("(?:^|;\\s*)" + name + "=([^;]+)"));
  return m ? m[1] : null;
}

const sessionCookie = (token, maxAge) =>
  `sid=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;

async function createSession(env, userId) {
  const token = randHex(32);
  const expires = Date.now() + SESSION_DAYS * 864e5;
  await env.DB.prepare("INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)").bind(token, userId, expires).run();
  return sessionCookie(token, SESSION_DAYS * 86400);
}

async function currentUser(req, env) {
  const token = getCookie(req, "sid");
  if (!token || !/^[0-9a-f]{64}$/.test(token)) return null;
  return env.DB.prepare(
    "SELECT u.id, u.username, u.progress FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ? AND s.expires_at > ?"
  ).bind(token, Date.now()).first();
}

function validUsername(u) {
  return typeof u === "string" && /^[\p{L}\p{N}_.-]{3,24}$/u.test(u);
}
function validPassword(p) {
  return typeof p === "string" && p.length >= 6 && p.length <= 200;
}

async function readBody(req) {
  try {
    return await req.json();
  } catch {
    return null;
  }
}

function cleanProgress(p) {
  if (!p || typeof p !== "object") return null;
  const a = {}, c = {};
  if (p.a && typeof p.a === "object")
    for (const [k, v] of Object.entries(p.a)) if (/^[a-z0-9]{1,30}-\d{1,3}$/.test(k) && Number.isInteger(v) && v >= 0 && v < 10) a[k] = v;
  if (p.c && typeof p.c === "object")
    for (const [k, v] of Object.entries(p.c)) if (/^[a-z0-9]{1,30}$/.test(k) && v) c[k] = 1;
  return { a, c };
}

async function tooManyFails(env, key) {
  const row = await env.DB.prepare("SELECT count, window_start FROM login_attempts WHERE key = ?").bind(key).first();
  return row && Date.now() - row.window_start < LOGIN_WINDOW_MS && row.count >= LOGIN_MAX_FAILS;
}
async function recordFail(env, key) {
  const now = Date.now();
  await env.DB.prepare(
    `INSERT INTO login_attempts (key, count, window_start) VALUES (?, 1, ?)
     ON CONFLICT(key) DO UPDATE SET
       count = CASE WHEN ? - window_start > ? THEN 1 ELSE count + 1 END,
       window_start = CASE WHEN ? - window_start > ? THEN ? ELSE window_start END`
  ).bind(key, now, now, LOGIN_WINDOW_MS, now, LOGIN_WINDOW_MS, now).run();
}

async function handleApi(req, env, path) {
  const method = req.method;

  // Einföld vörn gegn CSRF: breytingar verða að koma frá sama uppruna.
  if (method !== "GET") {
    const origin = req.headers.get("origin");
    if (origin && origin !== new URL(req.url).origin) return err("Óleyfilegur uppruni", 403);
  }

  if (path === "/api/signup" && method === "POST") {
    const b = await readBody(req);
    if (!b) return err("Ógild beiðni");
    const username = (b.username || "").trim();
    if (!validUsername(username)) return err("Notandanafn þarf að vera 3–24 stafir: bókstafir, tölustafir, punktur, bandstrik eða undirstrik.");
    if (!validPassword(b.password)) return err("Lykilorð þarf að vera að minnsta kosti 6 stafir.");
    const exists = await env.DB.prepare("SELECT 1 FROM users WHERE username = ?").bind(username).first();
    if (exists) return err("Þetta notandanafn er þegar í notkun.", 409);
    const salt = randHex(16);
    const hash = await hashPassword(b.password, salt);
    const progress = JSON.stringify(cleanProgress(b.progress) || { a: {}, c: {} });
    const now = Date.now();
    const res = await env.DB.prepare(
      "INSERT INTO users (username, pass_hash, salt, progress, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)"
    ).bind(username, hash, salt, progress, now, now).run();
    const cookie = await createSession(env, res.meta.last_row_id);
    return json({ username, progress: JSON.parse(progress) }, 201, { "set-cookie": cookie });
  }

  if (path === "/api/login" && method === "POST") {
    const b = await readBody(req);
    if (!b || typeof b.username !== "string" || typeof b.password !== "string") return err("Ógild beiðni");
    const username = b.username.trim();
    const key = "u:" + username.toLowerCase();
    if (await tooManyFails(env, key)) return err("Of margar misheppnaðar tilraunir. Reyndu aftur eftir 15 mínútur.", 429);
    const user = await env.DB.prepare("SELECT id, username, pass_hash, salt, progress FROM users WHERE username = ?").bind(username).first();
    const hash = user ? await hashPassword(b.password, user.salt) : await hashPassword(b.password, "00".repeat(16));
    if (!user || !safeEqual(hash, user.pass_hash)) {
      await recordFail(env, key);
      return err("Rangt notandanafn eða lykilorð.", 401);
    }
    await env.DB.prepare("DELETE FROM login_attempts WHERE key = ?").bind(key).run();
    await env.DB.prepare("DELETE FROM sessions WHERE expires_at < ?").bind(Date.now()).run();
    const cookie = await createSession(env, user.id);
    return json({ username: user.username, progress: JSON.parse(user.progress) }, 200, { "set-cookie": cookie });
  }

  if (path === "/api/logout" && method === "POST") {
    const token = getCookie(req, "sid");
    if (token) await env.DB.prepare("DELETE FROM sessions WHERE token = ?").bind(token).run();
    return json({ ok: true }, 200, { "set-cookie": sessionCookie("", 0) });
  }

  if (path === "/api/me" && method === "GET") {
    const user = await currentUser(req, env);
    if (!user) return json({ user: null });
    return json({ user: { username: user.username }, progress: JSON.parse(user.progress) });
  }

  if (path === "/api/progress" && method === "PUT") {
    const user = await currentUser(req, env);
    if (!user) return err("Þú ert ekki skráð/ur inn.", 401);
    const text = await req.text();
    if (text.length > MAX_PROGRESS_BYTES) return err("Of mikil gögn", 413);
    let body;
    try { body = JSON.parse(text); } catch { return err("Ógild beiðni"); }
    const p = cleanProgress(body);
    if (!p) return err("Ógild beiðni");
    await env.DB.prepare("UPDATE users SET progress = ?, updated_at = ? WHERE id = ?").bind(JSON.stringify(p), Date.now(), user.id).run();
    return json({ ok: true });
  }

  return err("Fannst ekki", 404);
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname.startsWith("/api/")) {
      try {
        return await handleApi(req, env, url.pathname);
      } catch (e) {
        console.error(e);
        return err("Villa kom upp á þjóninum.", 500);
      }
    }
    return env.ASSETS.fetch(req);
  },
};
