// Serwer strony "Odwołanie obiadów": konta (login + hasło), dane dziecka i historia.
// Dane trzymane w Netlify Blobs (wbudowane w Netlify, nic nie trzeba konfigurować).
import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";

const FIELDS = ["pe", "ae", "pn", "cf", "cl", "kl"];
const LOGIN_RE = /^[a-z0-9._@+-]{3,60}$/;
const YEAR = 365 * 24 * 60 * 60 * 1000;

const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const hashPw = (pw, salt) => crypto.scryptSync(pw, salt, 64).toString("hex");

async function getSecret(store) {
  let s = await store.get("secret");
  if (!s) {
    s = crypto.randomBytes(32).toString("hex");
    await store.set("secret", s);
  }
  return s;
}

function makeToken(secret, login) {
  const body = Buffer.from(JSON.stringify({ u: login, exp: Date.now() + YEAR })).toString("base64url");
  const sig = crypto.createHmac("sha256", secret).update(body).digest("base64url");
  return `${body}.${sig}`;
}

function readToken(secret, token) {
  if (typeof token !== "string") return null;
  const [body, sig] = token.split(".");
  if (!body || !sig) return null;
  const good = crypto.createHmac("sha256", secret).update(body).digest("base64url");
  const a = Buffer.from(sig), b = Buffer.from(good);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const o = JSON.parse(Buffer.from(body, "base64url").toString());
    return o.exp > Date.now() ? o.u : null;
  } catch {
    return null;
  }
}

function cleanProfile(p) {
  const out = {};
  for (const k of FIELDS) out[k] = String(p?.[k] ?? "").trim().slice(0, 120);
  return out;
}

export default async (req) => {
  if (req.method !== "POST") return json({ error: "method" }, 405);
  let body;
  try { body = await req.json(); } catch { return json({ error: "bad_request" }, 400); }

  const store = getStore({ name: "obiady", consistency: "strong" });
  const secret = await getSecret(store);
  const action = body.action;

  // --- rejestracja i logowanie ---
  // --- jeden ekran: jeśli konta nie ma, tworzy je; jeśli jest, sprawdza hasło ---
  if (action === "auth") {
    const login = String(body.login || "").trim().toLowerCase();
    const pw = String(body.password || "");
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(login) || login.length > 120) return json({ error: "login_format" }, 400);
    if (pw.length < 6 || pw.length > 200) return json({ error: "pw_short" }, 400);
    const key = `user:${login}`;
    const user = await store.get(key, { type: "json" });
    if (!user) {
      const salt = crypto.randomBytes(16).toString("hex");
      await store.setJSON(key, { salt, hash: hashPw(pw, salt), profile: null, hist: [], created: Date.now() });
      return json({ token: makeToken(secret, login), login, profile: null, hist: [], created: true });
    }
    const ok = crypto.timingSafeEqual(Buffer.from(hashPw(pw, user.salt), "hex"), Buffer.from(user.hash, "hex"));
    if (!ok) { await wait(500); return json({ error: "bad_login" }, 401); }
    return json({ token: makeToken(secret, login), login, profile: user.profile, hist: user.hist || [] });
  }

  if (action === "register" || action === "login") {
    const login = String(body.login || "").trim().toLowerCase();
    const pw = String(body.password || "");
    if (!LOGIN_RE.test(login)) return json({ error: "login_format" }, 400);
    if (pw.length < 6 || pw.length > 200) return json({ error: "pw_short" }, 400);

    const key = `user:${login}`;
    const user = await store.get(key, { type: "json" });

    if (action === "register") {
      if (user) return json({ error: "taken" }, 409);
      const salt = crypto.randomBytes(16).toString("hex");
      await store.setJSON(key, { salt, hash: hashPw(pw, salt), profile: null, hist: [], created: Date.now() });
      return json({ token: makeToken(secret, login), login, profile: null, hist: [] });
    }

    const ok = user && crypto.timingSafeEqual(Buffer.from(hashPw(pw, user.salt), "hex"), Buffer.from(user.hash, "hex"));
    if (!ok) { await wait(500); return json({ error: "bad_login" }, 401); }
    return json({ token: makeToken(secret, login), login, profile: user.profile, hist: user.hist || [] });
  }

  // --- akcje dla zalogowanych ---
  const login = readToken(secret, body.token);
  if (!login) return json({ error: "auth" }, 401);
  const key = `user:${login}`;
  const user = await store.get(key, { type: "json" });
  if (!user) return json({ error: "auth" }, 401);

  if (action === "me") return json({ login, profile: user.profile, hist: user.hist || [] });

  if (action === "save") {
    user.profile = cleanProfile(body.profile);
    await store.setJSON(key, user);
    return json({ ok: true, profile: user.profile });
  }

  if (action === "hist") {
    const what = String(body.what || "").slice(0, 100);
    if (what) {
      user.hist = [{ what, at: Date.now() }, ...(user.hist || [])].slice(0, 30);
      await store.setJSON(key, user);
    }
    return json({ ok: true, hist: user.hist });
  }

  if (action === "clearHist") {
    user.hist = [];
    await store.setJSON(key, user);
    return json({ ok: true });
  }

  return json({ error: "unknown_action" }, 400);
};

export const config = { path: "/api" };
