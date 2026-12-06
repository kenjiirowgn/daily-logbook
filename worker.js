// Dailio sync API — Cloudflare Worker + D1.
// Static files are served from the assets binding; only /api/* runs here.

const SCHEMA = `
CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, salt TEXT NOT NULL, hash TEXT NOT NULL, seq INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, username TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS recs (username TEXT NOT NULL, k TEXT NOT NULL, v TEXT, t INTEGER NOT NULL, del INTEGER NOT NULL DEFAULT 0, seq INTEGER NOT NULL, PRIMARY KEY (username, k));
CREATE INDEX IF NOT EXISTS recs_seq ON recs (username, seq);
CREATE TABLE IF NOT EXISTS attempts (key TEXT PRIMARY KEY, n INTEGER NOT NULL, since INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS feeds (token TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, created INTEGER NOT NULL);
`;
let schemaReady = false;
const PBKDF2_ITERATIONS = 20000;
const USERNAME_RE = /^[a-z0-9_.]{3,20}$/;
const MAX_FAILED_LOGINS = 10; // per username per 15 minutes

const json = (body, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });

const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
const randomHex = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha256 = async s => hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));

async function hashPassword(password, salt) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: new TextEncoder().encode(salt), iterations: PBKDF2_ITERATIONS }, key, 256);
  return hex(bits);
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

async function ensureSchema(db) {
  if (schemaReady) return;
  // D1 exec runs one statement per line
  await db.exec(SCHEMA.trim());
  schemaReady = true;
}

async function readCreds(request) {
  let body;
  try { body = await request.json(); } catch { return { error: "Bad request" }; }
  const username = String(body?.username || "").trim().toLowerCase();
  const password = String(body?.password || "");
  if (!USERNAME_RE.test(username)) return { error: "Username 3-20 karakter, hanya huruf, angka, titik, atau underscore." };
  if (password.length < 6 || password.length > 200) return { error: "Password minimal 6 karakter." };
  return { username, password };
}

async function newSession(db, username) {
  const token = randomHex(32);
  await db.prepare("INSERT INTO sessions (token_hash, username, created) VALUES (?1, ?2, ?3)").bind(await sha256(token), username, Date.now()).run();
  return token;
}

async function authUser(db, request) {
  const m = (request.headers.get("authorization") || "").match(/^Bearer ([a-f0-9]{64})$/);
  if (!m) return null;
  const row = await db.prepare("SELECT username FROM sessions WHERE token_hash = ?1").bind(await sha256(m[1])).first();
  return row ? row.username : null;
}

async function signup(db, request) {
  const c = await readCreds(request);
  if (c.error) return json({ error: c.error }, 400);
  const exists = await db.prepare("SELECT 1 FROM users WHERE username = ?1").bind(c.username).first();
  if (exists) return json({ error: "Username sudah dipakai. Coba username lain atau Login." }, 409);
  const salt = randomHex(16);
  await db.prepare("INSERT INTO users (username, salt, hash, seq, created) VALUES (?1, ?2, ?3, 0, ?4)")
    .bind(c.username, salt, await hashPassword(c.password, salt), Date.now()).run();
  return json({ token: await newSession(db, c.username), username: c.username });
}

async function login(db, request) {
  const c = await readCreds(request);
  if (c.error) return json({ error: "Username atau password salah." }, 401);
  const now = Date.now(), window = 15 * 60 * 1000, akey = "login:" + c.username;
  const att = await db.prepare("SELECT n, since FROM attempts WHERE key = ?1").bind(akey).first();
  if (att && now - att.since < window && att.n >= MAX_FAILED_LOGINS)
    return json({ error: "Terlalu banyak percobaan. Coba lagi dalam 15 menit." }, 429);
  const user = await db.prepare("SELECT salt, hash FROM users WHERE username = ?1").bind(c.username).first();
  const ok = user && timingSafeEqual(await hashPassword(c.password, user.salt), user.hash);
  if (!ok) {
    if (!att || now - att.since >= window) await db.prepare("INSERT OR REPLACE INTO attempts (key, n, since) VALUES (?1, 1, ?2)").bind(akey, now).run();
    else await db.prepare("UPDATE attempts SET n = n + 1 WHERE key = ?1").bind(akey).run();
    return json({ error: "Username atau password salah." }, 401);
  }
  if (att) await db.prepare("DELETE FROM attempts WHERE key = ?1").bind(akey).run();
  return json({ token: await newSession(db, c.username), username: c.username });
}

async function logout(db, request) {
  const m = (request.headers.get("authorization") || "").match(/^Bearer ([a-f0-9]{64})$/);
  if (m) await db.prepare("DELETE FROM sessions WHERE token_hash = ?1").bind(await sha256(m[1])).run();
  return json({ ok: true });
}

// Body: { since, changes: [{k, v (JSON text or null), t (ms), del (0|1)}] }
// Last-write-wins per record key. Returns every record whose seq > since.
async function sync(db, request) {
  const username = await authUser(db, request);
  if (!username) return json({ error: "Sesi habis. Silakan login lagi." }, 401);
  let body;
  try { body = await request.json(); } catch { return json({ error: "Bad request" }, 400); }
  const since = Math.max(0, Number(body?.since) || 0);
  const changes = (Array.isArray(body?.changes) ? body.changes : [])
    .filter(c => c && typeof c.k === "string" && c.k.length <= 200 && Number.isFinite(+c.t))
    .map(c => ({ k: c.k, v: c.del ? null : (typeof c.v === "string" ? c.v : null), t: Math.floor(+c.t), del: c.del ? 1 : 0 }))
    .filter(c => c.del || c.v !== null);
  if (changes.length > 5000) return json({ error: "Too many changes in one request" }, 413);

  let seq;
  if (changes.length) {
    const bumped = await db.prepare("UPDATE users SET seq = seq + 1 WHERE username = ?1 RETURNING seq").bind(username).first();
    seq = bumped.seq;
    await db.prepare(
      `INSERT INTO recs (username, k, v, t, del, seq)
       SELECT ?1, json_extract(value, '$.k'), json_extract(value, '$.v'), json_extract(value, '$.t'), json_extract(value, '$.del'), ?2
       FROM json_each(?3) WHERE true
       ON CONFLICT (username, k) DO UPDATE SET v = excluded.v, t = excluded.t, del = excluded.del, seq = excluded.seq
       WHERE excluded.t > recs.t`
    ).bind(username, seq, JSON.stringify(changes)).run();
  } else {
    seq = (await db.prepare("SELECT seq FROM users WHERE username = ?1").bind(username).first()).seq;
  }
  const { results } = await db.prepare("SELECT k, v, t, del FROM recs WHERE username = ?1 AND seq > ?2").bind(username, since).all();
  return json({ seq, rows: results, username });
}

// ---- Text → activities (Workers AI) ----
const PARSE_MODEL = "@cf/meta/llama-3.3-70b-instruct-fp8-fast";
const PARSE_DAILY_LIMIT = 60;
const HM_RE = /^([01]?\d|2[0-3])[:.]([0-5]\d)$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const toMin = t => { const m = String(t).trim().match(HM_RE); return m ? +m[1] * 60 + +m[2] : null; };
const fromMin = n => String(Math.floor(n / 60)).padStart(2, "0") + ":" + String(n % 60).padStart(2, "0");

const PARSE_SCHEMA = {
  type: "object",
  properties: {
    items: {
      type: "array",
      items: {
        type: "object",
        properties: { date: { type: "string" }, start: { type: "string" }, end: { type: "string" }, name: { type: "string" }, category: { type: "string" } },
        required: ["date", "start", "end", "name", "category"],
      },
    },
  },
  required: ["items"],
};

function parsePrompt(categories, now, today) {
  return `You turn a person's free-text description of their day (Indonesian or English, casual, may have typos) into a time-ordered activity log.
Return ONLY JSON: {"items":[{"date":"YYYY-MM-DD","start":"HH:MM","end":"HH:MM","name":"...","category":"..."}]}
Rules:
- 24-hour HH:MM. Indonesian day parts: pagi 04-11, siang 11-15, sore 15-18, malam 18-24 (e.g. "jam 8 malam" = 20:00, "jam 2 siang" = 14:00). Without a day part, pick the most natural reading for that activity.
- If only a duration is given ("sejam", "1 jam", "30 menit", "setengah jam", "2 jam"), start it when the previous activity ended.
- If an end time is missing, use a typical duration (meal 30-60 min, prayer 15 min, commute 30-60 min, shower 15 min), but never past the next activity's start.
- Activities must not overlap and must stay within 00:00-23:55.
- Gaps between activities are fine: never stretch an activity to fill a gap.
- Moments are not activities: skip "bangun"/"woke up"/"sampai rumah"/"arrived" unless the person gives it a duration.
- name: short (max 6 words), in the user's own language and wording, capitalised.
- category: exactly one of these, the closest match: ${categories.join(" | ")}
- date: the day each activity happened, as YYYY-MM-DD. Today is ${today}. Resolve "kemarin"/"yesterday" (today minus 1), "kemarin lusa"/"2 hari lalu" (minus 2), weekday names like "senin kemarin"/"last monday" (the most recent past one), and dates like "1 desember", "tanggal 27 november", "27/11" (current year, unless that would be after today, then last year). One text may mention several days: give each activity its own date; an activity without a date mention keeps the date of the activity before it, or today. Activities are never in the future.
- Skip anything that is not an activity (feelings, plans without a time). Do not invent activities that were not mentioned.
- It is now ${now}.`;
}

function normalizeItems(raw, categories, today) {
  const lower = categories.map(c => c.toLowerCase());
  const pickCat = c => {
    const s = String(c || "").trim().toLowerCase();
    let i = lower.indexOf(s);
    if (i < 0) i = lower.findIndex(x => x && (x.includes(s) || s.includes(x)));
    return categories[i >= 0 ? i : 0];
  };
  const items = [];
  for (const it of Array.isArray(raw) ? raw : []) {
    let s = toMin(it?.start), e = toMin(it?.end);
    const name = String(it?.name || "").trim().slice(0, 120);
    if (s === null || !name) continue;
    // a wake-up moment is not an activity (the model sometimes stretches it to fill a gap)
    if (/^(bangun( tidur)?|woke up|wake up|waking up|got up)$/i.test(name)) continue;
    if (e === null || e <= s) e = Math.min(s + 30, 1435);
    if (e <= s) continue;
    let date = String(it?.date || "").trim();
    if (!DATE_RE.test(date) || isNaN(Date.parse(date)) || date > today) date = today;
    items.push({ date, s, e, name, category: pickCat(it?.category) });
  }
  items.sort((a, b) => a.date.localeCompare(b.date) || a.s - b.s);
  const out = [];
  for (const it of items) {
    const prev = out[out.length - 1];
    if (prev && prev.date === it.date && it.s < prev.e) it.s = prev.e;
    if (it.e - it.s < 5) continue;
    out.push(it);
  }
  return out.slice(0, 60).map(it => ({ date: it.date, start: fromMin(it.s), end: fromMin(it.e), name: it.name, category: it.category }));
}

async function parseDay(env, request) {
  const username = await authUser(env.DB, request);
  if (!username) return json({ error: "Sesi habis. Silakan login lagi." }, 401);
  if (!env.AI) return json({ error: "AI belum aktif di server." }, 503);
  let body;
  try { body = await request.json(); } catch { return json({ error: "Bad request" }, 400); }
  const text = String(body?.text || "").trim().slice(0, 3000);
  if (text.length < 3) return json({ error: "Tulis dulu aktivitasmu." }, 400);
  const categories = (Array.isArray(body?.categories) ? body.categories : []).map(c => String(c).slice(0, 40)).filter(Boolean).slice(0, 40);
  if (!categories.length) categories.push("Work");
  const now = String(body?.now || "").slice(0, 60) || new Date().toISOString();
  const today = DATE_RE.test(String(body?.today || "")) ? body.today : new Date(Date.now() + 7 * 3600e3).toISOString().slice(0, 10);

  const day = new Date().toISOString().slice(0, 10), key = `parse:${username}:${day}`;
  const used = await env.DB.prepare("SELECT n FROM attempts WHERE key = ?1").bind(key).first();
  if (used && used.n >= PARSE_DAILY_LIMIT) return json({ error: "Batas harian tercapai. Coba lagi besok." }, 429);
  await env.DB.prepare("INSERT INTO attempts (key, n, since) VALUES (?1, 1, ?2) ON CONFLICT(key) DO UPDATE SET n = n + 1").bind(key, Date.now()).run();

  const result = await env.AI.run(PARSE_MODEL, {
    messages: [{ role: "system", content: parsePrompt(categories, now, today) }, { role: "user", content: text }],
    response_format: { type: "json_schema", json_schema: PARSE_SCHEMA },
    max_tokens: 2048,
    temperature: 0.1,
  });
  let data = result?.response;
  if (typeof data === "string") {
    const m = data.match(/\{[\s\S]*\}/);
    try { data = m ? JSON.parse(m[0]) : null; } catch { data = null; }
  }
  if (!data || typeof data !== "object") return json({ error: "AI tidak bisa membaca teksnya. Coba tulis ulang dengan jam yang jelas." }, 422);
  return json({ today, items: normalizeItems(data.items, categories, today) });
}

// ---- Routines → iPhone Calendar (subscribed .ics feed) ----
// Routine: {id, name, emoji, freq:"weekly"|"monthly"|"days", every, days:[0-6, 0=Sun], monthDay, start:"YYYY-MM-DD", time:"HH:MM", active}
const pad2 = n => String(n).padStart(2, "0");
const ymd = d => d.toISOString().slice(0, 10);
const dayDiff = (a, b) => Math.round((Date.parse(b) - Date.parse(a)) / 86400000);
const addDays = (d, n) => ymd(new Date(Date.parse(d) + n * 86400000));
const mondayOf = d => addDays(d, -((new Date(d + "T00:00:00Z").getUTCDay() + 6) % 7));

function routineOccursOn(r, d) {
  if (!r || r.active === false || !DATE_RE.test(r.start || "") || d < r.start) return false;
  const every = Math.max(1, Math.min(52, +r.every || 1));
  if (r.freq === "days") return dayDiff(r.start, d) % every === 0;
  if (r.freq === "monthly") {
    const md = Math.max(1, Math.min(31, +r.monthDay || 1));
    if (+d.slice(8, 10) !== md) return false;
    const months = (+d.slice(0, 4) - +r.start.slice(0, 4)) * 12 + (+d.slice(5, 7) - +r.start.slice(5, 7));
    return months % every === 0;
  }
  const days = Array.isArray(r.days) ? r.days.map(Number) : [];
  if (!days.includes(new Date(d + "T00:00:00Z").getUTCDay())) return false;
  return (dayDiff(mondayOf(r.start), mondayOf(d)) / 7) % every === 0;
}

function icsEscape(s) { return String(s || "").replace(/\\/g, "\\\\").replace(/\n/g, "\\n").replace(/([,;])/g, "\\$1"); }
function icsFold(line) {
  const out = []; let cur = "";
  for (const ch of line) { if (new TextEncoder().encode(cur + ch).length > 73) { out.push(cur); cur = " " + ch; } else cur += ch; }
  out.push(cur); return out.join("\r\n");
}

function buildIcs(routines) {
  const BYDAY = ["SU", "MO", "TU", "WE", "TH", "FR", "SA"];
  const stamp = new Date().toISOString().replace(/[-:]/g, "").replace(/\.\d+/, "");
  const L = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Dailio//Routines//ID", "CALSCALE:GREGORIAN", "METHOD:PUBLISH",
    "X-WR-CALNAME:Dailio Rutinitas", "X-WR-TIMEZONE:Asia/Jakarta", "REFRESH-INTERVAL;VALUE=DURATION:PT1H", "X-PUBLISHED-TTL:PT1H",
    "BEGIN:VTIMEZONE", "TZID:Asia/Jakarta", "BEGIN:STANDARD", "DTSTART:19700101T000000", "TZOFFSETFROM:+0700", "TZOFFSETTO:+0700", "TZNAME:WIB", "END:STANDARD", "END:VTIMEZONE"];
  for (const r of routines) {
    if (!r || r.active === false || !r.name || !DATE_RE.test(r.start || "")) continue;
    let first = null;
    for (let i = 0, d = r.start; i < 800; i++, d = addDays(d, 1)) if (routineOccursOn(r, d)) { first = d; break; }
    if (!first) continue;
    const every = Math.max(1, Math.min(52, +r.every || 1));
    let rule;
    if (r.freq === "days") rule = `FREQ=DAILY;INTERVAL=${every}`;
    else if (r.freq === "monthly") rule = `FREQ=MONTHLY;INTERVAL=${every};BYMONTHDAY=${Math.max(1, Math.min(31, +r.monthDay || 1))}`;
    else rule = `FREQ=WEEKLY;INTERVAL=${every};WKST=MO;BYDAY=${(r.days || []).map(n => BYDAY[+n]).filter(Boolean).join(",")}`;
    const t = HM_RE.test(r.time || "") ? r.time.replace(".", ":") : "08:00";
    const [hh, mm] = t.split(":");
    L.push("BEGIN:VEVENT", `UID:routine-${String(r.id).replace(/[^a-zA-Z0-9_-]/g, "")}@dailio.njiro.my.id`, `DTSTAMP:${stamp}`,
      `DTSTART;TZID=Asia/Jakarta:${first.replace(/-/g, "")}T${pad2(hh)}${mm}00`, "DURATION:PT30M", `RRULE:${rule}`,
      `SUMMARY:${icsEscape(((r.emoji || "") + " " + r.name).trim())}`, "DESCRIPTION:Rutinitas dari Dailio", "TRANSP:TRANSPARENT",
      "BEGIN:VALARM", "ACTION:DISPLAY", `DESCRIPTION:${icsEscape(r.name)}`, "TRIGGER:PT0M", "END:VALARM", "END:VEVENT");
  }
  L.push("END:VCALENDAR");
  return L.map(icsFold).join("\r\n") + "\r\n";
}

async function feedToken(db, request) {
  const username = await authUser(db, request);
  if (!username) return json({ error: "Sesi habis. Silakan login lagi." }, 401);
  let body = {};
  try { body = await request.json(); } catch {}
  let row = await db.prepare("SELECT token FROM feeds WHERE username = ?1").bind(username).first();
  if (!row || body?.reset) {
    const token = randomHex(24);
    await db.prepare("INSERT INTO feeds (token, username, created) VALUES (?1, ?2, ?3) ON CONFLICT(username) DO UPDATE SET token = excluded.token, created = excluded.created")
      .bind(token, username, Date.now()).run();
    row = { token };
  }
  return json({ token: row.token });
}

async function calendarFeed(db, token) {
  if (!/^[a-f0-9]{48}$/.test(token)) return new Response("Not found", { status: 404 });
  const feed = await db.prepare("SELECT username FROM feeds WHERE token = ?1").bind(token).first();
  if (!feed) return new Response("Not found", { status: 404 });
  const rec = await db.prepare("SELECT v FROM recs WHERE username = ?1 AND k = 's:routines' AND del = 0").bind(feed.username).first();
  let routines = [];
  try { routines = (JSON.parse(rec?.v || "{}").list) || []; } catch {}
  return new Response(buildIcs(routines), { headers: { "content-type": "text/calendar; charset=utf-8", "cache-control": "no-cache, max-age=0", "content-disposition": 'inline; filename="dailio-rutinitas.ics"' } });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith("/api/")) return env.ASSETS.fetch(request);
    const cal = url.pathname.match(/^\/api\/cal\/([a-f0-9]+)\.ics$/);
    if (cal && (request.method === "GET" || request.method === "HEAD")) {
      try { await ensureSchema(env.DB); return await calendarFeed(env.DB, cal[1]); }
      catch (err) { console.error(err); return new Response("Server error", { status: 500 }); }
    }
    if (request.method !== "POST") return json({ error: "Method not allowed" }, 405);
    try {
      await ensureSchema(env.DB);
      switch (url.pathname) {
        case "/api/signup": return await signup(env.DB, request);
        case "/api/login": return await login(env.DB, request);
        case "/api/logout": return await logout(env.DB, request);
        case "/api/sync": return await sync(env.DB, request);
        case "/api/parse": return await parseDay(env, request);
        case "/api/feed": return await feedToken(env.DB, request);
        default: return json({ error: "Not found" }, 404);
      }
    } catch (err) {
      console.error(err);
      return json({ error: "Server error" }, 500);
    }
  },
};
