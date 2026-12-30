// Grandma's Button Tin: the server. One Worker, two kinds of Durable Object:
//   Store - a single object holding every player's save and the leaderboards (SQLite)
//   Room  - one object per room of friends sorting one tin together, holding its WebSocket connections
// Players are identified by the Google sign-in token the game already has (verified here), by Telegram
// (a Mini App's signed launch data, or a one-off key handed out when a game is opened from a chat), or, for the leaderboard and rooms only, by a random guest id made on the device.
import { DurableObject } from 'cloudflare:workers';

const json = (o, status = 200, h = {}) =>
  new Response(JSON.stringify(o), { status, headers: { 'Content-Type': 'application/json', ...h } });

function cors(req, env) {
  const o = req.headers.get('Origin') || '', allowed = env.ORIGINS.split(',');
  const ok = allowed.includes(o) || /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(o);
  return { 'Access-Control-Allow-Origin': ok ? o : allowed[0], 'Access-Control-Allow-Headers': 'Authorization, Content-Type',
           'Access-Control-Allow-Methods': 'GET, PUT, POST, OPTIONS', 'Access-Control-Max-Age': '86400', Vary: 'Origin' };
}

// ---- who is asking: checks the Firebase ID token's signature against Google's public keys
let keys = null, keysAt = 0;
const b64 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
async function uidOf(req, env) {
  const h0 = req.headers.get('Authorization') || '';
  if (h0.startsWith('tma ')) { const u = await tgLaunch(h0.slice(4), env); return u ? 'tg:' + u.id : null; }
  if (h0.startsWith('tgg ')) { const g = await tgSession(req, env); return g ? 'tg:' + g.user : null; }
  const m = /^Bearer (.+)$/.exec(req.headers.get('Authorization') || '');
  if (!m) return null;
  if (env.TEST_AUTH === '1' && m[1].startsWith('test:')) return m[1].slice(5);   // local tests only (.dev.vars)
  const [h, p, sg] = m[1].split('.');
  if (!sg) return null;
  let head, body;
  try { head = JSON.parse(new TextDecoder().decode(b64(h))); body = JSON.parse(new TextDecoder().decode(b64(p))); } catch (e) { return null; }
  const proj = env.FIREBASE_PROJECT;
  if (head.alg !== 'RS256' || body.aud !== proj || body.iss !== 'https://securetoken.google.com/' + proj ||
      !(body.exp > Date.now() / 1000) || typeof body.sub !== 'string' || !body.sub) return null;
  if (!keys || Date.now() - keysAt > 3600e3) {
    const r = await fetch('https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com');
    if (!r.ok) return null;
    keys = (await r.json()).keys; keysAt = Date.now();
  }
  const jwk = keys.find(k => k.kid === head.kid);
  if (!jwk) return null;
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64(sg), new TextEncoder().encode(h + '.' + p));
  return ok ? body.sub : null;
}

// ---- Telegram. The bot's token is the secret BOT_TOKEN (wrangler secret put BOT_TOKEN), never in this file.
const enc = new TextEncoder(), hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
async function hmac(key, msg) {
  const k = await crypto.subtle.importKey('raw', typeof key === 'string' ? enc.encode(key) : key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return crypto.subtle.sign('HMAC', k, enc.encode(msg));
}
function same(a, b) { let d = a.length ^ b.length; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i % (b.length || 1)); return d === 0; }
// a Mini App's launch data, signed by Telegram with the bot's token; good for two days
async function tgLaunch(raw, env) {
  if (!env.BOT_TOKEN || raw.length > 8000) return null;
  const q = new URLSearchParams(raw), hash = q.get('hash') || '';
  q.delete('hash');
  const check = [...q].map(([k, v]) => k + '=' + v).sort().join('\n');
  if (!same(hex(await hmac(await hmac('WebAppData', env.BOT_TOKEN), check)), hash)) return null;
  if (!(Math.abs(Date.now() / 1000 - +q.get('auth_date')) < 2 * 86400)) return null;
  try { const u = JSON.parse(q.get('user')); return Number.isSafeInteger(u.id) ? u : null; } catch (e) { return null; }
}
const known = new Map();   // sessions never change: each is asked for once, and forgotten after an hour
async function tgSession(req, env) {
  const m = /^tgg ([a-z0-9]{24})$/.exec(req.headers.get('Authorization') || '');
  if (!m) return null;
  const k = known.get(m[1]);
  if (k && Date.now() - k.at < 36e5) return k.g;
  const g = await env.STORE.get(env.STORE.idFromName('main')).getGame(m[1]);
  if (g) { if (known.size > 500) known.clear(); known.set(m[1], { g, at: Date.now() }); }
  return g;
}
async function tg(env, method, body) {
  try {
    const r = await fetch((env.TG_API || 'https://api.telegram.org') + '/bot' + env.BOT_TOKEN + '/' + method,
      { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) });
    return await r.json();
  } catch (e) { return { ok: false, description: 'no answer' }; }   // never the error itself: the address holds the token
}
const hookKey = async env => hex(await hmac(env.BOT_TOKEN, 'button tin webhook'));
const T = {
  ru: { hi: 'Бабушкина жестянка с пуговицами. Высыпайте, сортируйте, ищите ту самую. Каждый день новое испытание на две минуты.', play: 'Играть', chat: 'Сыграть с друзьями в чате', title: 'Бабушкина жестянка' },
  en: { hi: "Grandma's button tin. Tip it out, sort it, look for the one that is missing. A new two-minute trial every day.", play: 'Play', chat: 'Play with friends in a chat', title: "Grandma's Button Tin" }
};
const words = u => /^(ru|uk|be|kk)/.test((u && u.language_code) || '') ? T.ru : T.en;
const personName = u => cleanName([u.first_name, u.last_name].filter(Boolean).join(' ')) || cleanName(u.username) || 'Player';
async function tgUpdate(up, env, store) {
  const game = env.GAME_SHORT;
  if (up.message && up.message.text && up.message.from) {
    const m = up.message, cmd = (/^\/(start|play|game)(?:@\w+)?\b/.exec(m.text) || [])[1], w = words(m.from);
    if (!cmd) return;
    if (m.chat.type !== 'private' || cmd === 'game') { await tg(env, 'sendGame', { chat_id: m.chat.id, message_thread_id: m.is_topic_message ? m.message_thread_id : undefined, game_short_name: game }); return; }
    const bot = await store.meta('bot'), rows = [[{ text: w.play, web_app: { url: env.SITE } }]];
    if (bot) rows.push([{ text: w.chat, url: 'https://t.me/' + bot + '?game=' + game }]);
    await tg(env, 'sendMessage', { chat_id: m.chat.id, text: w.hi, reply_markup: { inline_keyboard: rows } });
  } else if (up.callback_query) {
    const c = up.callback_query;
    if (c.game_short_name !== game) { await tg(env, 'answerCallbackQuery', { callback_query_id: c.id }); return; }
    let sid = '';
    for (const n of crypto.getRandomValues(new Uint8Array(24))) sid += 'abcdefghijklmnopqrstuvwxyz012345'[n % 32];
    await store.addGame(sid, { user: c.from.id, name: personName(c.from), chat: c.message ? c.message.chat.id : 0, msg: c.message ? c.message.message_id : 0, inline: c.inline_message_id || '' });
    await tg(env, 'answerCallbackQuery', { callback_query_id: c.id, url: env.SITE + '#g=' + sid });
  } else if (up.inline_query) {
    await tg(env, 'answerInlineQuery', { inline_query_id: up.inline_query.id, results: [{ type: 'game', id: 'game', game_short_name: game }] });
  }
}
// Telegram's own table under the game in a chat: one number per player there, the best trial ever
async function tgScore(env, g, best) {
  const at = g.inline ? { inline_message_id: g.inline } : { chat_id: g.chat, message_id: g.msg };
  await tg(env, 'setGameScore', { user_id: g.user, score: best, ...at });   // refused when it is no better than before, which is fine
}

const GUEST = /^[a-z0-9]{12,32}$/, DAY = /^\d{4}-\d{2}-\d{2}$/, CODE = /^[A-Z2-9]{5}$/;
const cleanName = s => String(s || '').replace(/[\u0000-\u001f<>]/g, '').trim().slice(0, 16);
// the day must be today, give or take a time zone
const nearDay = d => DAY.test(d || '') && Math.abs(Date.parse(d + 'T12:00:00Z') - Date.now()) < 40 * 3600e3;
const KINDS = ['trial', 'week', 'daily', 'total'];
const LETTERS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

export default {
  async fetch(req, env, ctx) {
    const C = cors(req, env), url = new URL(req.url), path = url.pathname;
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: C });
    try {
      const store = env.STORE.get(env.STORE.idFromName('main'));

      if (path === '/tg' && req.method === 'POST') {   // what the bot is told; only Telegram knows the key
        if (!env.BOT_TOKEN || !same(await hookKey(env), req.headers.get('X-Telegram-Bot-Api-Secret-Token') || '')) return json({ error: 'no' }, 403);
        const up = await req.json();
        ctx.waitUntil(tgUpdate(up, env, store).catch(() => {}));
        return json({ ok: true });
      }
      if (path === '/tg/setup' && req.method === 'GET') {   // points the bot at this server; safe to repeat, once a minute at most
        if (!env.BOT_TOKEN) return json({ error: 'BOT_TOKEN is not set' }, 503);
        if (!(await store.once('setup', 60000))) return json({ error: 'just done, wait a minute' }, 429);
        const me = await tg(env, 'getMe');
        if (!me.ok) return json({ error: 'Telegram does not accept the token' }, 502);
        await store.setMeta('bot', me.result.username);
        const said = r => r.ok ? 'ok' : String(r.description || 'failed');
        return json({ bot: '@' + me.result.username, inline: !!me.result.supports_inline_queries,
          webhook: said(await tg(env, 'setWebhook', { url: url.origin + '/tg', secret_token: await hookKey(env), allowed_updates: ['message', 'callback_query', 'inline_query'] })),
          button: said(await tg(env, 'setChatMenuButton', { menu_button: { type: 'web_app', text: 'Играть', web_app: { url: env.SITE } } })),
          commands: said(await tg(env, 'setMyCommands', { commands: [{ command: 'play', description: 'Играть' }, { command: 'game', description: 'Игра для чата с таблицей' }] })) });
      }
      if (path === '/me' && req.method === 'GET') {   // a game opened from a chat asks whose it is
        const g = await tgSession(req, env);
        return g ? json({ uid: 'tg:' + g.user, name: g.name }, 200, C) : json({ error: 'sign in' }, 401, C);
      }

      if (path === '/save') {
        const uid = await uidOf(req, env);
        if (!uid) return json({ error: 'sign in' }, 401, C);
        if (req.method === 'GET') {
          const s = await store.getSave(uid);
          return s ? json(s, 200, C) : json({ error: 'none' }, 404, C);
        }
        if (req.method === 'PUT') {
          const raw = await req.text();
          if (raw.length > 300000) return json({ error: 'too big' }, 413, C);
          const b = JSON.parse(raw);
          for (const k of ['main', 'daily', 'album']) if (typeof b[k] !== 'string') return json({ error: 'bad save' }, 400, C);
          await store.putSave(uid, JSON.stringify({ main: b.main, daily: b.daily, album: b.album }), Math.floor(+b.t) || Date.now());
          return json({ ok: true }, 200, C);
        }
      }

      if (path === '/scores' && req.method === 'GET') {
        const day = url.searchParams.get('day') || '';
        if (!DAY.test(day)) return json({ error: 'bad day' }, 400, C);
        return json(await store.scores(day, url.searchParams.get('me') || ''), 200, C);
      }
      if (path === '/score' && req.method === 'POST') {
        const b = await req.json(), uid = await uidOf(req, env);
        const who = uid ? 'u:' + uid : GUEST.test(b.guest || '') ? 'g:' + b.guest : null;
        const time = Math.floor(+b.time), miss = Math.floor(+b.miss), name = cleanName(b.name);
        if (!who || !nearDay(b.day) || !(time >= 30 && time <= 36000) || !(miss >= 0 && miss <= 9999) || !name) return json({ error: 'bad score' }, 400, C);
        return json(await store.postScore(b.day, who, name, time, miss, uid && GUEST.test(b.guest || '') ? 'g:' + b.guest : ''), 200, C);
      }

      // the leaderboards: today's trial, the week's trials added up, the tin of the day, buttons sorted ever
      if (path === '/board' && (req.method === 'GET' || req.method === 'POST')) {
        const post = req.method === 'POST', b = post ? await req.json() : Object.fromEntries(url.searchParams);
        const uid = await uidOf(req, env), guest = GUEST.test(b.guest || '') ? 'g:' + b.guest : '', who = uid ? 'u:' + uid : guest;
        if (!KINDS.includes(b.kind) || !DAY.test(b.day || '')) return json({ error: 'bad board' }, 400, C);
        if (post) {
          const name = cleanName(b.name), v = Math.floor(+b.v);
          if (!who || !name || !nearDay(b.day)) return json({ error: 'bad score' }, 400, C);
          if (!(b.kind === 'trial' && v >= 1 && v <= 3100) && !(b.kind === 'total' && v >= 1 && v <= 1e7)) return json({ error: 'bad score' }, 400, C);
          const { best, table } = await store.postBoard(b.kind, b.day, who, name, v, uid ? guest : '');   // one call to the store, not two
          const g = b.kind === 'trial' && await tgSession(req, env);
          if (g && env.BOT_TOKEN) ctx.waitUntil(tgScore(env, g, best));
          return json(table, 200, C);
        }
        return json(await store.board(b.kind, b.day, who), 200, C);
      }

      if (path === '/room' && req.method === 'POST') {
        for (let tries = 0; tries < 6; tries++) {
          let code = '';
          for (const n of crypto.getRandomValues(new Uint8Array(5))) code += LETTERS[n % LETTERS.length];
          const seed = crypto.getRandomValues(new Uint32Array(1))[0] & 0x7fffffff;
          if (await env.ROOM.get(env.ROOM.idFromName(code)).init({ seed, tin: 6 + seed % 45 })) return json({ code }, 200, C);
        }
        return json({ error: 'busy' }, 503, C);
      }
      const rm = /^\/room\/([A-Za-z0-9]{5})$/.exec(path);
      if (rm && req.method === 'GET') {
        const code = rm[1].toUpperCase();
        if (!CODE.test(code)) return json({ error: 'no room' }, 404, C);
        const room = env.ROOM.get(env.ROOM.idFromName(code));
        if (req.headers.get('Upgrade') === 'websocket') return room.fetch(req);
        return (await room.exists()) ? json({ ok: true }, 200, C) : json({ error: 'no room' }, 404, C);
      }
      return json({ error: 'not found' }, 404, C);
    } catch (e) {
      return json({ error: 'server' }, 500, C);
    }
  }
};

export class Store extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec('CREATE TABLE IF NOT EXISTS saves (uid TEXT PRIMARY KEY, data TEXT NOT NULL, t INTEGER NOT NULL)');
    this.sql.exec('DROP TABLE IF EXISTS scores');   // the first table, which only ever held test rows
    this.sql.exec('CREATE TABLE IF NOT EXISTS daily_scores (day TEXT NOT NULL, who TEXT NOT NULL, name TEXT NOT NULL, time INTEGER NOT NULL, miss INTEGER NOT NULL, PRIMARY KEY (day, who))');
    this.sql.exec('CREATE TABLE IF NOT EXISTS trial_scores (day TEXT NOT NULL, who TEXT NOT NULL, name TEXT NOT NULL, pts INTEGER NOT NULL, PRIMARY KEY (day, who))');
    this.sql.exec('CREATE TABLE IF NOT EXISTS bests (who TEXT PRIMARY KEY, pts INTEGER NOT NULL)');   // the best trial ever
    this.sql.exec('CREATE TABLE IF NOT EXISTS games (sid TEXT PRIMARY KEY, data TEXT NOT NULL, t INTEGER NOT NULL)');   // opened from a chat
    this.sql.exec('CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)');
    this.sql.exec('CREATE TABLE IF NOT EXISTS totals (who TEXT PRIMARY KEY, name TEXT NOT NULL, n INTEGER NOT NULL, t INTEGER NOT NULL)');
    this.sql.exec('DROP INDEX IF EXISTS totals_n');   // cost a write with every total and is no longer read
    this.sql.exec('CREATE TABLE IF NOT EXISTS tables (k TEXT PRIMARY KEY, v TEXT NOT NULL)');
    this.mem = new Map(); this.ver = 0; this.wk = null; this.swept = '';
  }
  // ---- Tables. A whole ranked table is also kept as one row, because reading is counted by the row:
  // showing it then costs one row read instead of one per player. While the store is awake it is in memory.
  // The rows per player stay the truth; a missing packed row is rebuilt from them.
  tab(kind, day) {
    const k = kind === 'total' ? 'total' : kind + ' ' + day;
    let t = this.mem.get(k);
    if (t) return t;
    const r = this.sql.exec('SELECT v FROM tables WHERE k = ?', k).toArray()[0];
    if (r) t = JSON.parse(r.v).map(([who, name, v, x]) => ({ who, name, v, x }));
    else {
      t = (kind === 'trial' ? this.sql.exec('SELECT who, name, pts AS v, 0 AS x FROM trial_scores WHERE day = ?', day)
        : kind === 'daily' ? this.sql.exec('SELECT who, name, time AS v, miss AS x FROM daily_scores WHERE day = ?', day)
        : this.sql.exec('SELECT who, name, n AS v, 0 AS x FROM totals')).toArray();
      this.rank(kind, t);
      if (t.length) this.pack(k, t);
    }
    if (this.mem.size > 40) this.mem.clear();
    this.mem.set(k, t);
    return t;
  }
  rank(kind, t) {
    const by = kind === 'daily' ? (a, b) => a.v - b.v || a.x - b.x : (a, b) => b.v - a.v;
    return t.sort((a, b) => by(a, b) || (a.who < b.who ? -1 : a.who > b.who ? 1 : 0));
  }
  pack(k, t) {
    const v = JSON.stringify(t.map(r => [r.who, r.name, r.v, r.x]));
    if (v.length < 600000) this.sql.exec('INSERT INTO tables (k, v) VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v', k, v);
    else this.sql.exec('DELETE FROM tables WHERE k = ?', k);   // too long for one row: read it from the players' rows
  }
  // puts a player's line into a table and drops the line they had as a guest
  setRow(kind, day, row, guest) {
    const k = kind === 'total' ? 'total' : kind + ' ' + day, t = this.tab(kind, day).filter(r => r.who !== row.who && r.who !== guest);
    t.push(row); this.rank(kind, t);
    this.mem.set(k, t); this.ver++; this.pack(k, t);
  }
  sweep() {   // forget what is older than 40 days, once a day
    const d = new Date().toISOString().slice(0, 10);
    if (this.swept === d) return;
    this.swept = d;
    if (this.meta('swept') === d) return;
    this.setMeta('swept', d);
    for (const t of ['trial', 'daily']) {
      this.sql.exec('DELETE FROM ' + t + "_scores WHERE day < date('now', '-40 days')");
      this.sql.exec("DELETE FROM tables WHERE k >= ? AND k < ? || date('now', '-40 days')", t + ' ', t + ' ');
    }
    this.sql.exec('DELETE FROM games WHERE t < ?', Date.now() - 2 * 864e5);
  }
  meta(k) { const r = this.sql.exec('SELECT v FROM meta WHERE k = ?', k).toArray()[0]; return r ? r.v : ''; }
  setMeta(k, v) { this.sql.exec('INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v', k, String(v)); }
  once(k, ms) { if (Date.now() - +this.meta('at ' + k) < ms) return false; this.setMeta('at ' + k, Date.now()); return true; }
  addGame(sid, g) {
    this.sweep();
    this.sql.exec('INSERT INTO games (sid, data, t) VALUES (?, ?, ?)', sid, JSON.stringify(g), Date.now());
  }
  getGame(sid) {
    const r = this.sql.exec('SELECT data FROM games WHERE sid = ? AND t > ?', sid, Date.now() - 2 * 864e5).toArray()[0];
    return r ? JSON.parse(r.data) : null;
  }
  getSave(uid) {
    const r = this.sql.exec('SELECT data, t FROM saves WHERE uid = ?', uid).toArray()[0];
    return r ? { ...JSON.parse(r.data), t: r.t } : null;
  }
  putSave(uid, data, t) {
    this.sql.exec('INSERT INTO saves (uid, data, t) VALUES (?, ?, ?) ON CONFLICT (uid) DO UPDATE SET data = excluded.data, t = excluded.t', uid, data, t);
  }
  // a player keeps their best time of the day; the name follows the latest post
  // `guest` is the same player's row from before they signed in: it is folded into the account's.
  // A post that changes nothing writes nothing.
  addScore(day, who, name, time, miss, guest) {
    const t = this.tab('daily', day), old = t.find(r => r.who === who), g = guest ? t.find(r => r.who === guest) : null;
    for (const r of [g, old]) if (r && r.v <= time) { if (r.v < time || r === old) miss = r.x; time = r.v; }
    if (old && !g && old.name === name && old.v === time && old.x === miss) return;
    this.sweep();
    if (g) this.sql.exec('DELETE FROM daily_scores WHERE day = ? AND who = ?', day, guest);
    this.sql.exec(`INSERT INTO daily_scores (day, who, name, time, miss) VALUES (?, ?, ?, ?, ?)
      ON CONFLICT (day, who) DO UPDATE SET name = excluded.name, time = excluded.time, miss = excluded.miss`, day, who, name, time, miss);
    this.setRow('daily', day, { who, name, v: time, x: miss }, guest);
  }
  // returns the player's best trial ever
  addTrial(day, who, name, pts, guest) {
    const t = this.tab('trial', day), old = t.find(r => r.who === who), g = guest ? t.find(r => r.who === guest) : null;
    const top = Math.max(pts, old ? old.v : 0, g ? g.v : 0);
    if (!old || g || old.name !== name || old.v !== top) {
      this.sweep();
      if (g) this.sql.exec('DELETE FROM trial_scores WHERE day = ? AND who = ?', day, guest);
      this.sql.exec('INSERT INTO trial_scores (day, who, name, pts) VALUES (?, ?, ?, ?) ON CONFLICT (day, who) DO UPDATE SET name = excluded.name, pts = excluded.pts', day, who, name, top);
      this.setRow('trial', day, { who, name, v: top, x: 0 }, guest);
    }
    const of = w => { const r = this.sql.exec('SELECT pts FROM bests WHERE who = ?', w).toArray()[0]; return r ? r.pts : 0; };
    const had = of(who), was = guest ? of(guest) : 0, best = Math.max(top, had, was);
    if (was) this.sql.exec('DELETE FROM bests WHERE who = ?', guest);
    if (best > had) this.sql.exec('INSERT INTO bests (who, pts) VALUES (?, ?) ON CONFLICT (who) DO UPDATE SET pts = excluded.pts', who, best);
    return best;
  }
  // buttons sorted ever. The count comes from the player's device, so it may only grow as fast as hands can sort
  addTotal(who, name, n, guest) {
    const t = this.tab('total'), line = t.find(r => r.who === who), g = guest ? t.find(r => r.who === guest) : null;
    if (line && !g && line.name === name && n <= line.v) return;
    const now = Date.now(), old = this.sql.exec('SELECT n, t FROM totals WHERE who = ?', who).toArray()[0];
    n = Math.max(old ? old.n : 0, Math.min(n, old ? old.n + 200 + Math.floor((now - old.t) / 1000) : 60000));
    if (g) this.sql.exec('DELETE FROM totals WHERE who = ?', guest);
    this.sql.exec('INSERT INTO totals (who, name, n, t) VALUES (?, ?, ?, ?) ON CONFLICT (who) DO UPDATE SET name = excluded.name, n = excluded.n, t = excluded.t', who, name, n, now);
    this.setRow('total', '', { who, name, v: n, x: 0 }, guest);
  }
  // Monday to Sunday added up; the name is the one used last, x is on how many days
  week(day) {
    const d = Date.parse(day + 'T00:00:00Z'), mon = d - ((new Date(d).getUTCDay() + 6) % 7) * 864e5;
    if (this.wk && this.wk.mon === mon && this.wk.ver === this.ver) return this.wk.t;
    const sum = new Map();
    for (let i = 0; i < 7; i++) for (const r of this.tab('trial', new Date(mon + i * 864e5).toISOString().slice(0, 10))) {
      const o = sum.get(r.who) || { who: r.who, name: '', v: 0, x: 0 };
      o.name = r.name; o.v += r.v; o.x++; sum.set(r.who, o);
    }
    const t = this.rank('week', [...sum.values()]);
    this.wk = { mon, ver: this.ver, t };
    return t;
  }
  // the first twenty, how many there are, and where the asker stands: v is what is ranked, x a detail beside it
  board(kind, day, who) {
    const t = kind === 'week' ? this.week(day) : this.tab(kind, day), i = who ? t.findIndex(r => r.who === who) : -1;
    return { kind, total: t.length, me: i + 1, mine: i < 0 ? null : { v: t[i].v, x: t[i].x }, top: t.slice(0, 20).map((r, j) => ({ name: r.name, v: r.v, x: r.x, me: j === i })) };
  }
  postBoard(kind, day, who, name, v, guest) {
    const best = kind === 'trial' ? this.addTrial(day, who, name, v, guest) : (this.addTotal(who, name, v, guest), 0);
    return { best, table: this.board(kind, day, who) };
  }
  scores(day, who) {
    const t = this.tab('daily', day), me = t.findIndex(r => r.who === who || r.who === 'g:' + who);
    return { total: t.length, me: me + 1, top: t.slice(0, 20).map((r, i) => ({ name: r.name, time: r.v, miss: r.x, me: i === me })) };
  }
  postScore(day, who, name, time, miss, guest) { this.addScore(day, who, name, time, miss, guest); return this.scores(day, who); }
}

// Rooms forget themselves six hours after they were made.
export class Room extends DurableObject {
  // One tin for everyone. The server owns the pile: it hands out the next button to whoever asks,
  // so no button is dealt twice; it passes each sorted button on to the others, and it calls the
  // tin finished when the pile is empty, the garment is sewn and nobody holds a button.
  async init(cfg) {
    if (await this.ctx.storage.get('cfg')) return false;
    this.r = {};
    await this.put({ cfg, players: {}, startAt: 0, host: '', next: 0, sewn: 0, done: 0 });
    await this.ctx.storage.setAlarm(Date.now() + 6 * 3600e3);
    return true;
  }
  async exists() { return !!(await this.room()).cfg; }
  // the room, read from storage once per waking. What a player holds and has counted rides on their socket
  // (which outlives a nap for free) and is stored only when they leave; `gone` is a socket that has just closed
  async room(gone) {
    if (!this.r) {
      const r = Object.fromEntries(await this.ctx.storage.get(['cfg', 'players', 'startAt', 'host', 'next', 'sewn', 'done']));
      for (const w of (gone ? [gone] : []).concat(this.ctx.getWebSockets().filter(w => w !== gone))) { const a = w.deserializeAttachment() || {}, p = r.players && r.players[a.id]; if (p && 'n' in a) { p.n = a.n; p.miss = a.miss; p.hold = a.hold; } }
      this.r = r;
    }
    return this.r;
  }
  async put(o) { Object.assign(this.r, o); await this.ctx.storage.put(o); }
  note(id) { const p = this.r.players[id]; for (const w of this.ctx.getWebSockets(id)) w.serializeAttachment({ id, n: p.n, miss: p.miss, hold: p.hold }); }
  async alarm() {
    for (const ws of this.ctx.getWebSockets()) try { ws.close(1000, 'room closed'); } catch (e) {}
    await this.ctx.storage.deleteAll();
    this.r = null;
  }
  async fetch(req) {
    const st = await this.room();
    if (!st.cfg) return new Response('no room', { status: 404 });
    const q = new URL(req.url).searchParams, id = q.get('id') || '', name = cleanName(q.get('name')) || '?';
    if (!GUEST.test(id)) return new Response('bad id', { status: 400 });
    const players = st.players;
    if (!players[id] && Object.keys(players).length >= 6) return new Response('full', { status: 409 });
    for (const old of this.ctx.getWebSockets(id)) try { old.close(1000, 'replaced'); } catch (e) {}   // same player, new tab
    const pair = new WebSocketPair();
    this.ctx.acceptWebSocket(pair[1], [id]);
    pair[1].serializeAttachment({ id });
    const was = players[id];
    players[id] = Object.assign(was || { n: 0, miss: 0, hold: 0 }, { name });
    this.note(id);
    const put = { players };
    if (!st.host) put.host = id;
    await this.put(put);
    this.tell();
    return new Response(null, { status: 101, webSocket: pair[0] });
  }
  online(gone) { return new Set(this.ctx.getWebSockets().filter(w => w !== gone).map(w => (w.deserializeAttachment() || {}).id)); }
  // true when the shared tin is finished; stamps the time once
  async finish(gone) {
    const st = this.r, startAt = st.startAt || 0, total = (st.cfg || {}).total || 155;
    if (!startAt || st.done || (st.next || 0) < total || !st.sewn) return;
    const on = this.online(gone);
    if (Object.entries(st.players).some(([id, p]) => p.hold && on.has(id))) return;
    await this.put({ done: Math.max(1, Date.now() - startAt) });
  }
  tell(gone) {
    const st = this.r;
    const socks = this.ctx.getWebSockets().filter(w => w !== gone), on = this.online(gone), all = st.players || {};
    const players = Object.entries(all).map(([id, p]) => ({ id, name: p.name, n: p.n || 0, miss: p.miss || 0, on: on.has(id) }));
    const next = st.next || 0, total = (st.cfg || {}).total || 155;
    // the pile is empty and nobody has the garment's button in hand: someone left with it
    const lost = !!st.startAt && next >= total && !st.sewn && !Object.entries(all).some(([id, p]) => p.hold && on.has(id));
    const msg = JSON.stringify({ t: 'state', cfg: st.cfg, startAt: st.startAt || 0, now: Date.now(), host: st.host,
                                 next, sewn: st.sewn ? 1 : 0, done: st.done || 0, lost, players });
    for (const w of socks) try { w.send(msg); } catch (e) {}
  }
  async webSocketMessage(ws, raw) {
    let m; try { m = JSON.parse(raw); } catch (e) { return; }
    if (!m || typeof m !== 'object') return;
    const id = (ws.deserializeAttachment() || {}).id, st = await this.room();
    const players = st.players || {}, me = players[id], startAt = st.startAt || 0, cfg = st.cfg;
    if (!me || !cfg) return;
    const total = cfg.total || 155, running = startAt && Date.now() >= startAt - 250 && !st.done;
    const int = (v, max) => Math.max(0, Math.min(max, Math.floor(+v) || 0));
    if (m.t === 'start' && id === st.host && !startAt) {
      await this.put({ startAt: Date.now() + 5000 });
    } else if (m.t === 'take') {
      const next = st.next || 0;
      if (!running || me.hold || next >= total) { try { ws.send(JSON.stringify({ t: 'take', i: -1, next })); } catch (e) {} return; }
      me.hold = 1; this.note(id);
      await this.put({ next: next + 1 });
      try { ws.send(JSON.stringify({ t: 'take', i: next, next: next + 1 })); } catch (e) {}
    } else if (m.t === 'st' && startAt) {          // what I have in hand, and my own count
      const hold = m.free ? 0 : 1, n = int(m.n, 999), miss = int(m.miss, 9999);
      if (hold === (me.hold ? 1 : 0) && n === me.n && miss === me.miss) return;
      me.hold = hold; me.n = n; me.miss = miss; this.note(id);
      await this.finish();
    } else if (m.t === 'put' && running) {          // a button went into a jar: the others see it land
      const b = m.b || {};
      const out = JSON.stringify({ t: 'put', by: id, jar: int(m.jar, 9), b: { c: int(b.c, 9), s: int(b.s, 9), h: int(b.h, 9), m: int(b.m, 9), p: int(b.p, 99), f: int(b.f, 99), w: int(b.w, 999) } });
      for (const w of this.ctx.getWebSockets()) if (w !== ws) try { w.send(out); } catch (e) {}
      return;
    } else if (m.t === 'sewn' && startAt && !st.sewn) {
      await this.put({ sewn: 1 });
      await this.finish();
    } else if (m.t === 'again' && id === st.host && startAt) {   // another tin for the same people
      const seed = crypto.getRandomValues(new Uint32Array(1))[0] & 0x7fffffff;
      for (const k in players) { const p = players[k]; p.n = 0; p.miss = 0; p.hold = 0; this.note(k); }
      await this.put({ cfg: { seed, tin: 6 + seed % 45 }, players, startAt: 0, next: 0, sewn: 0, done: 0 });
    } else if (m.t !== 'hi') return;
    this.tell();
  }
  async left(ws) {
    const st = await this.room(ws);
    if (st.cfg) { await this.put({ players: st.players }); await this.finish(ws); }
    this.tell(ws);
  }
  async webSocketClose(ws, code) { try { ws.close(code === 1005 || code === 1006 ? 1000 : code, 'bye'); } catch (e) {} await this.left(ws); }
  async webSocketError(ws) { await this.left(ws); }
}
