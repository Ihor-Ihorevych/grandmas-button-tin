// Grandma's Button Tin: the server. One Worker, two kinds of Durable Object:
//   Store - a single object holding every player's save and the daily leaderboard (SQLite)
//   Room  - one object per race room, holding its WebSocket connections
// Players are identified by the Google sign-in token the game already has (verified here),
// or, for the leaderboard and rooms only, by a random guest id made on the device.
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

const GUEST = /^[a-z0-9]{12,32}$/, DAY = /^\d{4}-\d{2}-\d{2}$/, CODE = /^[A-Z2-9]{5}$/;
const cleanName = s => String(s || '').replace(/[\u0000-\u001f<>]/g, '').trim().slice(0, 16);
const LETTERS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

export default {
  async fetch(req, env) {
    const C = cors(req, env), url = new URL(req.url), path = url.pathname;
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: C });
    try {
      const store = env.STORE.get(env.STORE.idFromName('main'));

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
        // the day must be today, give or take a time zone
        const near = DAY.test(b.day || '') && Math.abs(Date.parse(b.day + 'T12:00:00Z') - Date.now()) < 40 * 3600e3;
        if (!who || !near || !(time >= 30 && time <= 36000) || !(miss >= 0 && miss <= 9999) || !name) return json({ error: 'bad score' }, 400, C);
        await store.addScore(b.day, who, name, time, miss);
        return json(await store.scores(b.day, who), 200, C);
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
  }
  getSave(uid) {
    const r = this.sql.exec('SELECT data, t FROM saves WHERE uid = ?', uid).toArray()[0];
    return r ? { ...JSON.parse(r.data), t: r.t } : null;
  }
  putSave(uid, data, t) {
    this.sql.exec('INSERT INTO saves (uid, data, t) VALUES (?, ?, ?) ON CONFLICT (uid) DO UPDATE SET data = excluded.data, t = excluded.t', uid, data, t);
  }
  // a player keeps their best time of the day; the name follows the latest post
  addScore(day, who, name, time, miss) {
    this.sql.exec(`INSERT INTO daily_scores (day, who, name, time, miss) VALUES (?, ?, ?, ?, ?)
      ON CONFLICT (day, who) DO UPDATE SET name = excluded.name,
        miss = CASE WHEN excluded.time < daily_scores.time THEN excluded.miss ELSE daily_scores.miss END,
        time = MIN(daily_scores.time, excluded.time)`, day, who, name, time, miss);
    this.sql.exec("DELETE FROM daily_scores WHERE day < date('now', '-40 days')");
  }
  scores(day, who) {
    const rows = this.sql.exec('SELECT who, name, time, miss FROM daily_scores WHERE day = ? ORDER BY time, miss LIMIT 200', day).toArray();
    const me = rows.findIndex(r => r.who === who || r.who === 'g:' + who);
    return { total: rows.length, me: me + 1, top: rows.slice(0, 20).map((r, i) => ({ name: r.name, time: r.time, miss: r.miss, me: i === me })) };
  }
}

// A race: everyone in the room gets the same tin and starts together; the server only passes
// progress around and keeps the clock. Rooms forget themselves six hours after they were made.
export class Room extends DurableObject {
  async init(cfg) {
    if (await this.ctx.storage.get('cfg')) return false;
    await this.ctx.storage.put({ cfg, players: {}, startAt: 0, host: '' });
    await this.ctx.storage.setAlarm(Date.now() + 6 * 3600e3);
    return true;
  }
  async exists() { return !!(await this.ctx.storage.get('cfg')); }
  async alarm() {
    for (const ws of this.ctx.getWebSockets()) try { ws.close(1000, 'room closed'); } catch (e) {}
    await this.ctx.storage.deleteAll();
  }
  async fetch(req) {
    const st = await this.ctx.storage.get(['cfg', 'players', 'host']);
    if (!st.get('cfg')) return new Response('no room', { status: 404 });
    const q = new URL(req.url).searchParams, id = q.get('id') || '', name = cleanName(q.get('name')) || '?';
    if (!GUEST.test(id)) return new Response('bad id', { status: 400 });
    const players = st.get('players');
    if (!players[id] && Object.keys(players).length >= 6) return new Response('full', { status: 409 });
    for (const old of this.ctx.getWebSockets(id)) try { old.close(1000, 'replaced'); } catch (e) {}   // same player, new tab
    const pair = new WebSocketPair();
    this.ctx.acceptWebSocket(pair[1], [id]);
    pair[1].serializeAttachment({ id });
    players[id] = Object.assign(players[id] || { next: 0, miss: 0, done: 0 }, { name });
    const put = { players };
    if (!st.get('host')) put.host = id;
    await this.ctx.storage.put(put);
    await this.tell();
    return new Response(null, { status: 101, webSocket: pair[0] });
  }
  async tell(gone) {
    const st = await this.ctx.storage.get(['cfg', 'players', 'startAt', 'host']);
    const socks = this.ctx.getWebSockets().filter(w => w !== gone), on = new Set(socks.map(w => (w.deserializeAttachment() || {}).id));
    const players = Object.entries(st.get('players') || {}).map(([id, p]) => ({ id, name: p.name, next: p.next, miss: p.miss, done: p.done, on: on.has(id) }));
    const msg = JSON.stringify({ t: 'state', cfg: st.get('cfg'), startAt: st.get('startAt') || 0, now: Date.now(), host: st.get('host'), players });
    for (const w of socks) try { w.send(msg); } catch (e) {}
  }
  async webSocketMessage(ws, raw) {
    let m; try { m = JSON.parse(raw); } catch (e) { return; }
    const id = (ws.deserializeAttachment() || {}).id;
    const st = await this.ctx.storage.get(['cfg', 'players', 'startAt', 'host']);
    const players = st.get('players') || {}, me = players[id], startAt = st.get('startAt') || 0;
    if (!me || !st.get('cfg')) return;
    if (m.t === 'start' && id === st.get('host') && !startAt) {
      await this.ctx.storage.put('startAt', Date.now() + 5000);
    } else if (m.t === 'prog' && startAt && !me.done) {
      me.next = Math.max(me.next, Math.min(999, Math.floor(+m.next) || 0)); me.miss = Math.min(9999, Math.floor(+m.miss) || 0);
      await this.ctx.storage.put('players', players);
    } else if (m.t === 'done' && startAt && !me.done && Date.now() > startAt) {
      me.done = Date.now() - startAt; me.miss = Math.min(9999, Math.floor(+m.miss) || 0);
      await this.ctx.storage.put('players', players);
    } else if (m.t === 'again' && id === st.get('host') && startAt) {   // a rematch: a new tin for the same people
      const seed = crypto.getRandomValues(new Uint32Array(1))[0] & 0x7fffffff;
      for (const p of Object.values(players)) { p.next = 0; p.miss = 0; p.done = 0; }
      await this.ctx.storage.put({ cfg: { seed, tin: 6 + seed % 45 }, players, startAt: 0 });
    } else if (m.t !== 'hi') return;
    await this.tell();
  }
  async webSocketClose(ws, code) { try { ws.close(code === 1005 || code === 1006 ? 1000 : code, 'bye'); } catch (e) {} await this.tell(ws); }
  async webSocketError(ws) { await this.tell(ws); }
}
