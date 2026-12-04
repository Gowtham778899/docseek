'use strict';
// DocSeek backend: zero dependencies. Run with `node server.js`.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'db.json');
const PUBLIC = path.join(__dirname, 'public');
const MAX_BODY = 40 * 1024 * 1024;
const SESSION_MS = 30 * 24 * 3600 * 1000;

/* ---------- tiny JSON database (atomic writes) ---------- */
fs.mkdirSync(DATA_DIR, { recursive: true });
let db = { users: {}, data: {}, sessions: {} };
try { db = Object.assign(db, JSON.parse(fs.readFileSync(DB_FILE, 'utf8'))); } catch (e) { /* first run */ }
let dirty = false, writing = false;
function markDirty() { dirty = true; }
setInterval(flushDb, 1000).unref();
function flushDb() {
  if (!dirty || writing) return;
  dirty = false; writing = true;
  const tmp = DB_FILE + '.tmp';
  fs.writeFile(tmp, JSON.stringify(db), err => {
    if (err) { dirty = true; writing = false; return console.error('db write failed', err.message); }
    fs.rename(tmp, DB_FILE, e2 => { if (e2) { dirty = true; console.error('db rename failed', e2.message); } writing = false; });
  });
}
function flushSync() { try { fs.writeFileSync(DB_FILE, JSON.stringify(db)); } catch (e) { /* ignore */ } }
['SIGINT', 'SIGTERM'].forEach(s => process.on(s, () => { flushSync(); process.exit(0); }));

/* ---------- passwords & sessions ---------- */
function hashPw(pw, salt) { return crypto.scryptSync(pw, salt, 64).toString('hex'); }
function makeUser(name, pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  return { name, salt, hash: hashPw(pw, salt), created: Date.now() };
}
function checkPw(rec, pw) {
  const a = Buffer.from(hashPw(pw, rec.salt), 'hex'), b = Buffer.from(rec.hash, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
if (!db.users.demo) { db.users.demo = makeUser('Demo Explorer', 'demo123'); markDirty(); }

function newSession(u) {
  const tok = crypto.randomBytes(32).toString('hex');
  db.sessions[tok] = { u, exp: Date.now() + SESSION_MS };
  markDirty();
  return tok;
}
function cookieOf(req, name) {
  const m = (req.headers.cookie || '').split(/;\s*/).find(c => c.startsWith(name + '='));
  return m ? m.slice(name.length + 1) : null;
}
function sessionUser(req) {
  const t = cookieOf(req, 'ds_sid'), s = t && db.sessions[t];
  if (!s) return null;
  if (s.exp < Date.now()) { delete db.sessions[t]; markDirty(); return null; }
  return s.u;
}
function setCookie(req, res, val, maxAgeSec) {
  const secure = (req.headers['x-forwarded-proto'] || '').includes('https') ? '; Secure' : '';
  res.setHeader('Set-Cookie', `ds_sid=${val}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSec}${secure}`);
}

/* ---------- login rate limit (per IP) ---------- */
const fails = new Map();
function ipOf(req) { return (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim(); }
function blocked(ip) { const f = fails.get(ip); return f && f.n >= 10 && Date.now() - f.t < 15 * 60 * 1000; }
function noteFail(ip) { const f = fails.get(ip); fails.set(ip, f && Date.now() - f.t < 15 * 60 * 1000 ? { n: f.n + 1, t: f.t } : { n: 1, t: Date.now() }); }

/* ---------- helpers ---------- */
function send(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(body);
}
function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => {
      size += c.length;
      if (size > MAX_BODY) { reject(Object.assign(new Error('Payload too large'), { code: 413 })); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); } catch (e) { reject(Object.assign(new Error('Invalid JSON'), { code: 400 })); } });
    req.on('error', reject);
  });
}
const str = (v, max) => String(v == null ? '' : v).slice(0, max);
const num = v => (Number.isFinite(+v) ? +v : 0);

function cleanData(d) {
  d = d && typeof d === 'object' ? d : {};
  const docs = (Array.isArray(d.docs) ? d.docs : []).slice(0, 60).map(x => ({
    id: str(x.id, 40), name: str(x.name, 200), text: str(x.text, 8 * 1024 * 1024), size: num(x.size),
    status: ['ok', 'empty', 'error'].includes(x.status) ? x.status : 'error', error: str(x.error, 200), addedAt: num(x.addedAt)
  }));
  const history = (Array.isArray(d.history) ? d.history : []).slice(0, 50).map(h => ({ q: str(h.q, 200), at: num(h.at), count: num(h.count) }));
  return { docs, history, searches: num(d.searches), seeded: !!d.seeded };
}

/* ---------- API ---------- */
async function api(req, res, url) {
  const ip = ipOf(req);
  if (url === '/api/health') return send(res, 200, { ok: true });

  if (url === '/api/register' && req.method === 'POST') {
    const b = await readJson(req);
    const u = str(b.username, 40).trim().toLowerCase(), p = str(b.password, 200), name = str(b.name, 40).trim();
    if (!/^[a-z0-9_.-]{3,20}$/.test(u)) return send(res, 400, { error: 'Username: 3 to 20 letters, numbers, _ . or -' });
    if (p.length < 6) return send(res, 400, { error: 'Password must be at least 6 characters' });
    if (!name) return send(res, 400, { error: 'Please enter a display name' });
    if (db.users[u]) return send(res, 409, { error: 'That username is already taken' });
    if (Object.keys(db.users).length >= 2000) return send(res, 503, { error: 'Sign-ups are closed' });
    db.users[u] = makeUser(name, p); markDirty();
    return send(res, 201, { ok: true });
  }

  if (url === '/api/login' && req.method === 'POST') {
    if (blocked(ip)) return send(res, 429, { error: 'Too many attempts. Try again in a few minutes.' });
    const b = await readJson(req);
    const u = str(b.username, 40).trim().toLowerCase(), rec = db.users[u];
    if (!rec || !checkPw(rec, str(b.password, 200))) { noteFail(ip); return send(res, 401, { error: 'Wrong username or password' }); }
    setCookie(req, res, newSession(u), SESSION_MS / 1000);
    return send(res, 200, { username: u, name: rec.name, data: db.data[u] || null });
  }

  if (url === '/api/logout' && req.method === 'POST') {
    const t = cookieOf(req, 'ds_sid'); if (t && db.sessions[t]) { delete db.sessions[t]; markDirty(); }
    setCookie(req, res, '', 0);
    return send(res, 200, { ok: true });
  }

  const me = sessionUser(req);
  if (!me) return send(res, 401, { error: 'Not signed in' });

  if (url === '/api/me' && req.method === 'GET') return send(res, 200, { username: me, name: db.users[me].name, data: db.data[me] || null });
  if (url === '/api/data' && req.method === 'PUT') {
    db.data[me] = cleanData(await readJson(req)); markDirty();
    return send(res, 200, { ok: true });
  }
  return send(res, 404, { error: 'Not found' });
}

/* ---------- static files ---------- */
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.json': 'application/json' };
function serveStatic(req, res, url) {
  let p = decodeURIComponent(url.split('?')[0]);
  if (p === '/') p = '/index.html';
  const file = path.normalize(path.join(PUBLIC, p));
  if (!file.startsWith(PUBLIC + path.sep)) { res.writeHead(403); return res.end('Forbidden'); }
  fs.readFile(file, (err, buf) => {
    if (err) { res.writeHead(404, { 'Content-Type': 'text/plain' }); return res.end('Not found'); }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-cache' });
    res.end(buf);
  });
}

http.createServer(async (req, res) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'same-origin');
  const url = req.url || '/';
  try {
    if (url.startsWith('/api/')) return await api(req, res, url.split('?')[0]);
    if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405); return res.end(); }
    serveStatic(req, res, url);
  } catch (e) {
    if (!res.headersSent) send(res, e.code === 413 || e.code === 400 ? e.code : 500, { error: e.code ? e.message : 'Server error' });
    if (!e.code) console.error(e);
  }
}).listen(PORT, '0.0.0.0', () => console.log('DocSeek running on http://localhost:' + PORT));
