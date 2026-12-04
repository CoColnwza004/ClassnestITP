// ClassNest API: accounts (email + password), period files (teaching log) and substitute sign-ups.
// Runs in the classnestitp Worker for /api/* (see src/worker.js). Bindings: DB (D1), FILES (KV). Secret: TEACHER_CODE.

const SESSION_DAYS = 30;
const MAX_FILE = 20 * 1024 * 1024; // KV values are capped at 25 MiB
const MAX_FAILS = 8; // failed logins per email within FAIL_WINDOW before we lock it briefly
const FAIL_WINDOW = 15 * 60 * 1000;
const PBKDF2_ITER = 100000; // the Workers runtime caps PBKDF2 at 100k iterations
const COOKIE = 'cn_session';

const RE_EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const RE_DAY = /^\d{4}-\d{2}-\d{2}$/;
const RE_PERIOD = /^[a-z0-9]{1,20}@\d{2}:\d{2}$/;

const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers },
  });
const fail = (status, error) => json({ error }, status);

const enc = new TextEncoder();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const randomHex = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha256 = async (s) => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)));

async function hashPassword(password, saltHex) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const salt = new Uint8Array(saltHex.match(/../g).map((h) => parseInt(h, 16)));
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: PBKDF2_ITER }, key, 256);
  return hex(bits);
}

function sameText(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

const getCookie = (req, name) => {
  const m = (req.headers.get('cookie') || '').match(new RegExp('(?:^|;\\s*)' + name + '=([^;]+)'));
  return m ? m[1] : null;
};
const sessionCookie = (token, maxAge) =>
  `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;

const publicUser = (u) => ({ id: u.id, email: u.email, name: u.name, role: u.role });

async function currentUser(env, req) {
  const token = getCookie(req, COOKIE);
  if (!token || !/^[0-9a-f]{64}$/.test(token)) return null;
  const row = await env.DB.prepare(
    'SELECT u.id, u.email, u.name, u.role, s.expires_at FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?'
  ).bind(await sha256(token)).first();
  if (!row || row.expires_at < Date.now()) return null;
  return row;
}

async function startSession(env, userId) {
  const token = randomHex(32);
  const expires = Date.now() + SESSION_DAYS * 864e5;
  await env.DB.batch([
    env.DB.prepare('DELETE FROM sessions WHERE expires_at < ?').bind(Date.now()),
    env.DB.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)').bind(await sha256(token), userId, expires),
  ]);
  return sessionCookie(token, SESSION_DAYS * 86400);
}

async function readJson(req) {
  try {
    return await req.json();
  } catch {
    return {};
  }
}

/* ---------- auth ---------- */

async function register(env, req) {
  const b = await readJson(req);
  const name = String(b.name || '').trim().replace(/\s+/g, ' ');
  const email = String(b.email || '').trim().toLowerCase();
  const password = String(b.password || '');
  const role = b.role === 't' ? 't' : b.role === 's' ? 's' : null;
  if (!name || name.length > 80) return fail(400, 'กรอกชื่อ-นามสกุล (ไม่เกิน 80 ตัวอักษร)');
  if (!RE_EMAIL.test(email) || email.length > 254) return fail(400, 'กรอกอีเมลให้ถูกต้อง เช่น name@school.ac.th');
  if (password.length < 8 || password.length > 200) return fail(400, 'รหัสผ่านต้องยาวอย่างน้อย 8 ตัวอักษร');
  if (!role) return fail(400, 'เลือกว่าเป็นคุณครูหรือนักเรียน');
  if (role === 't') {
    const code = String(b.teacherCode || '').trim();
    if (!env.TEACHER_CODE || !sameText(code, String(env.TEACHER_CODE))) return fail(403, 'รหัสลงทะเบียนครูไม่ถูกต้อง');
  }
  const exists = await env.DB.prepare('SELECT 1 FROM users WHERE email = ?').bind(email).first();
  if (exists) return fail(409, 'อีเมลนี้มีบัญชีแล้ว ลองเข้าสู่ระบบแทน');
  const salt = randomHex(16);
  const hash = await hashPassword(password, salt);
  const res = await env.DB.prepare(
    'INSERT INTO users (email, name, role, pw_hash, pw_salt, created_at) VALUES (?, ?, ?, ?, ?, ?) RETURNING id, email, name, role'
  ).bind(email, name, role, hash, salt, Date.now()).first();
  return json({ user: publicUser(res) }, 201, { 'set-cookie': await startSession(env, res.id) });
}

async function login(env, req) {
  const b = await readJson(req);
  const email = String(b.email || '').trim().toLowerCase();
  const password = String(b.password || '');
  if (!RE_EMAIL.test(email) || !password) return fail(400, 'กรอกอีเมลและรหัสผ่าน');
  const since = Date.now() - FAIL_WINDOW;
  const fails = await env.DB.prepare('SELECT COUNT(*) AS n FROM login_fails WHERE email = ? AND at > ?').bind(email, since).first();
  if (fails.n >= MAX_FAILS) return fail(429, 'ใส่รหัสผ่านผิดหลายครั้งเกินไป รอ 15 นาทีแล้วลองใหม่');
  const u = await env.DB.prepare('SELECT * FROM users WHERE email = ?').bind(email).first();
  const ok = u && sameText(await hashPassword(password, u.pw_salt), u.pw_hash);
  if (!ok) {
    await env.DB.batch([
      env.DB.prepare('DELETE FROM login_fails WHERE at < ?').bind(since),
      env.DB.prepare('INSERT INTO login_fails (email, at) VALUES (?, ?)').bind(email, Date.now()),
    ]);
    return fail(401, 'อีเมลหรือรหัสผ่านไม่ถูกต้อง');
  }
  await env.DB.prepare('DELETE FROM login_fails WHERE email = ?').bind(email).run();
  return json({ user: publicUser(u) }, 200, { 'set-cookie': await startSession(env, u.id) });
}

async function logout(env, req) {
  const token = getCookie(req, COOKIE);
  if (token) await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(await sha256(token)).run();
  return json({ ok: true }, 200, { 'set-cookie': sessionCookie('', 0) });
}

/* ---------- periods ---------- */

const fileRow = (f) => ({ id: f.id, day: f.day, period: f.period, name: f.name, type: f.type, size: f.size, by: f.by_name, byId: f.user_id, at: f.created_at });
const subRow = (s) => ({ day: s.day, period: s.period, name: s.name, userId: s.user_id, at: s.created_at });

async function periodsForDay(env, user, day) {
  if (!RE_DAY.test(day || '')) return fail(400, 'วันที่ไม่ถูกต้อง');
  const subs = await env.DB.prepare(
    'SELECT p.day, p.period, p.user_id, p.created_at, u.name FROM period_subs p JOIN users u ON u.id = p.user_id WHERE p.day = ? ORDER BY p.created_at'
  ).bind(day).all();
  let files = { results: [] };
  if (user.role === 't') {
    files = await env.DB.prepare(
      'SELECT f.*, u.name AS by_name FROM period_files f JOIN users u ON u.id = f.user_id WHERE f.day = ? ORDER BY f.created_at'
    ).bind(day).all();
  }
  return json({ day, files: files.results.map(fileRow), subs: subs.results.map(subRow) });
}

async function history(env) {
  const files = await env.DB.prepare(
    'SELECT f.*, u.name AS by_name FROM period_files f JOIN users u ON u.id = f.user_id ORDER BY f.day DESC, f.created_at DESC LIMIT 500'
  ).all();
  const subs = await env.DB.prepare(
    'SELECT p.day, p.period, p.user_id, p.created_at, u.name FROM period_subs p JOIN users u ON u.id = p.user_id ORDER BY p.day DESC, p.created_at LIMIT 500'
  ).all();
  return json({ files: files.results.map(fileRow), subs: subs.results.map(subRow) });
}

async function uploadFiles(env, req, user) {
  let form;
  try {
    form = await req.formData();
  } catch {
    return fail(400, 'อัปโหลดไม่สำเร็จ ลองใหม่อีกครั้ง');
  }
  const day = String(form.get('day') || '');
  const period = String(form.get('period') || '');
  if (!RE_DAY.test(day) || !RE_PERIOD.test(period)) return fail(400, 'ไม่พบคาบเรียนที่เลือก');
  const files = form.getAll('file').filter((f) => f && typeof f === 'object' && 'arrayBuffer' in f);
  if (!files.length) return fail(400, 'เลือกไฟล์ก่อนอัปโหลด');
  if (files.length > 10) return fail(400, 'อัปโหลดได้ครั้งละไม่เกิน 10 ไฟล์');
  for (const f of files) {
    if (f.size > MAX_FILE) return fail(413, `ไฟล์ ${f.name} ใหญ่เกิน 20 MB`);
    if (!f.size) return fail(400, `ไฟล์ ${f.name} ว่างเปล่า`);
  }
  const saved = [];
  for (const f of files) {
    const id = randomHex(12);
    const name = String(f.name || 'ไฟล์').slice(0, 200);
    const type = String(f.type || 'application/octet-stream').slice(0, 120);
    await env.FILES.put('f/' + id, await f.arrayBuffer());
    await env.DB.prepare(
      'INSERT INTO period_files (id, day, period, name, type, size, user_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
    ).bind(id, day, period, name, type, f.size, user.id, Date.now()).run();
    saved.push({ id, day, period, name, type, size: f.size, by: user.name, byId: user.id, at: Date.now() });
  }
  return json({ files: saved }, 201);
}

async function downloadFile(env, id) {
  const f = await env.DB.prepare('SELECT * FROM period_files WHERE id = ?').bind(id).first();
  if (!f) return fail(404, 'ไม่พบไฟล์');
  const body = await env.FILES.get('f/' + id, 'stream');
  if (!body) return fail(404, 'ไม่พบไฟล์');
  const ascii = f.name.replace(/[^\x20-\x7e]/g, '_').replace(/["\\]/g, '_');
  return new Response(body, {
    headers: {
      'content-type': f.type || 'application/octet-stream',
      'content-disposition': `attachment; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(f.name)}`,
      'x-content-type-options': 'nosniff',
      'content-security-policy': "default-src 'none'",
      'cache-control': 'private, no-store',
    },
  });
}

async function deleteFile(env, id, user) {
  const f = await env.DB.prepare('SELECT user_id FROM period_files WHERE id = ?').bind(id).first();
  if (!f) return fail(404, 'ไม่พบไฟล์');
  if (f.user_id !== user.id) return fail(403, 'ลบได้เฉพาะไฟล์ที่ตัวเองอัปโหลด');
  await env.DB.prepare('DELETE FROM period_files WHERE id = ?').bind(id).run();
  await env.FILES.delete('f/' + id);
  return json({ ok: true });
}

async function setSub(env, req, user, on) {
  const b = await readJson(req);
  const day = String(b.day || '');
  const period = String(b.period || '');
  if (!RE_DAY.test(day) || !RE_PERIOD.test(period)) return fail(400, 'ไม่พบคาบเรียนที่เลือก');
  if (on) {
    await env.DB.prepare('INSERT OR IGNORE INTO period_subs (day, period, user_id, created_at) VALUES (?, ?, ?, ?)')
      .bind(day, period, user.id, Date.now()).run();
  } else {
    await env.DB.prepare('DELETE FROM period_subs WHERE day = ? AND period = ? AND user_id = ?').bind(day, period, user.id).run();
  }
  return json({ ok: true });
}

/* ---------- router ---------- */

export async function onRequest({ request, env }) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/^\/api/, '').replace(/\/+$/, '') || '/';
  const method = request.method;

  if (!env.DB || !env.FILES) return fail(500, 'เซิร์ฟเวอร์ยังตั้งค่าฐานข้อมูลไม่ครบ');

  // reject cross-site writes (the session cookie is SameSite=Lax, this is a second fence)
  if (method !== 'GET' && method !== 'HEAD') {
    const origin = request.headers.get('origin');
    if (origin && new URL(origin).host !== url.host) return fail(403, 'คำขอนี้ไม่ได้มาจาก ClassNest');
  }

  try {
    if (path === '/auth/register' && method === 'POST') return await register(env, request);
    if (path === '/auth/login' && method === 'POST') return await login(env, request);
    if (path === '/auth/logout' && method === 'POST') return await logout(env, request);

    const user = await currentUser(env, request);
    if (path === '/auth/me' && method === 'GET') return json({ user: user ? publicUser(user) : null });
    if (!user) return fail(401, 'กรุณาเข้าสู่ระบบ');

    if (path === '/periods' && method === 'GET') return await periodsForDay(env, user, url.searchParams.get('day'));

    if (user.role !== 't') return fail(403, 'ส่วนนี้สำหรับคุณครู');
    if (path === '/history' && method === 'GET') return await history(env);
    if (path === '/files' && method === 'POST') return await uploadFiles(env, request, user);
    if (path === '/subs' && method === 'POST') return await setSub(env, request, user, true);
    if (path === '/subs' && method === 'DELETE') return await setSub(env, request, user, false);
    const m = path.match(/^\/files\/([0-9a-f]{24})$/);
    if (m && method === 'GET') return await downloadFile(env, m[1]);
    if (m && method === 'DELETE') return await deleteFile(env, m[1], user);

    return fail(404, 'ไม่พบ');
  } catch (e) {
    console.error(e);
    return fail(500, 'เซิร์ฟเวอร์ขัดข้อง ลองใหม่อีกครั้ง');
  }
}
