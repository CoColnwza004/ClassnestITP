// ClassNest ITP API. Runs in the classnestitp Worker for /api/* (see src/worker.js).
// Bindings: DB (D1), FILES (KV). Secrets: TEACHER_CODE (first-time setup code), APP_KEY (encrypts the mail password),
// optional SMTP_HOST / SMTP_PORT / SMTP_USER / SMTP_PASS / MAIL_FROM_NAME (override the mail settings saved by the admin).
//
// Accounts are created by an administrator only. Roles: 't' teacher, 's' student (grade 4, 5 or 6); a teacher can be admin.
import { sendAll, layout, RE_MAIL } from './mail.js';

const SESSION_DAYS = 30;
const MAX_FILE = 20 * 1024 * 1024; // KV values are capped at 25 MiB
const MAX_FAILS = 8; // failed logins per email within FAIL_WINDOW before we lock it briefly
const FAIL_WINDOW = 15 * 60 * 1000;
const PBKDF2_ITER = 100000; // the Workers runtime caps PBKDF2 at 100k iterations
const COOKIE = 'cn_session';
const TZ = 7 * 3600e3; // Asia/Bangkok, no daylight saving
const GRADES = [4, 5, 6];
const TONES = ['pink', 'blue', 'lav', 'mint', 'peach', 'sky', 'lemon', 'rose'];
const LTYPES = ['ลาป่วย', 'ลากิจ', 'กิจกรรมโรงเรียน'];
const DEFAULT_LIMIT = 5;

const RE_DAY = /^\d{4}-\d{2}-\d{2}$/;
const RE_TIME = /^([01]\d|2[0-3]):[0-5]\d$/;
const RE_PERIOD = /^[a-z0-9]{1,20}@\d{2}:\d{2}$/;
const RE_RPERIOD = /^r(\d{1,9})@(\d{2}:\d{2})$/; // a real timetable period: r<subjectId>@HH:MM

const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers },
  });
const fail = (status, error) => json({ error }, status);
class HttpError extends Error {
  constructor(status, msg) {
    super(msg);
    this.status = status;
  }
}
const stop = (status, msg) => {
  throw new HttpError(status, msg);
};

const enc = new TextEncoder();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const unhex = (h) => new Uint8Array(h.match(/../g).map((x) => parseInt(x, 16)));
const randomHex = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha256 = async (s) => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)));

async function hashPassword(password, saltHex) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unhex(saltHex), iterations: PBKDF2_ITER }, key, 256);
  return hex(bits);
}

function sameText(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

// readable temporary passwords: no 0/O/1/l/I
function tempPassword() {
  const A = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const r = crypto.getRandomValues(new Uint8Array(10));
  return [...r].map((x) => A[x % A.length]).join('');
}

/* ---------- time (Bangkok) ---------- */

const bkk = () => {
  const d = new Date(Date.now() + TZ);
  return { day: d.toISOString().slice(0, 10), min: d.getUTCHours() * 60 + d.getUTCMinutes() };
};
const weekday = (day) => new Date(day + 'T00:00:00Z').getUTCDay();
const addDays = (day, n) => new Date(Date.parse(day + 'T00:00:00Z') + n * 864e5).toISOString().slice(0, 10);
const mondayOf = (day) => addDays(day, -((weekday(day) + 6) % 7));
const tmin = (t) => +t.slice(0, 2) * 60 + +t.slice(3, 5);
const thaiDay = (day) =>
  new Date(day + 'T00:00:00Z').toLocaleDateString('th-TH', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });

/* ---------- sessions ---------- */

const getCookie = (req, name) => {
  const m = (req.headers.get('cookie') || '').match(new RegExp('(?:^|;\\s*)' + name + '=([^;]+)'));
  return m ? m[1] : null;
};
const sessionCookie = (token, maxAge) => `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;

const publicUser = (u) => ({
  id: u.id,
  email: u.email,
  name: u.name,
  role: u.role,
  isAdmin: !!u.is_admin,
  grade: u.grade || null,
  studentNo: u.student_no || '',
});

async function currentUser(env, req) {
  const token = getCookie(req, COOKIE);
  if (!token || !/^[0-9a-f]{64}$/.test(token)) return null;
  const row = await env.DB.prepare(
    'SELECT u.id, u.email, u.name, u.role, u.is_admin, u.grade, u.student_no, u.active, s.expires_at FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?'
  ).bind(await sha256(token)).first();
  if (!row || row.expires_at < Date.now() || !row.active) return null;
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
    const b = await req.json();
    return b && typeof b === 'object' ? b : {};
  } catch {
    return {};
  }
}

/* ---------- settings + mail ---------- */

async function getSettings(env) {
  const rows = await env.DB.prepare('SELECT key, value FROM settings').all();
  const s = {};
  for (const r of rows.results) s[r.key] = r.value;
  return s;
}
const termStart = (s) => (RE_DAY.test(s.term_start || '') ? s.term_start : '2000-01-01');
const defLimit = (s) => (s.default_leave_limit != null && s.default_leave_limit !== '' ? +s.default_leave_limit : DEFAULT_LIMIT);

async function aesKey(env) {
  const secret = env.APP_KEY || env.TEACHER_CODE;
  if (!secret) stop(500, 'เซิร์ฟเวอร์ยังไม่ได้ตั้งค่า APP_KEY');
  const raw = await crypto.subtle.digest('SHA-256', enc.encode('classnest-mail:' + secret));
  return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
}
async function seal(env, text) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await aesKey(env), enc.encode(text));
  return hex(iv) + ':' + hex(ct);
}
async function unseal(env, sealed) {
  try {
    const [iv, ct] = sealed.split(':');
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unhex(iv) }, await aesKey(env), unhex(ct));
    return new TextDecoder().decode(pt);
  } catch {
    return null;
  }
}

async function mailConfig(env, s) {
  if (env.SMTP_HOST && env.SMTP_USER && env.SMTP_PASS) {
    return { host: env.SMTP_HOST, port: +env.SMTP_PORT || 465, user: env.SMTP_USER, pass: env.SMTP_PASS, from: env.MAIL_FROM || env.SMTP_USER, fromName: env.MAIL_FROM_NAME || 'ClassNest ITP', secure: env.SMTP_SECURE, source: 'env' };
  }
  s = s || (await getSettings(env));
  if (s.smtp_host && s.smtp_user && s.smtp_pass) {
    const pass = await unseal(env, s.smtp_pass);
    if (pass == null) return null;
    return { host: s.smtp_host, port: +s.smtp_port || 465, user: s.smtp_user, pass, from: s.smtp_from || s.smtp_user, fromName: s.mail_from_name || 'ClassNest ITP', source: 'db' };
  }
  return null;
}

// send a batch and write each result to the email log
async function deliver(env, cfg, items, senderId) {
  const results = cfg ? await sendAll(cfg, items) : items.map((m) => ({ to: m.to, ok: false, error: 'ยังไม่ได้ตั้งค่าอีเมลผู้ส่ง' }));
  const now = Date.now();
  const stmts = items.map((m, i) =>
    env.DB.prepare(
      'INSERT INTO emails (sender_id, student_id, kind, to_addr, to_parent, subject, status, error, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
    ).bind(senderId || null, m.studentId || null, m.kind || 'other', m.to, m.toParent ? 1 : 0, m.subject.slice(0, 300), results[i].ok ? 'sent' : 'failed', results[i].error || null, now)
  );
  for (let i = 0; i < stmts.length; i += 50) await env.DB.batch(stmts.slice(i, i + 50));
  return results;
}

/* ---------- auth ---------- */

async function adminCount(env) {
  return (await env.DB.prepare('SELECT COUNT(*) AS n FROM users WHERE is_admin = 1 AND active = 1').first()).n;
}

async function tooManyFails(env, key) {
  const since = Date.now() - FAIL_WINDOW;
  const fails = await env.DB.prepare('SELECT COUNT(*) AS n FROM login_fails WHERE email = ? AND at > ?').bind(key, since).first();
  return fails.n >= MAX_FAILS;
}
async function noteFail(env, key) {
  await env.DB.batch([
    env.DB.prepare('DELETE FROM login_fails WHERE at < ?').bind(Date.now() - FAIL_WINDOW),
    env.DB.prepare('INSERT INTO login_fails (email, at) VALUES (?, ?)').bind(key, Date.now()),
  ]);
}

function cleanName(v) {
  const name = String(v || '').trim().replace(/\s+/g, ' ');
  if (!name || name.length > 80) stop(400, 'กรอกชื่อ-นามสกุล (ไม่เกิน 80 ตัวอักษร)');
  return name;
}
function cleanEmail(v, what = 'อีเมล') {
  const email = String(v || '').trim().toLowerCase();
  if (!RE_MAIL.test(email) || email.length > 254) stop(400, `${what}ไม่ถูกต้อง: ${email || '(ว่าง)'}`);
  return email;
}
function cleanPassword(v) {
  const p = String(v || '');
  if (p.length < 8 || p.length > 200) stop(400, 'รหัสผ่านต้องยาวอย่างน้อย 8 ตัวอักษร');
  return p;
}

// first-time setup: creates the first administrator; needs the setup code (secret TEACHER_CODE)
async function setup(env, req) {
  if ((await adminCount(env)) > 0) return fail(403, 'ระบบตั้งค่าเรียบร้อยแล้ว ให้ผู้ดูแลระบบสร้างบัญชีให้');
  if (await tooManyFails(env, '#setup')) return fail(429, 'ลองผิดหลายครั้งเกินไป รอ 15 นาทีแล้วลองใหม่');
  const b = await readJson(req);
  const code = String(b.code || '').trim();
  const secret = env.SETUP_CODE || env.TEACHER_CODE;
  if (!secret || !sameText(code, String(secret))) {
    await noteFail(env, '#setup');
    return fail(403, 'รหัสตั้งค่าระบบไม่ถูกต้อง');
  }
  const name = cleanName(b.name);
  const email = cleanEmail(b.email);
  const password = cleanPassword(b.password);
  const salt = randomHex(16);
  const hash = await hashPassword(password, salt);
  const existing = await env.DB.prepare('SELECT id FROM users WHERE email = ?').bind(email).first();
  let u;
  if (existing) {
    u = await env.DB.prepare(
      "UPDATE users SET name = ?, role = 't', is_admin = 1, active = 1, grade = NULL, pw_hash = ?, pw_salt = ? WHERE id = ? RETURNING *"
    ).bind(name, hash, salt, existing.id).first();
  } else {
    u = await env.DB.prepare(
      "INSERT INTO users (email, name, role, is_admin, pw_hash, pw_salt, created_at) VALUES (?, ?, 't', 1, ?, ?, ?) RETURNING *"
    ).bind(email, name, hash, salt, Date.now()).first();
  }
  return json({ user: publicUser(u) }, 201, { 'set-cookie': await startSession(env, u.id) });
}

async function login(env, req) {
  const b = await readJson(req);
  const email = String(b.email || '').trim().toLowerCase();
  const password = String(b.password || '');
  if (!email || !password) return fail(400, 'กรอกอีเมลและรหัสผ่าน');
  if (await tooManyFails(env, email)) return fail(429, 'ใส่รหัสผ่านผิดหลายครั้งเกินไป รอ 15 นาทีแล้วลองใหม่');
  const u = await env.DB.prepare('SELECT * FROM users WHERE email = ?').bind(email).first();
  const ok = u && sameText(await hashPassword(password, u.pw_salt), u.pw_hash);
  if (!ok) {
    await noteFail(env, email);
    return fail(401, 'อีเมลหรือรหัสผ่านไม่ถูกต้อง');
  }
  if (!u.active) return fail(403, 'บัญชีนี้ถูกปิดใช้งาน ติดต่อผู้ดูแลระบบ');
  await env.DB.prepare('DELETE FROM login_fails WHERE email = ?').bind(email).run();
  return json({ user: publicUser(u) }, 200, { 'set-cookie': await startSession(env, u.id) });
}

async function logout(env, req) {
  const token = getCookie(req, COOKIE);
  if (token) await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(await sha256(token)).run();
  return json({ ok: true }, 200, { 'set-cookie': sessionCookie('', 0) });
}

async function changePassword(env, req, user) {
  const b = await readJson(req);
  const u = await env.DB.prepare('SELECT pw_hash, pw_salt FROM users WHERE id = ?').bind(user.id).first();
  if (!sameText(await hashPassword(String(b.current || ''), u.pw_salt), u.pw_hash)) return fail(400, 'รหัสผ่านปัจจุบันไม่ถูกต้อง');
  const next = cleanPassword(b.next);
  const salt = randomHex(16);
  await env.DB.prepare('UPDATE users SET pw_hash = ?, pw_salt = ? WHERE id = ?').bind(await hashPassword(next, salt), salt, user.id).run();
  // sign out other devices
  const token = getCookie(req, COOKIE);
  await env.DB.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash != ?').bind(user.id, await sha256(token)).run();
  return json({ ok: true });
}

/* ---------- school data: subjects, timetable ---------- */

const subjectRow = (s, lim) => ({
  id: s.id,
  grade: s.grade,
  name: s.name,
  code: s.code,
  tone: s.tone,
  teacherId: s.teacher_id,
  teacher: s.teacher_name || '',
  limit: s.leave_limit != null ? s.leave_limit : lim,
  ownLimit: s.leave_limit,
});
const slotRow = (s) => ({ id: s.id, grade: s.grade, weekday: s.weekday, start: s.start, end: s.end, subjectId: s.subject_id });

async function school(env, user) {
  const s = await getSettings(env);
  const lim = defLimit(s);
  const student = user.role === 's';
  const where = student ? ' WHERE su.grade = ?' : '';
  const bind = student ? [user.grade || 0] : [];
  const subjects = await env.DB.prepare(
    `SELECT su.*, u.name AS teacher_name FROM subjects su LEFT JOIN users u ON u.id = su.teacher_id${where} ORDER BY su.grade, su.name`
  ).bind(...bind).all();
  const slots = await env.DB.prepare(`SELECT * FROM slots${student ? ' WHERE grade = ?' : ''} ORDER BY grade, weekday, start`).bind(...bind).all();
  const teachers = student
    ? { results: [] }
    : await env.DB.prepare("SELECT id, name FROM users WHERE role = 't' AND active = 1 ORDER BY name").all();
  const counts = await env.DB.prepare("SELECT grade, COUNT(*) AS n FROM users WHERE role = 's' AND active = 1 GROUP BY grade").all();
  const now = bkk();
  return json({
    subjects: subjects.results.map((x) => subjectRow(x, lim)),
    slots: slots.results.map(slotRow),
    teachers: teachers.results,
    counts: Object.fromEntries(counts.results.map((c) => [c.grade, c.n])),
    settings: { termStart: termStart(s), defaultLimit: lim, mail: !!(await mailConfig(env, s)) },
    today: now.day,
    nowMin: now.min,
  });
}

// the timetable slot behind a period key on a given day (null for demo keys or a wrong day)
async function slotFor(env, day, period) {
  const m = RE_RPERIOD.exec(period || '');
  if (!m || !RE_DAY.test(day || '')) return null;
  return env.DB.prepare(
    'SELECT sl.*, su.name AS subject_name, su.teacher_id, su.leave_limit, su.code FROM slots sl JOIN subjects su ON su.id = sl.subject_id WHERE sl.subject_id = ? AND sl.weekday = ? AND sl.start = ?'
  ).bind(+m[1], weekday(day), m[2]).first();
}

/* ---------- periods: files, substitutes, absences, leaves for a day or range ---------- */

const fileRow = (f) => ({ id: f.id, day: f.day, period: f.period, name: f.name, type: f.type, size: f.size, by: f.by_name, byId: f.user_id, at: f.created_at });
const subRow = (s) => ({ day: s.day, period: s.period, name: s.name, userId: s.user_id, at: s.created_at, assignedBy: s.assigned_by || null });
const absRow = (a, withReason) => ({ day: a.day, period: a.period, teacherId: a.teacher_id, name: a.name, reason: withReason ? a.reason : '', at: a.created_at });
const leaveRow = (l) => ({
  id: l.id,
  day: l.day,
  period: l.period,
  subjectId: l.subject_id,
  subject: l.subject_name,
  kind: l.kind,
  ltype: l.ltype,
  reason: l.reason,
  batch: l.batch,
  status: l.status,
  studentId: l.student_id,
  student: l.student_name,
  grade: l.grade,
  studentNo: l.student_no,
  at: l.created_at,
});

async function periods(env, user, url) {
  let from = url.searchParams.get('from') || url.searchParams.get('day');
  let to = url.searchParams.get('to') || from;
  if (!RE_DAY.test(from || '') || !RE_DAY.test(to || '') || to < from) return fail(400, 'วันที่ไม่ถูกต้อง');
  if (Date.parse(to) - Date.parse(from) > 20 * 864e5) return fail(400, 'ช่วงวันที่ยาวเกินไป');
  const T = user.role === 't';
  const subs = await env.DB.prepare(
    'SELECT p.*, u.name FROM period_subs p JOIN users u ON u.id = p.user_id WHERE p.day BETWEEN ? AND ? ORDER BY p.created_at'
  ).bind(from, to).all();
  const abs = await env.DB.prepare(
    'SELECT a.*, u.name FROM absences a JOIN users u ON u.id = a.teacher_id WHERE a.day BETWEEN ? AND ?'
  ).bind(from, to).all();
  let files = { results: [] };
  let leaves;
  const leaveSql =
    'SELECT l.*, su.name AS subject_name, u.name AS student_name, u.grade, u.student_no FROM leaves l JOIN subjects su ON su.id = l.subject_id JOIN users u ON u.id = l.student_id WHERE l.day BETWEEN ? AND ?';
  if (T) {
    files = await env.DB.prepare(
      'SELECT f.*, u.name AS by_name FROM period_files f JOIN users u ON u.id = f.user_id WHERE f.day BETWEEN ? AND ? ORDER BY f.created_at'
    ).bind(from, to).all();
    leaves = await env.DB.prepare(leaveSql + " AND l.status != 'rejected' ORDER BY u.grade, u.student_no, u.name").bind(from, to).all();
  } else {
    leaves = await env.DB.prepare(leaveSql + ' AND l.student_id = ? ORDER BY l.day, l.period').bind(from, to, user.id).all();
  }
  return json({
    from,
    to,
    files: files.results.map(fileRow),
    subs: subs.results.map(subRow),
    absences: abs.results.map((a) => absRow(a, T)),
    leaves: leaves.results.map(leaveRow),
  });
}

async function history(env) {
  const files = await env.DB.prepare(
    'SELECT f.*, u.name AS by_name FROM period_files f JOIN users u ON u.id = f.user_id ORDER BY f.day DESC, f.created_at DESC LIMIT 500'
  ).all();
  const subs = await env.DB.prepare(
    'SELECT p.*, u.name FROM period_subs p JOIN users u ON u.id = p.user_id ORDER BY p.day DESC, p.created_at LIMIT 500'
  ).all();
  const abs = await env.DB.prepare(
    'SELECT a.*, u.name FROM absences a JOIN users u ON u.id = a.teacher_id ORDER BY a.day DESC LIMIT 500'
  ).all();
  return json({ files: files.results.map(fileRow), subs: subs.results.map(subRow), absences: abs.results.map((a) => absRow(a, true)) });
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

const periodLabel = (sl, day) => `${sl.subject_name} ม.${sl.grade} ITP · ${thaiDay(day)} เวลา ${sl.start}–${sl.end} น.`;

async function notifySub(env, req, sl, day, subId, by) {
  const cfg = await mailConfig(env);
  const t = await env.DB.prepare('SELECT id, name, email FROM users WHERE id = ?').bind(subId).first();
  if (!cfg || !t) return false;
  const origin = new URL(req.url).origin;
  const { html, text } = layout({
    title: 'คุณได้รับมอบหมายให้สอนแทน',
    body: `เรียน ${t.name}\n\n${by.name} ขอให้คุณช่วยเข้าสอนแทนในคาบ\n${periodLabel(sl, day)}\n\nเปิด ClassNest เพื่อดูไฟล์การสอนและรายชื่อนักเรียนที่ลาในคาบนี้`,
    button: { label: 'เปิด ClassNest', href: origin },
  });
  const r = await deliver(env, cfg, [{ to: t.email, subject: `สอนแทน: ${sl.subject_name} ม.${sl.grade} ${day} ${sl.start}`, html, text, replyTo: by.email, kind: 'sub' }], by.id);
  return r[0].ok;
}

// any teacher may add themselves; the period's own teacher (or an admin) may assign or remove anyone
async function setSub(env, req, user, on) {
  const b = await readJson(req);
  const day = String(b.day || '');
  const period = String(b.period || '');
  if (!RE_DAY.test(day) || !RE_PERIOD.test(period)) return fail(400, 'ไม่พบคาบเรียนที่เลือก');
  const target = b.userId ? +b.userId : user.id;
  const sl = await slotFor(env, day, period);
  const owner = sl && (sl.teacher_id === user.id || user.is_admin);
  if (target !== user.id && !owner) return fail(403, 'เฉพาะครูประจำวิชาหรือผู้ดูแลระบบที่เลือกครูแทนได้');
  if (on) {
    const t = await env.DB.prepare("SELECT id FROM users WHERE id = ? AND role = 't' AND active = 1").bind(target).first();
    if (!t) return fail(400, 'ไม่พบครูที่เลือก');
    if (sl && sl.teacher_id === target) return fail(400, 'ครูประจำวิชาไม่ต้องลงชื่อสอนแทนคาบของตัวเอง');
    await env.DB.prepare('INSERT OR IGNORE INTO period_subs (day, period, user_id, created_at, assigned_by) VALUES (?, ?, ?, ?, ?)')
      .bind(day, period, target, Date.now(), target === user.id ? null : user.id).run();
    let mailed = false;
    if (sl && target !== user.id) mailed = await notifySub(env, req, sl, day, target, user);
    return json({ ok: true, mailed });
  }
  await env.DB.prepare('DELETE FROM period_subs WHERE day = ? AND period = ? AND user_id = ?').bind(day, period, target).run();
  return json({ ok: true });
}

async function setAbsence(env, req, user, on) {
  const b = await readJson(req);
  const day = String(b.day || '');
  const period = String(b.period || '');
  const sl = await slotFor(env, day, period);
  if (!sl) return fail(400, 'ไม่พบคาบนี้ในตารางสอน');
  if (sl.teacher_id !== user.id && !user.is_admin) return fail(403, 'แจ้งไม่เข้าคาบได้เฉพาะคาบที่ตัวเองสอน');
  if (!on) {
    await env.DB.batch([
      env.DB.prepare('DELETE FROM absences WHERE day = ? AND period = ?').bind(day, period),
      env.DB.prepare('DELETE FROM period_subs WHERE day = ? AND period = ? AND assigned_by IS NOT NULL').bind(day, period),
    ]);
    return json({ ok: true });
  }
  const now = bkk();
  if (day < now.day || day > addDays(now.day, 60)) return fail(400, 'แจ้งล่วงหน้าได้ตั้งแต่วันนี้ถึง 60 วันข้างหน้า');
  const reason = String(b.reason || '').trim().slice(0, 300);
  await env.DB.prepare(
    'INSERT INTO absences (day, period, teacher_id, reason, created_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(day, period) DO UPDATE SET reason = excluded.reason'
  ).bind(day, period, sl.teacher_id, reason, Date.now()).run();
  let mailed = false;
  const subId = +b.subId || 0;
  if (subId) {
    const t = await env.DB.prepare("SELECT id FROM users WHERE id = ? AND role = 't' AND active = 1").bind(subId).first();
    if (!t || subId === sl.teacher_id) return fail(400, 'เลือกครูที่จะเข้าสอนแทนให้ถูกต้อง');
    await env.DB.prepare('INSERT OR IGNORE INTO period_subs (day, period, user_id, created_at, assigned_by) VALUES (?, ?, ?, ?, ?)')
      .bind(day, period, subId, Date.now(), user.id).run();
    mailed = await notifySub(env, req, sl, day, subId, user);
  }
  return json({ ok: true, mailed });
}

/* ---------- leave requests ---------- */

async function usageFor(env, studentIds, subjectIds, from) {
  if (!studentIds.length || !subjectIds.length) return [];
  const r = await env.DB.prepare(
    `SELECT student_id, subject_id, COUNT(*) AS n, SUM(status = 'approved') AS ok FROM leaves WHERE status != 'rejected' AND day >= ? AND student_id IN (${studentIds.map(() => '?').join(',')}) AND subject_id IN (${subjectIds.map(() => '?').join(',')}) GROUP BY student_id, subject_id`
  ).bind(from, ...studentIds, ...subjectIds).all();
  return r.results.map((x) => ({ studentId: x.student_id, subjectId: x.subject_id, used: x.n, approved: x.ok }));
}

async function requestLeave(env, user, req) {
  if (!GRADES.includes(user.grade)) return fail(400, 'บัญชีนี้ยังไม่ได้ระบุชั้นเรียน ติดต่อผู้ดูแลระบบ');
  const b = await readJson(req);
  const day = String(b.day || '');
  const kind = ['period', 'am', 'pm'].includes(b.kind) ? b.kind : null;
  const ltype = LTYPES.includes(b.ltype) ? b.ltype : null;
  const reason = String(b.reason || '').trim().slice(0, 500);
  if (!RE_DAY.test(day)) return fail(400, 'เลือกวันที่ลา');
  if (!kind) return fail(400, 'เลือกว่าจะลาเป็นคาบหรือครึ่งวัน');
  if (!ltype) return fail(400, 'เลือกประเภทการลา');
  if (!reason) return fail(400, 'กรอกเหตุผลการลา');
  const now = bkk();
  const last = addDays(mondayOf(now.day), 13);
  const wd = weekday(day);
  if (day < now.day || day > last || wd < 1 || wd > 5) return fail(400, 'แจ้งลาล่วงหน้าได้เฉพาะวันเรียนในสัปดาห์นี้และสัปดาห์หน้า');

  const slots = (
    await env.DB.prepare(
      'SELECT sl.*, su.name AS subject_name, su.leave_limit FROM slots sl JOIN subjects su ON su.id = sl.subject_id WHERE sl.grade = ? AND sl.weekday = ? ORDER BY sl.start'
    ).bind(user.grade, wd).all()
  ).results;
  const key = (s) => `r${s.subject_id}@${s.start}`;
  let pick;
  if (kind === 'am') pick = slots.filter((s) => s.start < '12:00');
  else if (kind === 'pm') pick = slots.filter((s) => s.start >= '12:00');
  else {
    const want = new Set(Array.isArray(b.periods) ? b.periods.map(String) : []);
    pick = slots.filter((s) => want.has(key(s)));
  }
  if (!pick.length) return fail(400, kind === 'period' ? 'เลือกคาบที่จะลาอย่างน้อย 1 คาบ' : 'ช่วงเวลานี้ไม่มีคาบเรียน');
  if (day === now.day) {
    const started = pick.filter((s) => tmin(s.start) <= now.min);
    if (started.length) return fail(400, `คาบ ${started.map((s) => s.subject_name + ' ' + s.start).join(', ')} เริ่มไปแล้ว ต้องแจ้งลาก่อนเริ่มคาบ`);
  }
  const existing = await env.DB.prepare('SELECT period, status FROM leaves WHERE student_id = ? AND day = ?').bind(user.id, day).all();
  const had = new Map(existing.results.map((e) => [e.period, e.status]));
  const dup = pick.filter((s) => had.has(key(s)) && had.get(key(s)) !== 'rejected');
  if (dup.length) return fail(409, `แจ้งลาคาบ ${dup.map((s) => s.subject_name + ' ' + s.start).join(', ')} ไปแล้ว`);

  // per-subject limits set by each subject's teacher
  const s = await getSettings(env);
  const lim = defLimit(s);
  const subjectIds = [...new Set(pick.map((x) => x.subject_id))];
  const used = new Map((await usageFor(env, [user.id], subjectIds, termStart(s))).map((u) => [u.subjectId, u.used]));
  for (const sid of subjectIds) {
    const rows = pick.filter((x) => x.subject_id === sid);
    const limit = rows[0].leave_limit != null ? rows[0].leave_limit : lim;
    const have = used.get(sid) || 0;
    if (have + rows.length > limit) {
      const left = Math.max(0, limit - have);
      return fail(409, `วิชา${rows[0].subject_name} ลาได้ไม่เกิน ${limit} คาบต่อภาคเรียน ตอนนี้ลาไปแล้ว ${have} คาบ${left ? ` ลาได้อีก ${left} คาบ` : ' ลาเพิ่มไม่ได้แล้ว'} กรุณาติดต่อครูประจำวิชา`);
    }
  }

  const batch = randomHex(8);
  const at = Date.now();
  await env.DB.batch([
    env.DB.prepare("DELETE FROM leaves WHERE student_id = ? AND day = ? AND status = 'rejected' AND period IN (" + pick.map(() => '?').join(',') + ')').bind(user.id, day, ...pick.map(key)),
    ...pick.map((x) =>
      env.DB.prepare('INSERT INTO leaves (student_id, day, period, subject_id, kind, ltype, reason, batch, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
        .bind(user.id, day, key(x), x.subject_id, kind, ltype, reason, batch, 'pending', at)
    ),
  ]);
  return json({ ok: true, count: pick.length, batch }, 201);
}

async function myLeaves(env, user) {
  const s = await getSettings(env);
  const from = termStart(s);
  const rows = await env.DB.prepare(
    'SELECT l.*, su.name AS subject_name FROM leaves l JOIN subjects su ON su.id = l.subject_id WHERE l.student_id = ? AND l.day >= ? ORDER BY l.day DESC, l.period'
  ).bind(user.id, from).all();
  const subjects = await env.DB.prepare('SELECT id FROM subjects WHERE grade = ?').bind(user.grade || 0).all();
  const usage = await usageFor(env, [user.id], subjects.results.map((x) => x.id), from);
  return json({ termStart: from, leaves: rows.results.map(leaveRow), usage });
}

async function cancelLeave(env, user, where, val) {
  const now = bkk();
  const rows = (await env.DB.prepare(`SELECT id, day, period FROM leaves WHERE student_id = ? AND ${where} = ?`).bind(user.id, val).all()).results;
  if (!rows.length) return fail(404, 'ไม่พบใบลา');
  const future = rows.filter((r) => r.day > now.day || (r.day === now.day && tmin(r.period.split('@')[1]) > now.min));
  if (!future.length) return fail(400, 'ยกเลิกไม่ได้ เพราะเลยเวลาคาบที่ลาแล้ว');
  await env.DB.batch(future.map((r) => env.DB.prepare('DELETE FROM leaves WHERE id = ?').bind(r.id)));
  return json({ ok: true, count: future.length });
}

// leaves on the subjects this teacher teaches (an admin sees all), plus usage per student for the limits page
async function reviewLeaves(env, user, url) {
  const s = await getSettings(env);
  const from = termStart(s);
  const lim = defLimit(s);
  const all = user.is_admin && url.searchParams.get('all') === '1';
  const subjects = (
    await env.DB.prepare(`SELECT su.*, u.name AS teacher_name FROM subjects su LEFT JOIN users u ON u.id = su.teacher_id${all ? '' : ' WHERE su.teacher_id = ?'} ORDER BY su.grade, su.name`)
      .bind(...(all ? [] : [user.id])).all()
  ).results;
  const sids = subjects.map((x) => x.id);
  const grades = [...new Set(subjects.map((x) => x.grade))];
  let leaves = [];
  let students = [];
  if (sids.length) {
    leaves = (
      await env.DB.prepare(
        `SELECT l.*, su.name AS subject_name, u.name AS student_name, u.grade, u.student_no FROM leaves l JOIN subjects su ON su.id = l.subject_id JOIN users u ON u.id = l.student_id WHERE l.day >= ? AND l.subject_id IN (${sids.map(() => '?').join(',')}) ORDER BY l.day DESC, l.period LIMIT 2000`
      ).bind(from, ...sids).all()
    ).results;
    students = (
      await env.DB.prepare(
        `SELECT id, name, grade, student_no, email, parent_email FROM users WHERE role = 's' AND active = 1 AND grade IN (${grades.map(() => '?').join(',')}) ORDER BY grade, student_no, name`
      ).bind(...grades).all()
    ).results;
  }
  const usage = await usageFor(env, students.map((x) => x.id), sids, from);
  return json({
    termStart: from,
    subjects: subjects.map((x) => subjectRow(x, lim)),
    leaves: leaves.map(leaveRow),
    students: students.map((x) => ({ id: x.id, name: x.name, grade: x.grade, studentNo: x.student_no || '', email: x.email, parent: x.parent_email || '' })),
    usage,
  });
}

async function decideLeaves(env, user, req) {
  const b = await readJson(req);
  const status = b.status === 'approved' || b.status === 'rejected' || b.status === 'pending' ? b.status : null;
  const ids = (Array.isArray(b.ids) ? b.ids : []).map(Number).filter(Number.isInteger).slice(0, 200);
  if (!status || !ids.length) return fail(400, 'ไม่พบใบลาที่เลือก');
  const rows = (
    await env.DB.prepare(`SELECT l.id, su.teacher_id FROM leaves l JOIN subjects su ON su.id = l.subject_id WHERE l.id IN (${ids.map(() => '?').join(',')})`).bind(...ids).all()
  ).results;
  const mine = rows.filter((r) => r.teacher_id === user.id || user.is_admin);
  if (!mine.length) return fail(403, 'อนุมัติได้เฉพาะใบลาในวิชาที่ตัวเองสอน');
  await env.DB.batch(
    mine.map((r) =>
      env.DB.prepare('UPDATE leaves SET status = ?, decided_by = ?, decided_at = ? WHERE id = ?').bind(status, status === 'pending' ? null : user.id, status === 'pending' ? null : Date.now(), r.id)
    )
  );
  return json({ ok: true, count: mine.length });
}

async function setLimit(env, user, id, req) {
  const b = await readJson(req);
  const su = await env.DB.prepare('SELECT teacher_id FROM subjects WHERE id = ?').bind(id).first();
  if (!su) return fail(404, 'ไม่พบวิชา');
  if (su.teacher_id !== user.id && !user.is_admin) return fail(403, 'ตั้งจำนวนลาได้เฉพาะวิชาที่ตัวเองสอน');
  const v = b.limit === null || b.limit === '' ? null : Number(b.limit);
  if (v !== null && (!Number.isInteger(v) || v < 0 || v > 200)) return fail(400, 'จำนวนคาบลาต้องเป็นเลข 0–200');
  await env.DB.prepare('UPDATE subjects SET leave_limit = ? WHERE id = ?').bind(v, id).run();
  return json({ ok: true });
}

/* ---------- email notices to students and parents ---------- */

const KINDS = { absence: 'ขาด/ลาเกินกำหนด', work: 'งาน/การส่งงาน', news: 'ข่าวสาร', leave: 'การลา' };

async function notify(env, user, req) {
  const b = await readJson(req);
  const ids = [...new Set((Array.isArray(b.studentIds) ? b.studentIds : []).map(Number).filter(Number.isInteger))];
  const kind = KINDS[b.kind] ? b.kind : 'news';
  const subject = String(b.subject || '').trim().replace(/[\r\n]+/g, ' ').slice(0, 200);
  const body = String(b.body || '').trim().slice(0, 5000);
  const toStudent = b.toStudent !== false;
  const toParent = !!b.toParent;
  // mode: send (default), test (only to the teacher's own address), preview (returns the email, sends nothing)
  const mode = b.mode === 'test' || b.mode === 'preview' ? b.mode : 'send';
  if (!ids.length && mode === 'send') return fail(400, 'เลือกนักเรียนอย่างน้อย 1 คน');
  if (ids.length > 60) return fail(400, 'ส่งได้ครั้งละไม่เกิน 60 คน');
  if (!subject || !body) return fail(400, 'กรอกหัวข้อและข้อความ');
  if (!toStudent && !toParent && mode === 'send') return fail(400, 'เลือกผู้รับ: นักเรียน ผู้ปกครอง หรือทั้งสอง');
  const s = await getSettings(env);
  const cfg = mode === 'preview' ? null : await mailConfig(env, s);
  if (!cfg && mode !== 'preview') return fail(503, 'ผู้ดูแลระบบยังไม่ได้ตั้งค่าอีเมลผู้ส่ง (หน้า ผู้ดูแลระบบ > ตั้งค่า)');

  const students = (
    await env.DB.prepare(`SELECT id, name, email, grade, student_no, parent_email FROM users WHERE role = 's' AND active = 1 AND id IN (${(ids.length ? ids : [0]).map(() => '?').join(',')})`).bind(...(ids.length ? ids : [0])).all()
  ).results;
  if (mode !== 'send') {
    // one example student: the first selected, or a sample when none is selected
    students.splice(1);
    if (!students.length) students.push({ id: 0, name: 'ณัฐชา ตัวอย่างดี', email: user.email, grade: 4, student_no: '10234', parent_email: user.email });
  }
  let subj = null;
  let usage = new Map();
  if (b.subjectId) {
    subj = await env.DB.prepare('SELECT * FROM subjects WHERE id = ?').bind(+b.subjectId).first();
    if (subj) usage = new Map((await usageFor(env, students.map((x) => x.id), [subj.id], termStart(s))).map((u) => [u.studentId, u.used]));
  }
  const fill = (t, st) =>
    t
      .replaceAll('{ชื่อ}', st.name)
      .replaceAll('{ชั้น}', `ม.${st.grade}`)
      .replaceAll('{เลขประจำตัว}', st.student_no || '-')
      .replaceAll('{วิชา}', subj ? subj.name : '-')
      .replaceAll('{ลา}', String(usage.get(st.id) || 0))
      .replaceAll('{ลิมิต}', subj ? String(subj.leave_limit != null ? subj.leave_limit : defLimit(s)) : '-')
      .replaceAll('{ครู}', user.name);
  const msgs = [];
  const skipped = [];
  for (const st of students) {
    const sub = fill(subject, st);
    const txt = fill(body, st);
    const footer = `ส่งโดย ${user.name} ผ่าน ClassNest ITP · ตอบกลับอีเมลนี้เพื่อติดต่อคุณครูโดยตรง`;
    if (toStudent || mode !== 'send') {
      const { html, text } = layout({ title: sub, body: txt, footer });
      msgs.push({ to: st.email, subject: sub, html, text, replyTo: user.email, studentId: st.id, kind, toParent: false, who: st.name });
    }
    if (toParent || mode !== 'send') {
      if ((st.parent_email && RE_MAIL.test(st.parent_email)) || mode !== 'send') {
        const { html, text } = layout({ title: sub, body: `เรียน ผู้ปกครองของ ${st.name} (ม.${st.grade} ITP)\n\n${txt}`, footer });
        msgs.push({ to: st.parent_email || '(ยังไม่มีอีเมลผู้ปกครอง)', subject: `[ผู้ปกครอง] ${sub}`, html, text, replyTo: user.email, studentId: st.id, kind, toParent: true, who: st.name });
      } else skipped.push(st.name);
    }
  }
  if (mode === 'preview') {
    const m = msgs.find((x) => x.toParent === !!b.previewParent);
    return json({ html: m.html, subject: m.subject, to: m.to, student: students[0].name });
  }
  if (mode === 'test') {
    const m = msgs.find((x) => x.toParent === !!b.previewParent);
    const r = await deliver(env, cfg, [{ ...m, to: user.email, subject: '[ทดสอบ] ' + m.subject, studentId: null, kind: 'test', toParent: false }], user.id);
    if (!r[0].ok) return fail(502, 'ส่งไม่สำเร็จ: ' + r[0].error);
    return json({ ok: true, to: user.email });
  }
  if (!msgs.length) return fail(400, 'นักเรียนที่เลือกไม่มีอีเมลผู้ปกครอง');
  const results = await deliver(env, cfg, msgs, user.id);
  const failed = results.map((r, i) => ({ ...r, who: msgs[i].who, parent: msgs[i].toParent })).filter((r) => !r.ok);
  return json({ sent: results.filter((r) => r.ok).length, failed, skipped });
}

async function mailLog(env, user) {
  const rows = await env.DB.prepare(
    `SELECT e.*, s.name AS student_name, u.name AS sender_name FROM emails e LEFT JOIN users s ON s.id = e.student_id LEFT JOIN users u ON u.id = e.sender_id${user.is_admin ? '' : ' WHERE e.sender_id = ?'} ORDER BY e.id DESC LIMIT 300`
  ).bind(...(user.is_admin ? [] : [user.id])).all();
  return json({
    log: rows.results.map((e) => ({ id: e.id, kind: e.kind, to: e.to_addr, parent: !!e.to_parent, subject: e.subject, status: e.status, error: e.error, student: e.student_name, sender: e.sender_name, at: e.created_at })),
  });
}

/* ---------- admin ---------- */

const adminUser = (u) => ({
  id: u.id,
  email: u.email,
  name: u.name,
  role: u.role,
  isAdmin: !!u.is_admin,
  grade: u.grade || null,
  studentNo: u.student_no || '',
  parent: u.parent_email || '',
  active: !!u.active,
  at: u.created_at,
});

function userFields(b, partial) {
  const f = {};
  if (!partial || 'name' in b) f.name = cleanName(b.name);
  if (!partial || 'email' in b) f.email = cleanEmail(b.email);
  if (!partial || 'role' in b) {
    if (b.role !== 't' && b.role !== 's') stop(400, 'เลือกบทบาท: ครู หรือ นักเรียน');
    f.role = b.role;
  }
  if ('grade' in b || !partial) f.grade = b.grade == null || b.grade === '' ? null : +b.grade;
  if ('studentNo' in b) f.student_no = String(b.studentNo || '').trim().slice(0, 30) || null;
  if ('parent' in b) f.parent_email = b.parent ? cleanEmail(b.parent, 'อีเมลผู้ปกครอง') : null;
  if ('isAdmin' in b) f.is_admin = b.isAdmin ? 1 : 0;
  if ('active' in b) f.active = b.active ? 1 : 0;
  return f;
}

async function credentialsMail(env, req, cfg, u, password, by) {
  const origin = new URL(req.url).origin;
  const { html, text } = layout({
    title: 'บัญชี ClassNest ITP ของคุณพร้อมใช้งานแล้ว',
    body: `สวัสดี ${u.name}\n\nผู้ดูแลระบบสร้างบัญชี ClassNest ของโครงการพิเศษ ITP ให้คุณแล้ว\n\nอีเมล: ${u.email}\nรหัสผ่านชั่วคราว: ${password}\n\nเข้าสู่ระบบแล้วเปลี่ยนรหัสผ่านได้ที่เมนูบัญชี (รูปโปรไฟล์มุมขวาบน)`,
    button: { label: 'เข้าสู่ระบบ ClassNest', href: origin },
  });
  return { to: u.email, subject: 'บัญชี ClassNest ITP ของคุณ', html, text, replyTo: by.email, kind: 'account', studentId: u.role === 's' ? u.id : null };
}

async function createUsers(env, req, by) {
  const b = await readJson(req);
  const list = Array.isArray(b.users) ? b.users : [b];
  if (!list.length) return fail(400, 'ไม่มีรายชื่อ');
  if (list.length > 10) return fail(400, 'เพิ่มได้ครั้งละไม่เกิน 10 คน');
  const rows = list.map((x, i) => {
    try {
      const f = userFields(x, false);
      if (f.role === 's' && !GRADES.includes(f.grade)) stop(400, 'นักเรียนต้องเลือกชั้น ม.4 ม.5 หรือ ม.6');
      if (f.role === 't') {
        f.grade = null;
        f.parent_email = null;
        f.student_no = null;
      }
      const pw = x.password ? cleanPassword(x.password) : tempPassword();
      return { f, pw, gen: !x.password };
    } catch (e) {
      e.message = `แถวที่ ${(+x.row || i + 1)}: ${e.message}`;
      throw e;
    }
  });
  const emails = rows.map((r) => r.f.email);
  if (new Set(emails).size !== emails.length) return fail(400, 'มีอีเมลซ้ำกันในรายชื่อ');
  const taken = (await env.DB.prepare(`SELECT email FROM users WHERE email IN (${emails.map(() => '?').join(',')})`).bind(...emails).all()).results;
  if (taken.length) return fail(409, `อีเมลนี้มีบัญชีแล้ว: ${taken.map((t) => t.email).join(', ')}`);
  const created = [];
  for (const r of rows) {
    const salt = randomHex(16);
    const hash = await hashPassword(r.pw, salt);
    const f = r.f;
    const u = await env.DB.prepare(
      'INSERT INTO users (email, name, role, is_admin, grade, student_no, parent_email, pw_hash, pw_salt, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING *'
    ).bind(f.email, f.name, f.role, f.is_admin || 0, f.grade, f.student_no || null, f.parent_email || null, hash, salt, Date.now()).first();
    created.push({ u, pw: r.pw });
  }
  let mailed = null;
  if (b.sendMail) {
    const cfg = await mailConfig(env);
    if (cfg) {
      const msgs = await Promise.all(created.map((c) => credentialsMail(env, req, cfg, c.u, c.pw, by)));
      const res = await deliver(env, cfg, msgs, by.id);
      mailed = res.map((r) => ({ to: r.to, ok: r.ok, error: r.error }));
    } else mailed = created.map((c) => ({ to: c.u.email, ok: false, error: 'ยังไม่ได้ตั้งค่าอีเมลผู้ส่ง' }));
  }
  return json({ users: created.map((c) => ({ ...adminUser(c.u), password: c.pw })), mailed }, 201);
}

async function updateUser(env, req, by, id) {
  const b = await readJson(req);
  const u = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(id).first();
  if (!u) return fail(404, 'ไม่พบผู้ใช้');
  const f = userFields(b, true);
  const role = f.role || u.role;
  const grade = 'grade' in f ? f.grade : u.grade;
  if (role === 's' && !GRADES.includes(grade)) return fail(400, 'นักเรียนต้องเลือกชั้น ม.4 ม.5 หรือ ม.6');
  if (role === 't') {
    f.grade = null;
    f.parent_email = null;
    f.student_no = null;
  } else f.is_admin = 0;
  if (id === by.id && (f.is_admin === 0 || f.active === 0 || role !== 't')) return fail(400, 'ถอดสิทธิ์ผู้ดูแลหรือปิดบัญชีของตัวเองไม่ได้');
  if (f.email && f.email !== u.email) {
    const t = await env.DB.prepare('SELECT 1 FROM users WHERE email = ? AND id != ?').bind(f.email, id).first();
    if (t) return fail(409, 'อีเมลนี้มีบัญชีอื่นใช้แล้ว');
  }
  let password = null;
  if (b.resetPassword || b.password) {
    password = b.password ? cleanPassword(b.password) : tempPassword();
    f.pw_salt = randomHex(16);
    f.pw_hash = await hashPassword(password, f.pw_salt);
  }
  const keys = Object.keys(f);
  if (keys.length) {
    await env.DB.prepare(`UPDATE users SET ${keys.map((k) => k + ' = ?').join(', ')} WHERE id = ?`).bind(...keys.map((k) => f[k]), id).run();
  }
  if (password || f.active === 0) await env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(id).run();
  const nu = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(id).first();
  let mailed = null;
  if (password && b.sendMail) {
    const cfg = await mailConfig(env);
    if (cfg) {
      const r = await deliver(env, cfg, [await credentialsMail(env, req, cfg, nu, password, by)], by.id);
      mailed = r[0];
    } else mailed = { ok: false, error: 'ยังไม่ได้ตั้งค่าอีเมลผู้ส่ง' };
  }
  return json({ user: adminUser(nu), password, mailed });
}

async function deleteUser(env, by, id) {
  if (id === by.id) return fail(400, 'ลบบัญชีของตัวเองไม่ได้');
  const u = await env.DB.prepare('SELECT id FROM users WHERE id = ?').bind(id).first();
  if (!u) return fail(404, 'ไม่พบผู้ใช้');
  try {
    await env.DB.batch([
      env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(id),
      env.DB.prepare('DELETE FROM period_subs WHERE user_id = ?').bind(id),
      env.DB.prepare('UPDATE subjects SET teacher_id = NULL WHERE teacher_id = ?').bind(id),
      env.DB.prepare('DELETE FROM users WHERE id = ?').bind(id),
    ]);
    return json({ ok: true, deleted: true });
  } catch {
    // still referenced (teaching files): keep the record but switch the account off
    await env.DB.batch([
      env.DB.prepare('UPDATE users SET active = 0 WHERE id = ?').bind(id),
      env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(id),
    ]);
    return json({ ok: true, deleted: false });
  }
}

async function listUsers(env) {
  const r = await env.DB.prepare('SELECT * FROM users ORDER BY role DESC, grade, student_no, name').all();
  return json({ users: r.results.map(adminUser) });
}

async function subjectFields(env, b, partial) {
  const f = {};
  if (!partial || 'grade' in b) {
    f.grade = +b.grade;
    if (!GRADES.includes(f.grade)) stop(400, 'เลือกชั้น ม.4 ม.5 หรือ ม.6');
  }
  if (!partial || 'name' in b) {
    f.name = String(b.name || '').trim().replace(/\s+/g, ' ');
    if (!f.name || f.name.length > 80) stop(400, 'กรอกชื่อวิชา');
  }
  if (!partial || 'code' in b) f.code = String(b.code || '').trim().slice(0, 20);
  if (!partial || 'tone' in b) f.tone = TONES.includes(b.tone) ? b.tone : 'pink';
  if (!partial || 'teacherId' in b) {
    f.teacher_id = b.teacherId ? +b.teacherId : null;
    if (f.teacher_id) {
      const t = await env.DB.prepare("SELECT 1 FROM users WHERE id = ? AND role = 't'").bind(f.teacher_id).first();
      if (!t) stop(400, 'ไม่พบครูที่เลือก');
    }
  }
  return f;
}

async function createSubject(env, req) {
  const f = await subjectFields(env, await readJson(req), false);
  const r = await env.DB.prepare('INSERT INTO subjects (grade, name, code, tone, teacher_id, created_at) VALUES (?, ?, ?, ?, ?, ?) RETURNING id')
    .bind(f.grade, f.name, f.code, f.tone, f.teacher_id, Date.now()).first();
  return json({ id: r.id }, 201);
}

async function updateSubject(env, req, id) {
  const b = await readJson(req);
  const su = await env.DB.prepare('SELECT * FROM subjects WHERE id = ?').bind(id).first();
  if (!su) return fail(404, 'ไม่พบวิชา');
  const f = await subjectFields(env, b, true);
  if ('grade' in f && f.grade !== su.grade) {
    const n = await env.DB.prepare('SELECT COUNT(*) AS n FROM slots WHERE subject_id = ?').bind(id).first();
    if (n.n) return fail(400, 'วิชานี้มีคาบในตารางแล้ว ลบคาบออกก่อนเปลี่ยนชั้น');
  }
  if ('teacher_id' in f && f.teacher_id) await checkTeacherFree(env, f.teacher_id, id);
  const keys = Object.keys(f);
  if (keys.length) await env.DB.prepare(`UPDATE subjects SET ${keys.map((k) => k + ' = ?').join(', ')} WHERE id = ?`).bind(...keys.map((k) => f[k]), id).run();
  return json({ ok: true });
}

// a teacher cannot be in two places: check the subject's slots against the teacher's other slots
async function checkTeacherFree(env, teacherId, subjectId) {
  const clash = await env.DB.prepare(
    `SELECT a.weekday, a.start, b.start AS other, su.name, su.grade FROM slots a JOIN slots b ON a.weekday = b.weekday AND a.start < b.end AND b.start < a.end
     JOIN subjects su ON su.id = b.subject_id WHERE a.subject_id = ? AND b.subject_id != ? AND su.teacher_id = ? LIMIT 1`
  ).bind(subjectId, subjectId, teacherId).first();
  if (clash) stop(409, `ครูคนนี้มีคาบ ${clash.name} ม.${clash.grade} เวลา ${clash.other} ชนกับวิชานี้`);
}

async function deleteSubject(env, id) {
  await env.DB.batch([
    env.DB.prepare('DELETE FROM leaves WHERE subject_id = ?').bind(id),
    env.DB.prepare('DELETE FROM slots WHERE subject_id = ?').bind(id),
    env.DB.prepare('DELETE FROM subjects WHERE id = ?').bind(id),
  ]);
  return json({ ok: true });
}

const WD = ['', 'จันทร์', 'อังคาร', 'พุธ', 'พฤหัสบดี', 'ศุกร์'];

async function createSlots(env, req) {
  const b = await readJson(req);
  const su = await env.DB.prepare('SELECT * FROM subjects WHERE id = ?').bind(+b.subjectId).first();
  if (!su) return fail(400, 'เลือกวิชา');
  const days = [...new Set((Array.isArray(b.days) ? b.days : [b.weekday]).map(Number))].filter((d) => d >= 1 && d <= 5);
  const start = String(b.start || '');
  const end = String(b.end || '');
  if (!days.length) return fail(400, 'เลือกวันอย่างน้อย 1 วัน');
  if (!RE_TIME.test(start) || !RE_TIME.test(end) || end <= start) return fail(400, 'เวลาเริ่มต้องอยู่ก่อนเวลาเลิก');
  for (const d of days) {
    const c = await env.DB.prepare(
      'SELECT su.name, sl.start, sl.end FROM slots sl JOIN subjects su ON su.id = sl.subject_id WHERE sl.grade = ? AND sl.weekday = ? AND sl.start < ? AND ? < sl.end LIMIT 1'
    ).bind(su.grade, d, end, start).first();
    if (c) return fail(409, `วัน${WD[d]} ม.${su.grade} มีคาบ ${c.name} ${c.start}–${c.end} อยู่แล้ว`);
    if (su.teacher_id) {
      const t = await env.DB.prepare(
        'SELECT su.name, su.grade, sl.start FROM slots sl JOIN subjects su ON su.id = sl.subject_id WHERE su.teacher_id = ? AND sl.weekday = ? AND sl.start < ? AND ? < sl.end LIMIT 1'
      ).bind(su.teacher_id, d, end, start).first();
      if (t) return fail(409, `วัน${WD[d]} ครูประจำวิชานี้สอน ${t.name} ม.${t.grade} เวลา ${t.start} อยู่แล้ว`);
    }
  }
  await env.DB.batch(days.map((d) => env.DB.prepare('INSERT INTO slots (grade, weekday, start, end, subject_id) VALUES (?, ?, ?, ?, ?)').bind(su.grade, d, start, end, su.id)));
  return json({ ok: true, count: days.length }, 201);
}

async function deleteSlot(env, id) {
  await env.DB.prepare('DELETE FROM slots WHERE id = ?').bind(id).run();
  return json({ ok: true });
}

async function adminSettings(env) {
  const s = await getSettings(env);
  const envMail = !!(env.SMTP_HOST && env.SMTP_USER && env.SMTP_PASS);
  return json({
    termStart: s.term_start || '',
    defaultLimit: defLimit(s),
    smtpHost: envMail ? env.SMTP_HOST : s.smtp_host || 'smtp.gmail.com',
    smtpPort: envMail ? +env.SMTP_PORT || 465 : +s.smtp_port || 465,
    smtpUser: envMail ? env.SMTP_USER : s.smtp_user || '',
    smtpFrom: envMail ? env.MAIL_FROM || '' : s.smtp_from || '',
    hasPass: envMail || !!s.smtp_pass,
    fromName: (envMail ? env.MAIL_FROM_NAME : s.mail_from_name) || 'ClassNest ITP',
    mailFromEnv: envMail,
    ready: !!(await mailConfig(env, s)),
  });
}

async function saveSettings(env, req) {
  const b = await readJson(req);
  const put = [];
  const set = (k, v) => put.push(env.DB.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').bind(k, String(v)));
  const del = (k) => put.push(env.DB.prepare('DELETE FROM settings WHERE key = ?').bind(k));
  if ('termStart' in b) {
    if (b.termStart && !RE_DAY.test(b.termStart)) return fail(400, 'วันเปิดภาคเรียนไม่ถูกต้อง');
    b.termStart ? set('term_start', b.termStart) : del('term_start');
  }
  if ('defaultLimit' in b) {
    const v = Number(b.defaultLimit);
    if (!Number.isInteger(v) || v < 0 || v > 200) return fail(400, 'จำนวนคาบลาต้องเป็นเลข 0–200');
    set('default_leave_limit', v);
  }
  if ('smtpHost' in b) {
    const h = String(b.smtpHost || '').trim();
    if (h && !/^[a-z0-9.-]+$/i.test(h)) return fail(400, 'ชื่อเซิร์ฟเวอร์อีเมลไม่ถูกต้อง');
    h ? set('smtp_host', h) : del('smtp_host');
  }
  if ('smtpPort' in b) {
    const p = Number(b.smtpPort);
    if (!Number.isInteger(p) || p < 1 || p > 65535 || p === 25) return fail(400, 'พอร์ตต้องเป็น 465 หรือ 587');
    set('smtp_port', p);
  }
  if ('smtpUser' in b) {
    const u = String(b.smtpUser || '').trim();
    if (u && !RE_MAIL.test(u)) return fail(400, 'อีเมลผู้ส่งไม่ถูกต้อง');
    u ? set('smtp_user', u) : del('smtp_user');
  }
  if ('smtpFrom' in b) {
    // address shown as the sender when the SMTP login is not itself a mailbox (Brevo, SendGrid, ...)
    const f = String(b.smtpFrom || '').trim();
    if (f && !RE_MAIL.test(f)) return fail(400, 'อีเมลที่แสดงเป็นผู้ส่งไม่ถูกต้อง');
    f ? set('smtp_from', f) : del('smtp_from');
  }
  if ('smtpPass' in b && b.smtpPass) set('smtp_pass', await seal(env, String(b.smtpPass).replace(/\s+/g, '')));
  if (b.clearPass) del('smtp_pass');
  if ('fromName' in b) set('mail_from_name', String(b.fromName || 'ClassNest ITP').replace(/[\r\n<>"]/g, '').slice(0, 60) || 'ClassNest ITP');
  if (put.length) await env.DB.batch(put);
  return adminSettings(env);
}

async function mailTest(env, req, user) {
  const b = await readJson(req);
  const to = b.to ? cleanEmail(b.to) : user.email;
  const cfg = await mailConfig(env);
  if (!cfg) return fail(400, 'กรอกอีเมลผู้ส่งและรหัสผ่านแอปก่อน แล้วกดบันทึก');
  if (b.all) return mailSamples(env, req, cfg, user, to);
  const { html, text } = layout({ title: 'ทดสอบการส่งอีเมล', body: `ถ้าคุณเห็นข้อความนี้ แปลว่า ClassNest ITP ส่งอีเมลได้แล้ว\n\nทดสอบโดย ${user.name}` });
  const r = await deliver(env, cfg, [{ to, subject: 'ทดสอบอีเมลจาก ClassNest ITP', html, text, kind: 'test' }], user.id);
  if (!r[0].ok) return fail(502, 'ส่งไม่สำเร็จ: ' + r[0].error);
  return json({ ok: true, to });
}

// One of every kind of email the system sends, all to one address, so staff can see each before it goes to students and parents.
async function mailSamples(env, req, cfg, user, to) {
  const origin = new URL(req.url).origin;
  const st = { name: 'ณัฐชา ตัวอย่างดี', grade: 4, no: '68101' };
  const footer = `ส่งโดย ${user.name} ผ่าน ClassNest ITP · ตอบกลับอีเมลนี้เพื่อติดต่อคุณครูโดยตรง`;
  const parent = (t) => `เรียน ผู้ปกครองของ ${st.name} (ม.${st.grade} ITP)\n\n${t}`;
  const absence = `เรียน ${st.name} (ม.${st.grade})\n\nขณะนี้มีการลาเรียนวิชาฟิสิกส์แล้ว 4 คาบ จากที่ลาได้ไม่เกิน 4 คาบต่อภาคเรียน หากขาดหรือลาเกินกำหนดอาจไม่มีสิทธิ์สอบปลายภาค\n\nกรุณาเข้าเรียนให้สม่ำเสมอ หากมีเหตุจำเป็นโปรดติดต่อครูผู้สอน\n\n${user.name}`;
  const work = `เรียน ${st.name} (ม.${st.grade})\n\nยังไม่ได้ส่งงาน "แบบฝึกหัดลำดับและอนุกรม" วิชาคณิตศาสตร์เพิ่มเติม ซึ่งครบกำหนดส่งวันศุกร์ที่ผ่านมา\n\nกรุณาส่งภายในวันศุกร์นี้ หากมีปัญหาโปรดติดต่อครูผู้สอน\n\n${user.name}`;
  const news = `เรียน นักเรียนโครงการ ITP ม.${st.grade}\n\nสัปดาห์หน้าวันพุธจะมีการสอบย่อยวิชาคณิตศาสตร์เพิ่มเติม บทลำดับและอนุกรม ในคาบเรียนปกติ\n\nเตรียมเครื่องคิดเลขและอุปกรณ์มาให้พร้อม\n\n${user.name}`;
  const leave = `เรียน ${st.name} (ม.${st.grade})\n\nใบลาวันศุกร์ช่วงบ่าย (กิจกรรมโรงเรียน: แข่งขันหุ่นยนต์ระดับจังหวัด) ได้รับการอนุมัติแล้ว ขณะนี้ลาวิชา Programming ไปแล้ว 2 คาบ จาก 5 คาบ\n\n${user.name}`;
  const L = [
    ['ทดสอบการส่งอีเมล', layout({ title: 'ทดสอบการส่งอีเมล', body: `ถ้าคุณเห็นข้อความนี้ แปลว่า ClassNest ITP ส่งอีเมลได้แล้ว\n\nทดสอบโดย ${user.name}` })],
    [`แจ้งการลาเรียนวิชาฟิสิกส์ ของ ${st.name}`, layout({ title: `แจ้งการลาเรียนวิชาฟิสิกส์ ของ ${st.name}`, body: absence, footer })],
    [`[ผู้ปกครอง] แจ้งการลาเรียนวิชาฟิสิกส์ ของ ${st.name}`, layout({ title: `แจ้งการลาเรียนวิชาฟิสิกส์ ของ ${st.name}`, body: parent(absence), footer })],
    [`งานค้างส่ง วิชาคณิตศาสตร์เพิ่มเติม: ${st.name}`, layout({ title: `งานค้างส่ง วิชาคณิตศาสตร์เพิ่มเติม`, body: work, footer })],
    [`[ผู้ปกครอง] งานค้างส่ง วิชาคณิตศาสตร์เพิ่มเติม: ${st.name}`, layout({ title: `งานค้างส่ง วิชาคณิตศาสตร์เพิ่มเติม`, body: parent(work), footer })],
    ['ข่าวสาร: สอบย่อยคณิตศาสตร์สัปดาห์หน้า', layout({ title: 'สอบย่อยคณิตศาสตร์สัปดาห์หน้า', body: news, footer })],
    [`ผลการลา: อนุมัติแล้ว (${st.name})`, layout({ title: 'ใบลาได้รับการอนุมัติแล้ว', body: leave, footer })],
    ['สอนแทน: ฟิสิกส์ ม.6 คาบ 13:00', layout({ title: 'คุณได้รับมอบหมายให้สอนแทน', body: `เรียน ครูผู้สอนแทน\n\n${user.name} ขอให้คุณช่วยเข้าสอนแทนในคาบ\nฟิสิกส์ ม.6 ITP · วันพุธ เวลา 13:00–13:50 น.\n\nเปิด ClassNest เพื่อดูไฟล์การสอนและรายชื่อนักเรียนที่ลาในคาบนี้`, button: { label: 'เปิด ClassNest', href: origin } })],
    ['บัญชี ClassNest ITP ของคุณ', layout({ title: 'บัญชี ClassNest ITP ของคุณพร้อมใช้งานแล้ว', body: `สวัสดี ${st.name}\n\nผู้ดูแลระบบสร้างบัญชี ClassNest ของโครงการพิเศษ ITP ให้คุณแล้ว\n\nอีเมล: student@example.com\nรหัสผ่านชั่วคราว: (ตัวอย่างเท่านั้น ใช้เข้าระบบไม่ได้)\n\nเข้าสู่ระบบแล้วเปลี่ยนรหัสผ่านได้ที่เมนูบัญชี (รูปโปรไฟล์มุมขวาบน)`, button: { label: 'เข้าสู่ระบบ ClassNest', href: origin } })],
  ];
  const msgs = L.map(([subject, { html, text }], i) => ({ to, subject: `[ตัวอย่าง ${i + 1}/${L.length}] ${subject}`, html, text, replyTo: user.email, kind: 'test' }));
  const r = await deliver(env, cfg, msgs, user.id);
  const sent = r.filter((x) => x.ok).length;
  if (!sent) return fail(502, 'ส่งไม่สำเร็จ: ' + r[0].error);
  return json({ ok: true, to, sent, total: msgs.length, failed: r.map((x, i) => (x.ok ? null : `${L[i][0]}: ${x.error}`)).filter(Boolean) });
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
    if (path === '/auth/login' && method === 'POST') return await login(env, request);
    if (path === '/auth/logout' && method === 'POST') return await logout(env, request);
    if (path === '/auth/setup' && method === 'POST') return await setup(env, request);

    const user = await currentUser(env, request);
    if (path === '/auth/me' && method === 'GET') {
      return json({ user: user ? publicUser(user) : null, setup: user ? false : (await adminCount(env)) === 0 });
    }
    if (!user) return fail(401, 'กรุณาเข้าสู่ระบบ');
    const T = user.role === 't';
    let m;

    if (path === '/auth/password' && method === 'POST') return await changePassword(env, request, user);
    if (path === '/school' && method === 'GET') return await school(env, user);
    if (path === '/periods' && method === 'GET') return await periods(env, user, url);

    if (!T) {
      if (path === '/leaves' && method === 'GET') return await myLeaves(env, user);
      if (path === '/leaves' && method === 'POST') return await requestLeave(env, user, request);
      if ((m = path.match(/^\/leaves\/(\d+)$/)) && method === 'DELETE') return await cancelLeave(env, user, 'id', +m[1]);
      if ((m = path.match(/^\/leaves\/batch\/([0-9a-f]{16})$/)) && method === 'DELETE') return await cancelLeave(env, user, 'batch', m[1]);
      return fail(403, 'ส่วนนี้สำหรับคุณครู');
    }

    if (path === '/history' && method === 'GET') return await history(env);
    if (path === '/files' && method === 'POST') return await uploadFiles(env, request, user);
    if (path === '/subs' && method === 'POST') return await setSub(env, request, user, true);
    if (path === '/subs' && method === 'DELETE') return await setSub(env, request, user, false);
    if (path === '/absences' && method === 'POST') return await setAbsence(env, request, user, true);
    if (path === '/absences' && method === 'DELETE') return await setAbsence(env, request, user, false);
    if ((m = path.match(/^\/files\/([0-9a-f]{24})$/))) {
      if (method === 'GET') return await downloadFile(env, m[1]);
      if (method === 'DELETE') return await deleteFile(env, m[1], user);
    }
    if (path === '/leaves/review' && method === 'GET') return await reviewLeaves(env, user, url);
    if (path === '/leaves/decide' && method === 'POST') return await decideLeaves(env, user, request);
    if ((m = path.match(/^\/subjects\/(\d+)\/limit$/)) && method === 'PUT') return await setLimit(env, user, +m[1], request);
    if (path === '/notify' && method === 'POST') return await notify(env, user, request);
    if (path === '/notify/log' && method === 'GET') return await mailLog(env, user);

    if (!path.startsWith('/admin/')) return fail(404, 'ไม่พบ');
    if (!user.is_admin) return fail(403, 'ส่วนนี้สำหรับผู้ดูแลระบบ');
    if (path === '/admin/users' && method === 'GET') return await listUsers(env);
    if (path === '/admin/users' && method === 'POST') return await createUsers(env, request, user);
    if ((m = path.match(/^\/admin\/users\/(\d+)$/))) {
      if (method === 'PATCH') return await updateUser(env, request, user, +m[1]);
      if (method === 'DELETE') return await deleteUser(env, user, +m[1]);
    }
    if (path === '/admin/subjects' && method === 'POST') return await createSubject(env, request);
    if ((m = path.match(/^\/admin\/subjects\/(\d+)$/))) {
      if (method === 'PATCH') return await updateSubject(env, request, +m[1]);
      if (method === 'DELETE') return await deleteSubject(env, +m[1]);
    }
    if (path === '/admin/slots' && method === 'POST') return await createSlots(env, request);
    if ((m = path.match(/^\/admin\/slots\/(\d+)$/)) && method === 'DELETE') return await deleteSlot(env, +m[1]);
    if (path === '/admin/settings' && method === 'GET') return await adminSettings(env);
    if (path === '/admin/settings' && method === 'PUT') return await saveSettings(env, request);
    if (path === '/admin/mail-test' && method === 'POST') return await mailTest(env, request, user);

    return fail(404, 'ไม่พบ');
  } catch (e) {
    if (e instanceof HttpError) return fail(e.status, e.message);
    console.error(e);
    return fail(500, 'เซิร์ฟเวอร์ขัดข้อง ลองใหม่อีกครั้ง');
  }
}
