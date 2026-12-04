// Minimal SMTP client for Workers (cloudflare:sockets). Works with Gmail (smtp.gmail.com:465 + an App Password)
// and any provider that offers SMTP on 465 (TLS), 587 (STARTTLS) or, for local tests only, a plain port.
import { connect } from 'cloudflare:sockets';

const enc = new TextEncoder();
const dec = new TextDecoder();
const TIMEOUT = 20000;

export const RE_MAIL = /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/;

const b64 = (s) => {
  const bytes = typeof s === 'string' ? enc.encode(s) : s;
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(bin);
};
const wrap = (s) => s.replace(/.{1,76}/g, '$&\r\n');
const oneLine = (s) => String(s || '').replace(/[\r\n]+/g, ' ').trim();

// RFC 2047 encoded-words, split on character boundaries so each word stays short
function encodeWord(s) {
  s = oneLine(s);
  if (/^[\x20-\x7e]*$/.test(s) && s.length < 70) return s;
  const words = [];
  let cur = '';
  for (const ch of s) {
    if (enc.encode(cur + ch).length > 42) {
      words.push(cur);
      cur = '';
    }
    cur += ch;
  }
  if (cur) words.push(cur);
  return words.map((w) => `=?UTF-8?B?${b64(w)}?=`).join('\r\n ');
}

export function buildMessage({ from, fromName, to, replyTo, subject, text, html }) {
  const boundary = 'cn' + crypto.randomUUID().replace(/-/g, '');
  const domain = from.split('@')[1] || 'classnest';
  const head = [
    `From: ${encodeWord(fromName || 'ClassNest ITP')} <${from}>`,
    `To: <${to}>`,
    replyTo ? `Reply-To: <${replyTo}>` : null,
    `Subject: ${encodeWord(subject)}`,
    `Date: ${new Date().toUTCString().replace('GMT', '+0000')}`,
    `Message-ID: <${crypto.randomUUID()}@${domain}>`,
    'MIME-Version: 1.0',
    `Content-Type: multipart/alternative; boundary="${boundary}"`,
  ].filter(Boolean);
  const part = (type, body) =>
    `--${boundary}\r\nContent-Type: ${type}; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n${wrap(b64(body))}`;
  return `${head.join('\r\n')}\r\n\r\n${part('text/plain', text)}${part('text/html', html)}--${boundary}--\r\n`;
}

const withTimeout = (p, what) =>
  Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error(`SMTP หมดเวลา (${what})`)), TIMEOUT))]);

export async function openSmtp(cfg) {
  const port = +cfg.port || 465;
  const mode = cfg.secure || (port === 465 ? 'on' : port === 587 || port === 25 ? 'starttls' : 'off');
  let sock = connect({ hostname: cfg.host, port }, { secureTransport: mode, allowHalfOpen: false });
  let reader = sock.readable.getReader();
  let writer = sock.writable.getWriter();
  let buf = '';

  async function reply() {
    for (;;) {
      const lines = buf.split('\r\n');
      for (let i = 0; i < lines.length - 1; i++) {
        if (/^\d{3}(?: |$)/.test(lines[i])) {
          buf = lines.slice(i + 1).join('\r\n');
          return { code: +lines[i].slice(0, 3), text: lines.slice(0, i + 1).join(' | ') };
        }
      }
      const { value, done } = await withTimeout(reader.read(), 'รอคำตอบ');
      if (done) throw new Error('เซิร์ฟเวอร์อีเมลปิดการเชื่อมต่อ');
      buf += dec.decode(value, { stream: true });
    }
  }
  async function cmd(line, ok, hide) {
    if (line != null) await writer.write(enc.encode(line + '\r\n'));
    const r = await reply();
    if (!ok.includes(r.code)) {
      const what = hide ? 'AUTH' : line ? line.split(' ')[0] : 'เชื่อมต่อ';
      const err = new Error(`${what}: ${r.text}`.slice(0, 300));
      err.code = r.code;
      throw err;
    }
    return r;
  }

  await cmd(null, [220]);
  await cmd('EHLO classnest.local', [250]);
  if (mode === 'starttls') {
    await cmd('STARTTLS', [220]);
    reader.releaseLock();
    writer.releaseLock();
    sock = sock.startTls();
    reader = sock.readable.getReader();
    writer = sock.writable.getWriter();
    await cmd('EHLO classnest.local', [250]);
  }
  if (cfg.user) {
    try {
      await cmd('AUTH PLAIN ' + b64(`\0${cfg.user}\0${cfg.pass}`), [235], true);
    } catch (e) {
      throw new Error(
        e.code === 535
          ? 'อีเมลหรือรหัสผ่านแอป (App Password) ของบัญชีผู้ส่งไม่ถูกต้อง'
          : e.message
      );
    }
  }

  return {
    async send(msg) {
      if (!RE_MAIL.test(msg.to)) throw new Error('อีเมลผู้รับไม่ถูกต้อง');
      await cmd(`MAIL FROM:<${cfg.from}>`, [250]);
      await cmd(`RCPT TO:<${msg.to}>`, [250, 251]);
      await cmd('DATA', [354]);
      const data = buildMessage({ ...msg, from: cfg.from, fromName: cfg.fromName });
      // base64 bodies never start a line with ".", but headers could; dot-stuff to be safe
      await writer.write(enc.encode(data.replace(/\r\n\./g, '\r\n..') + '.\r\n'));
      await cmd(null, [250]);
    },
    async reset() {
      try {
        await cmd('RSET', [250]);
      } catch {}
    },
    async close() {
      try {
        await writer.write(enc.encode('QUIT\r\n'));
        await Promise.race([reply(), new Promise((r) => setTimeout(r, 2000))]);
      } catch {}
      try {
        await sock.close();
      } catch {}
    },
  };
}

// Send many messages over one connection. Returns [{to, ok, error}] in order; never throws for a single bad address.
export async function sendAll(cfg, messages) {
  const out = [];
  let smtp;
  try {
    smtp = await openSmtp(cfg);
  } catch (e) {
    return messages.map((m) => ({ to: m.to, ok: false, error: e.message }));
  }
  try {
    for (const m of messages) {
      try {
        await smtp.send(m);
        out.push({ to: m.to, ok: true });
      } catch (e) {
        out.push({ to: m.to, ok: false, error: e.message });
        if (/ปิดการเชื่อมต่อ|หมดเวลา/.test(e.message)) {
          // connection is gone: fail the rest with the same reason
          for (const r of messages.slice(out.length)) out.push({ to: r.to, ok: false, error: e.message });
          break;
        }
        await smtp.reset();
      }
    }
  } finally {
    await smtp.close();
  }
  return out;
}

const escHtml = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

// A plain, friendly HTML layout for every ClassNest email
export function layout({ title, body, footer, button }) {
  const paras = escHtml(body)
    .split(/\n{2,}/)
    .map((p) => `<p style="margin:0 0 14px;line-height:1.7">${p.replace(/\n/g, '<br>')}</p>`)
    .join('');
  const btn = button
    ? `<p style="margin:22px 0 6px"><a href="${escHtml(button.href)}" style="display:inline-block;background:#141119;color:#fff;text-decoration:none;padding:12px 22px;border-radius:999px;font-weight:600">${escHtml(button.label)}</a></p>`
    : '';
  const html = `<!doctype html><html><body style="margin:0;background:#F7F5F6;font-family:'Noto Sans Thai','Sarabun',Tahoma,Arial,sans-serif;color:#141119">
<div style="max-width:560px;margin:0 auto;padding:28px 16px">
<div style="font-weight:700;font-size:15px;margin-bottom:14px"><span style="display:inline-block;width:12px;height:12px;border-radius:4px;background:linear-gradient(135deg,#FFB6D0,#A9D9FF);margin-right:8px;vertical-align:-1px"></span>ClassNest ITP</div>
<div style="background:#fff;border-radius:20px;padding:26px 24px;border:1px solid rgba(20,16,30,.08)">
<h1 style="font-size:20px;margin:0 0 16px;line-height:1.4">${escHtml(title)}</h1>${paras}${btn}</div>
<p style="font-size:12px;color:#6B6474;margin:14px 6px;line-height:1.6">${escHtml(footer || 'อีเมลนี้ส่งจากระบบ ClassNest ของโครงการพิเศษ ITP')}</p></div></body></html>`;
  const text = `${title}\n\n${body}${button ? `\n\n${button.label}: ${button.href}` : ''}\n\n--\n${footer || 'ClassNest ITP'}`;
  return { html, text };
}
