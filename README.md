# ClassNest ห้องเรียนออนไลน์

เว็บ: https://classnestitp.pkkhossupply.workers.dev

Cloudflare Workers Builds ต่อกับ repo นี้ไว้แล้ว push ขึ้น `main` เมื่อไหร่ เว็บจะ deploy ใหม่เอง

## โครงสร้าง

- `public/index.html` หน้าเว็บทั้งหมด (ไฟล์เดียว)
- `src/worker.js` Worker หลัก: ส่ง `/api/*` ไปที่ API ที่เหลือเสิร์ฟไฟล์จาก `public/`
- `src/api.js` API: สมัครสมาชิก เข้าสู่ระบบ ไฟล์ประจำคาบ และการลงชื่อสอนแทน
- `schema.sql` ตารางในฐานข้อมูล Cloudflare D1
- `wrangler.toml` การตั้งค่า Worker `classnestitp` (ฐานข้อมูล D1 `DB` และที่เก็บไฟล์ KV `FILES`)

## สิ่งที่ใช้งานได้จริง

- สมัครสมาชิกและเข้าสู่ระบบด้วยอีเมลและรหัสผ่าน (รหัสผ่านเก็บแบบ PBKDF2 ไม่เก็บตัวจริง)
- ครูต้องใส่ "รหัสลงทะเบียนครู" ตอนสมัคร ค่านี้เก็บเป็น secret `TEACHER_CODE` ใน Cloudflare ไม่อยู่ใน repo
- ตารางเรียนที่ซิงค์กับเวลาจริง จุดจะเลื่อนไปอยู่ที่คาบที่กำลังเรียน
- ครูแนบไฟล์ให้แต่ละคาบ (ไม่เกิน 20 MB ต่อไฟล์) เก็บเป็นประวัติการสอน
- ครูลงชื่อสอนแทนในแต่ละคาบได้ นักเรียนเห็นชื่อครูที่สอนแทนในตารางของตัวเอง

ข้อมูลวิชา นักเรียน งาน และการเช็คชื่อ ยังเป็นข้อมูลตัวอย่างในหน้าเว็บ

## รันบนเครื่อง

```bash
npm i -g wrangler
echo 'TEACHER_CODE=TEST-CODE' > .dev.vars
wrangler d1 execute classnest-db --local --file schema.sql
wrangler dev
```

## Deploy

ปกติแค่ push ขึ้น `main` ถ้าจะ deploy เอง:

```bash
wrangler deploy
```

เปลี่ยนรหัสลงทะเบียนครู: `wrangler secret put TEACHER_CODE`
