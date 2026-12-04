# ClassNest ห้องเรียนออนไลน์

เว็บ: https://classnest-7sa.pages.dev

## โครงสร้าง

- `public/index.html` หน้าเว็บทั้งหมด (ไฟล์เดียว)
- `functions/api/[[path]].js` API บน Cloudflare Pages Functions: สมัครสมาชิก เข้าสู่ระบบ ไฟล์ประจำคาบ และการลงชื่อสอนแทน
- `schema.sql` ตารางในฐานข้อมูล Cloudflare D1
- `wrangler.toml` การตั้งค่า Cloudflare (ฐานข้อมูล D1 `DB` และที่เก็บไฟล์ KV `FILES`)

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
wrangler pages dev
```

## Deploy

```bash
wrangler pages deploy --project-name classnest --branch main
```

เปลี่ยนรหัสลงทะเบียนครู: `wrangler pages secret put TEACHER_CODE --project-name classnest`
