-- ClassNest ITP: admin-created accounts, timetable, leave requests, teacher absences, email log.
-- Applied once to the existing database: wrangler d1 execute classnest-db --remote --file migrations/0002_itp.sql
ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN grade INTEGER;
ALTER TABLE users ADD COLUMN student_no TEXT;
ALTER TABLE users ADD COLUMN parent_email TEXT;
ALTER TABLE users ADD COLUMN active INTEGER NOT NULL DEFAULT 1;
ALTER TABLE period_subs ADD COLUMN assigned_by INTEGER;

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS subjects (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  grade INTEGER NOT NULL CHECK (grade IN (4, 5, 6)),
  name TEXT NOT NULL,
  code TEXT NOT NULL DEFAULT '',
  tone TEXT NOT NULL DEFAULT 'pink',
  teacher_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  leave_limit INTEGER,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS slots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  grade INTEGER NOT NULL CHECK (grade IN (4, 5, 6)),
  weekday INTEGER NOT NULL CHECK (weekday BETWEEN 1 AND 5),
  start TEXT NOT NULL,
  end TEXT NOT NULL,
  subject_id INTEGER NOT NULL REFERENCES subjects(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_slots ON slots(grade, weekday, start);

CREATE TABLE IF NOT EXISTS leaves (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  student_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  day TEXT NOT NULL,
  period TEXT NOT NULL,
  subject_id INTEGER NOT NULL REFERENCES subjects(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('period', 'am', 'pm')),
  ltype TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  batch TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
  decided_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  decided_at INTEGER,
  created_at INTEGER NOT NULL,
  UNIQUE (student_id, day, period)
);
CREATE INDEX IF NOT EXISTS idx_leaves_subject ON leaves(subject_id, day);
CREATE INDEX IF NOT EXISTS idx_leaves_day ON leaves(day);

CREATE TABLE IF NOT EXISTS absences (
  day TEXT NOT NULL,
  period TEXT NOT NULL,
  teacher_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  reason TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  PRIMARY KEY (day, period)
);

CREATE TABLE IF NOT EXISTS emails (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sender_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  student_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  kind TEXT NOT NULL,
  to_addr TEXT NOT NULL,
  to_parent INTEGER NOT NULL DEFAULT 0,
  subject TEXT NOT NULL,
  status TEXT NOT NULL,
  error TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_emails_sender ON emails(sender_id, id);
