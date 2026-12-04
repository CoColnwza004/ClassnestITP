-- ClassNest ITP database (Cloudflare D1): full schema for a new database.
-- An existing database from before accounts were admin-managed needs migrations/0002_itp.sql instead.
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  name TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('t', 's')),
  is_admin INTEGER NOT NULL DEFAULT 0,
  grade INTEGER,
  student_no TEXT,
  parent_email TEXT,
  active INTEGER NOT NULL DEFAULT 1,
  pw_hash TEXT NOT NULL,
  pw_salt TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS login_fails (
  email TEXT NOT NULL COLLATE NOCASE,
  at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_login_fails ON login_fails(email, at);

-- files a teacher attaches to one period on one day (the teaching log); bytes live in KV under the same id
CREATE TABLE IF NOT EXISTS period_files (
  id TEXT PRIMARY KEY,
  day TEXT NOT NULL,
  period TEXT NOT NULL,
  name TEXT NOT NULL,
  type TEXT NOT NULL,
  size INTEGER NOT NULL,
  user_id INTEGER NOT NULL REFERENCES users(id),
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_period_files_day ON period_files(day, period);

-- teachers who signed up to cover (substitute) a period on one day
CREATE TABLE IF NOT EXISTS period_subs (
  day TEXT NOT NULL,
  period TEXT NOT NULL,
  user_id INTEGER NOT NULL REFERENCES users(id),
  created_at INTEGER NOT NULL,
  assigned_by INTEGER,
  PRIMARY KEY (day, period, user_id)
);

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
