-- متابع الطاعات: مخطط قاعدة البيانات (SQLite)
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,                       -- scrypt$salt$key
  role TEXT NOT NULL CHECK(role IN('supervisor','parent')),
  display_name TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS students(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS parent_students(      -- جدول الربط
  parent_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  student_id INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
  PRIMARY KEY(parent_id,student_id)
);
CREATE INDEX IF NOT EXISTS idx_ps_student ON parent_students(student_id);
CREATE TABLE IF NOT EXISTS settings(               -- صف واحد فقط
  id INTEGER PRIMARY KEY CHECK(id=1),
  start_date TEXT NOT NULL, end_date TEXT NOT NULL,
  fajr_enabled INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS disabled_days(day TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS records(
  student_id INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
  day TEXT NOT NULL,
  fajr TEXT CHECK(fajr IN('mosque','home','missed')),
  dhuhr TEXT CHECK(dhuhr IN('mosque','home','missed')),
  asr TEXT CHECK(asr IN('mosque','home','missed')),
  maghrib TEXT CHECK(maghrib IN('mosque','home','missed')),
  isha TEXT CHECK(isha IN('mosque','home','missed')),
  athkar_morning INTEGER CHECK(athkar_morning IN(0,1)),
  athkar_evening INTEGER CHECK(athkar_evening IN(0,1)),
  birr TEXT CHECK(birr IN('done','reminder')),
  note TEXT NOT NULL DEFAULT '',
  updated_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY(student_id,day)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_records_day ON records(day);
CREATE TABLE IF NOT EXISTS sessions(
  token_hash TEXT PRIMARY KEY,                       -- SHA-256 للتوكن
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
