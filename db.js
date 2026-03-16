const path = require("path");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");

const db = new Database(path.join(__dirname, "data.db"));

function randomDigits(count) {
  let out = "";
  for (let i = 0; i < count; i += 1) {
    out += Math.floor(Math.random() * 10);
  }
  return out;
}

function generateLoginCode() {
  return `usrl_${randomDigits(8)}`;
}

function init() {
  db.pragma("journal_mode = WAL");

  db.prepare(
    "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE, password_hash TEXT NOT NULL, role TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL DEFAULT (datetime('now')))"
  ).run();

  db.prepare(
    "CREATE TABLE IF NOT EXISTS groups (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL DEFAULT (datetime('now')))"
  ).run();

  db.prepare(
    "CREATE TABLE IF NOT EXISTS subjects (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL DEFAULT (datetime('now')))"
  ).run();

  db.prepare(
    "CREATE TABLE IF NOT EXISTS questions (id INTEGER PRIMARY KEY AUTOINCREMENT, question TEXT NOT NULL, option_a TEXT NOT NULL, option_b TEXT NOT NULL, option_c TEXT NOT NULL, option_d TEXT NOT NULL, correct_option TEXT NOT NULL, image_url TEXT, created_at TEXT NOT NULL DEFAULT (datetime('now')))"
  ).run();

  db.prepare(
    "CREATE TABLE IF NOT EXISTS options (id INTEGER PRIMARY KEY AUTOINCREMENT, question_id INTEGER NOT NULL, text TEXT NOT NULL, is_correct INTEGER NOT NULL DEFAULT 0, position INTEGER NOT NULL)"
  ).run();

  db.prepare(
    "CREATE TABLE IF NOT EXISTS quiz_sessions (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, total INTEGER NOT NULL DEFAULT 0, score INTEGER NOT NULL DEFAULT 0, started_at TEXT NOT NULL DEFAULT (datetime('now')), finished_at TEXT, expires_at TEXT)"
  ).run();

  db.prepare(
    "CREATE TABLE IF NOT EXISTS quiz_answers (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id INTEGER NOT NULL, question_id INTEGER NOT NULL, selected_option TEXT NOT NULL, is_correct INTEGER NOT NULL DEFAULT 0, answered_at TEXT NOT NULL DEFAULT (datetime('now')), UNIQUE(session_id, question_id))"
  ).run();

  db.prepare(
    "CREATE TABLE IF NOT EXISTS quiz_session_questions (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id INTEGER NOT NULL, question_id INTEGER NOT NULL, position INTEGER NOT NULL, UNIQUE(session_id, question_id), UNIQUE(session_id, position))"
  ).run();

  db.prepare(
    "CREATE TABLE IF NOT EXISTS leads (id INTEGER PRIMARY KEY AUTOINCREMENT, full_name TEXT NOT NULL, age INTEGER, phone TEXT, source TEXT, subject TEXT, stage TEXT NOT NULL, status TEXT, assigned_to TEXT, notes TEXT, trial_date TEXT, trial_time TEXT, is_client INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT (datetime('now')), updated_at TEXT NOT NULL DEFAULT (datetime('now')))"
  ).run();

  db.prepare(
    "CREATE TABLE IF NOT EXISTS locations (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, branch TEXT NOT NULL DEFAULT 'WECAN', section TEXT NOT NULL DEFAULT 'WECAN', active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL DEFAULT (datetime('now')))"
  ).run();

  db.prepare(
    "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)"
  ).run();

  db.prepare(
    "CREATE TABLE IF NOT EXISTS admin_permissions (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, section_key TEXT NOT NULL, UNIQUE(user_id, section_key))"
  ).run();

  db.prepare(
    "CREATE TABLE IF NOT EXISTS group_students (id INTEGER PRIMARY KEY AUTOINCREMENT, group_id INTEGER NOT NULL, student_id INTEGER NOT NULL, UNIQUE(group_id, student_id))"
  ).run();

  db.prepare(
    "CREATE TABLE IF NOT EXISTS teacher_subjects (id INTEGER PRIMARY KEY AUTOINCREMENT, teacher_id INTEGER NOT NULL, subject_id INTEGER NOT NULL, UNIQUE(teacher_id, subject_id))"
  ).run();

  db.prepare(
    "CREATE TABLE IF NOT EXISTS parent_students (id INTEGER PRIMARY KEY AUTOINCREMENT, parent_id INTEGER NOT NULL, student_id INTEGER NOT NULL, UNIQUE(parent_id, student_id))"
  ).run();

  db.prepare(
    "CREATE TABLE IF NOT EXISTS lessons (id INTEGER PRIMARY KEY AUTOINCREMENT, teacher_id INTEGER NOT NULL, subject_id INTEGER, title TEXT NOT NULL, lesson_date TEXT NOT NULL, day_of_week INTEGER NOT NULL, time_start TEXT NOT NULL, time_end TEXT NOT NULL, comment TEXT, is_online INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT (datetime('now')))"
  ).run();

  db.prepare(
    "CREATE TABLE IF NOT EXISTS lesson_students (id INTEGER PRIMARY KEY AUTOINCREMENT, lesson_id INTEGER NOT NULL, student_id INTEGER NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now')), UNIQUE(lesson_id, student_id))"
  ).run();

  db.prepare(
    "CREATE TABLE IF NOT EXISTS lesson_attendance (id INTEGER PRIMARY KEY AUTOINCREMENT, lesson_id INTEGER NOT NULL, student_id INTEGER NOT NULL, lesson_date TEXT NOT NULL, mark TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now')), UNIQUE(lesson_id, student_id, lesson_date))"
  ).run();

  db.prepare(
    "CREATE TABLE IF NOT EXISTS lesson_comments (id INTEGER PRIMARY KEY AUTOINCREMENT, lesson_id INTEGER NOT NULL, lesson_date TEXT NOT NULL, author_id INTEGER NOT NULL, author_role TEXT NOT NULL, student_id INTEGER, parent_id INTEGER, comment TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now')))"
  ).run();

  db.prepare(
    "CREATE TABLE IF NOT EXISTS student_presence (id INTEGER PRIMARY KEY AUTOINCREMENT, student_id INTEGER NOT NULL, presence_date TEXT NOT NULL, time_in TEXT, time_out TEXT, recorded_by INTEGER, created_at TEXT NOT NULL DEFAULT (datetime('now')), UNIQUE(student_id, presence_date))"
  ).run();


  ensureColumn("users", "active", "active INTEGER NOT NULL DEFAULT 1");
  ensureColumn("users", "created_at", "created_at TEXT NOT NULL DEFAULT (datetime('now'))");
  ensureColumn("users", "phone", "phone TEXT");
  ensureColumn("users", "passport", "passport TEXT");
  ensureColumn("users", "card_number", "card_number TEXT");
  ensureColumn("users", "birth_date", "birth_date TEXT");
  ensureColumn("users", "archived_at", "archived_at TEXT");
  ensureColumn("users", "gender", "gender TEXT");
  ensureColumn("users", "note", "note TEXT");
  ensureColumn("users", "passport_issued_by", "passport_issued_by TEXT");
  ensureColumn("users", "passport_issue_date", "passport_issue_date TEXT");
  ensureColumn("users", "contact_note", "contact_note TEXT");
  ensureColumn("users", "color", "color TEXT");
  ensureColumn("users", "branch", "branch TEXT");
  ensureColumn("users", "contacts_json", "contacts_json TEXT");
  ensureColumn("users", "lead_id", "lead_id INTEGER");
  ensureColumn("users", "email", "email TEXT");
  ensureColumn("users", "ui_lang", "ui_lang TEXT");
  ensureColumn("users", "avatar_url", "avatar_url TEXT");
  ensureColumn("users", "last_login_at", "last_login_at TEXT");
  ensureColumn("users", "login_code", "login_code TEXT");
  ensureColumn("users", "init_password", "init_password TEXT");
  ensureColumn("users", "full_name", "full_name TEXT");
  ensureColumn("lessons", "subject_id", "subject_id INTEGER");
  ensureColumn("lessons", "group_id", "group_id INTEGER");
  ensureColumn("lessons", "lesson_date", "lesson_date TEXT");
  ensureColumn("lessons", "comment", "comment TEXT");
  ensureColumn("lessons", "is_online", "is_online INTEGER NOT NULL DEFAULT 0");
  ensureColumn("quiz_sessions", "expires_at", "expires_at TEXT");
  ensureColumn("groups", "location_id", "location_id INTEGER");
  ensureColumn("groups", "teacher_id", "teacher_id INTEGER");
  ensureColumn("groups", "subject_id", "subject_id INTEGER");
  ensureColumn("groups", "start_date", "start_date TEXT");
  ensureColumn("groups", "end_date", "end_date TEXT");
  ensureColumn("groups", "time_start", "time_start TEXT");
  ensureColumn("groups", "time_end", "time_end TEXT");
  ensureColumn("groups", "weekdays", "weekdays TEXT");
  ensureColumn("groups", "archived_at", "archived_at TEXT");
  ensureColumn("leads", "archived_at", "archived_at TEXT");
  ensureColumn("leads", "birth_date", "birth_date TEXT");
  ensureColumn("leads", "gender", "gender TEXT");
  ensureColumn("leads", "customer_type", "customer_type TEXT");
  ensureColumn("leads", "customer_name", "customer_name TEXT");
  ensureColumn("leads", "passport_number", "passport_number TEXT");
  ensureColumn("leads", "passport_date", "passport_date TEXT");
  ensureColumn("leads", "passport_issued_by", "passport_issued_by TEXT");
  ensureColumn("leads", "contacts_json", "contacts_json TEXT");
  ensureColumn("leads", "contact_note", "contact_note TEXT");
  ensureColumn("lesson_comments", "attachment_url", "attachment_url TEXT");
  ensureColumn("lesson_comments", "attachment_type", "attachment_type TEXT");

  // Backfill lesson.subject_id from group.subject_id when missing
  db.prepare(
    `UPDATE lessons
     SET subject_id = (SELECT subject_id FROM groups g WHERE g.id = lessons.group_id)
     WHERE subject_id IS NULL AND group_id IS NOT NULL`
  ).run();

  db.prepare("UPDATE users SET active = 1 WHERE active IS NULL").run();
  db.prepare("UPDATE users SET created_at = datetime('now') WHERE created_at IS NULL").run();
  db.prepare("UPDATE users SET role = 'student' WHERE role = 'user'").run();
  db.prepare("UPDATE users SET full_name = username WHERE full_name IS NULL AND role = 'parent'").run();
  db.prepare("UPDATE users SET full_name = username WHERE full_name IS NULL AND role = 'teacher'").run();

  const missing = db
    .prepare(
      "SELECT id FROM users WHERE (login_code IS NULL OR login_code = '') AND role IN ('student','parent','teacher')"
    )
    .all();
  if (missing.length) {
    const existsStmt = db.prepare("SELECT 1 FROM users WHERE login_code = ?");
    const update = db.prepare("UPDATE users SET login_code = ? WHERE id = ?");
    const tx = db.transaction(() => {
      missing.forEach((row) => {
        let code = generateLoginCode();
        while (existsStmt.get(code)) code = generateLoginCode();
        update.run(code, row.id);
      });
    });
    tx();
  }

  // Fix legacy prefixes userl_/userp_ -> usrl_/usrp_
  const legacyLogins = db
    .prepare("SELECT id, username, login_code FROM users WHERE login_code LIKE 'userl_%'")
    .all();
  if (legacyLogins.length) {
    const existsStmt = db.prepare("SELECT 1 FROM users WHERE login_code = ?");
    const update = db.prepare("UPDATE users SET login_code = ?, username = ? WHERE id = ?");
    const tx = db.transaction(() => {
      legacyLogins.forEach((row) => {
        const oldCode = row.login_code || "";
        let code = oldCode.replace(/^userl_/, "usrl_");
        while (existsStmt.get(code)) code = generateLoginCode();
        const nextUsername = row.username === oldCode ? code : row.username;
        update.run(code, nextUsername, row.id);
      });
    });
    tx();
  }

  const legacyPasswords = db
    .prepare("SELECT id, init_password FROM users WHERE init_password LIKE 'userp_%'")
    .all();
  if (legacyPasswords.length) {
    const update = db.prepare("UPDATE users SET init_password = ?, password_hash = ? WHERE id = ?");
    const tx = db.transaction(() => {
      legacyPasswords.forEach((row) => {
        const oldPass = row.init_password || "";
        const nextPass = oldPass.replace(/^userp_/, "usrp_");
        const hash = bcrypt.hashSync(nextPass, 10);
        update.run(nextPass, hash, row.id);
      });
    });
    tx();
  }

  seedUser(
    process.env.ADMIN_USER || "admin",
    process.env.ADMIN_PASS || "admin123",
    "admin"
  );
  seedUser(
    process.env.USER_USER || "user",
    process.env.USER_PASS || "user123",
    "student"
  );

  const defaultSubjectId = ensureDefaultSubject();
  db.prepare("UPDATE subjects SET name = name WHERE id = ?").run(defaultSubjectId);

  seedLeads();
}

function seedUser(username, password, role) {
  const existing = db.prepare("SELECT id FROM users WHERE username = ?").get(username);
  if (existing) return;
  const hash = bcrypt.hashSync(password, 10);
  db.prepare("INSERT INTO users (username, password_hash, role, active) VALUES (?, ?, ?, 1)").run(
    username,
    hash,
    role
  );
}

function ensureDefaultSubject() {
  const existing = db.prepare("SELECT id FROM subjects WHERE name = ?").get("Umumiy");
  if (existing) return existing.id;
  const info = db
    .prepare("INSERT INTO subjects (name) VALUES (?)")
    .run("Umumiy");
  return info.lastInsertRowid;
}

function ensureColumn(table, column, def) {
  const columns = db.prepare(`PRAGMA table_info(${table})`).all();
  const hasColumn = columns.some((col) => col.name === column);
  if (!hasColumn) {
    db.prepare(`ALTER TABLE ${table} ADD COLUMN ${def}`).run();
  }
}

function seedLeads() {
  const count = db.prepare("SELECT COUNT(*) as count FROM leads").get().count;
  if (count > 0) return;
  const insert = db.prepare(
    `INSERT INTO leads (full_name, age, phone, source, subject, stage, status, assigned_to, notes, trial_date, trial_time, is_client)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const demo = [
    ["Boltayev Jaloliddin", 22, "+998-77-122-0805", "Instagram", "Koreys tili", "new", "Fanni tanlang", "Biriktirilmagan", "", "", "", 0],
    ["Boymatova Umida", 38, "+998-97-030-1782", "Tavsiyanoma", "Arab tili", "new", "TOQ 10:00", "Raxmonova Farida", "Bugun kelolmaydi", "2026-03-07", "10:00", 0],
    ["Aminjonova Amira", 11, "+998-99-350-3522", "Telefon", "Arab tili", "new", "TOQ 10:00", "Raxmonova Farida", "", "", "", 0],
    ["Siddiqova Feruza", 40, "+998-99-350-3522", "Instagram", "Arab tili", "new", "TOQ 10:00", "Raxmonova Farida", "Puli yo'q", "", "", 0],
    ["Hamroqulov Ayubjon", 13, "+998-93-346-5672", "Telegram", "Rus tili", "scheduled", "TOQ 09:00", "Raxmonova Farida", "", "2026-03-13", "09:00", 0],
    ["Axmedova Nigora", 17, "+998-91-538-3358", "Sayt", "Arab tili CEFR", "scheduled", "TOQ 14:00", "Raxmonova Farida", "", "2026-03-12", "14:00", 0],
    ["Murodimova Shodiyona", 16, "+998-93-992-7457", "Instagram", "Ona tili", "scheduled", "TOQ", "Raxmonova Farida", "Band", "2026-03-11", "14:00", 0],
    ["Ziyodov Lazizbek", 22, "+998-94-920-5767", "Telegram", "Ingliz tili", "scheduled", "REG 11.11", "Abrorova Kamola", "Qayta qo'ng'iroq", "2026-03-11", "11:00", 0],
    ["Abdusalomov Ilhom", 26, "+998-99-825-9277", "Telefon", "Koreys tili", "attended", "TEST", "Raxmonova Farida", "", "2026-03-12", "09:00", 1],
    ["Yusupova Sabina", 18, "+998-95-636-7654", "Instagram", "Ona tili", "attended", "TOQ 16:00", "Raxmonova Farida", "", "2026-03-11", "16:00", 1],
    ["Ochilova Bahora", 14, "+998-95-181-8263", "Sayt", "Biologiya", "attended", "TOQ 14:00", "Raxmonova Farida", "Reg opasi bilan", "2026-03-09", "14:00", 1]
  ];
  const tx = db.transaction(() => {
    demo.forEach((row) => insert.run(...row));
  });
  tx();
}

module.exports = { db, init };
