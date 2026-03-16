const path = require("path");
const fs = require("fs");
const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const multer = require("multer");
const dotenv = require("dotenv");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const ExcelJS = require("exceljs");
const { db, init } = require("./db");
dotenv.config();

const app = express();
const PORT = process.env.PORT || 8080;

 // Fly.io proxy uchun
app.set("trust proxy", 1);
init();

const uploadDir = path.join(__dirname, "public", "uploads");
if (!fs.existsSync(uploadDir)) {
  fs.mkdirSync(uploadDir, { recursive: true });
}

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, uploadDir),
  filename: (req, file, cb) => {
    const safeName = file.originalname.replace(/[^a-zA-Z0-9.\-_]/g, "_");
    cb(null, `${Date.now()}_${safeName}`);
  }
});
const upload = multer({ storage });
const uploadImages = multer({
  storage,
  fileFilter: (req, file, cb) => {
    if (file.mimetype && file.mimetype.startsWith("image/")) return cb(null, true);
    cb(null, false);
  }
});

const chatStreams = new Map();
const getChatKey = (teacherId, studentId, date) => `${teacherId}|${studentId}|${date}`;
const addChatStream = (key, res) => {
  if (!chatStreams.has(key)) chatStreams.set(key, new Set());
  chatStreams.get(key).add(res);
};
const removeChatStream = (key, res) => {
  const set = chatStreams.get(key);
  if (!set) return;
  set.delete(res);
  if (set.size === 0) chatStreams.delete(key);
};
const broadcastChat = (key, payload) => {
  const set = chatStreams.get(key);
  if (!set || set.size === 0) return;
  const data = `data: ${JSON.stringify(payload)}\n\n`;
  set.forEach((res) => res.write(data));
};

app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));
app.use(express.static(path.join(__dirname, "public")));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

// --- Input Sanitization (Custom simple XSS filter) ---
const sanitizeValue = (val) => {
  if (typeof val === 'string') {
    return val.replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }
  if (typeof val === 'object' && val !== null) {
    for (let key in val) {
      val[key] = sanitizeValue(val[key]);
    }
  }
  return val;
};
app.use((req, res, next) => {
  if (req.body) req.body = sanitizeValue(req.body);
  if (req.query) req.query = sanitizeValue(req.query);
  if (req.params) req.params = sanitizeValue(req.params);
  next();
});

// --- Security Middleware ---
// Helmet for secure HTTP headers (CSP disabled to allow inline EJS scripts/styles)
app.use(helmet({ contentSecurityPolicy: false }));

// Global Rate Limiter (e.g. max 1000 requests per 15 min per IP)
const globalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 1000,
  message: "Too many requests from this IP, please try again after 15 minutes."
});
app.use(globalLimiter);

// Login Rate Limiter (Strict brute-force protection)
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 min
  max: 10, // Max 10 login attempts
  message: "Juda ko'p urinishlar aniqlandi. Iltimos 15 daqiqadan so'ng qayta urinib ko'ring."
});

// Secure Session setup
app.use(
  session({
    secret: process.env.SESSION_SECRET || "avtotestpro_secret",
    resave: false,
    saveUninitialized: false,
    cookie: { 
      maxAge: 1000 * 60 * 60 * 8, // 8 hours
      httpOnly: true, // Prevent XSS theft
      sameSite: "lax", // CSRF mitigation
      secure: process.env.NODE_ENV === "production" // Requires HTTPS in production
    }
  })
);

function requireAuth(req, res, next) {
  if (!req.session.user) return res.redirect("/login");
  return next();
}

function requireRole(role) {
  return (req, res, next) => {
    if (!req.session.user) return res.redirect("/login");
    if (req.session.user.role === "admin" || req.session.user.role === "super_admin") return next();
    if (req.session.user.role !== role) return res.redirect("/");
    return next();
  };
}

function requireAdmin(req, res, next) {
  if (!req.session.user || (req.session.user.role !== "admin" && req.session.user.role !== "super_admin")) {
    return res.redirect("/admin/login");
  }
  const superExists = db.prepare("SELECT 1 FROM users WHERE role = 'super_admin'").get();
  if (!superExists && req.session.user.role === "admin") {
    db.prepare("UPDATE users SET role = 'super_admin' WHERE id = ?").run(req.session.user.id);
    req.session.user.role = "super_admin";
  }
  const isSuper = req.session.user.role === "super_admin";
  res.locals.currentUser = req.session.user;
  res.locals.isSuperAdmin = isSuper;
  res.locals.adminSections = getAdminSections();
  if (isSuper) {
    res.locals.allowedSections = res.locals.adminSections.map((s) => s.key);
    return next();
  }
  const allowed = getAdminPermissions(req.session.user.id);
  res.locals.allowedSections = allowed;
  const sectionKey = resolveAdminSection(req.path);
  if (sectionKey && !allowed.includes(sectionKey)) {
    return res.redirect("/admin");
  }
  return next();
}

function requireSuperAdmin(req, res, next) {
  if (!req.session.user || req.session.user.role !== "super_admin") {
    return res.redirect("/admin");
  }
  return next();
}

const requireStudent = requireRole("student");
const requireTeacher = requireRole("teacher");
const requireParent = requireRole("parent");

function isValidDateString(value) {
  if (!value || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const [y, m, d] = value.split("-").map((v) => parseInt(v, 10));
  const dt = new Date(y, m - 1, d);
  return (
    dt.getFullYear() === y &&
    dt.getMonth() === m - 1 &&
    dt.getDate() === d
  );
}

function getDayNumber(dateStr) {
  const [y, m, d] = dateStr.split("-").map((v) => parseInt(v, 10));
  const dt = new Date(y, m - 1, d);
  const jsDay = dt.getDay();
  return jsDay === 0 ? 7 : jsDay;
}

function formatDateKey(date) {
  const y = date.getFullYear();
  const m = String(date.getMonth() + 1).padStart(2, "0");
  const d = String(date.getDate()).padStart(2, "0");
  return `${y}-${m}-${d}`;
}

function addDays(date, days) {
  const d = new Date(date);
  d.setDate(d.getDate() + days);
  return d;
}

function getNearestDateForWeekday(dayNumber) {
  if (!dayNumber) return "";
  const target = dayNumber === 7 ? 0 : dayNumber;
  const today = new Date();
  const current = today.getDay();
  let diff = target - current;
  if (diff < 0) diff += 7;
  const result = addDays(today, diff);
  return formatDateKey(result);
}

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

function generatePassword() {
  return `usrp_${randomDigits(8)}`;
}

function buildPhoneCandidates(input) {
  const digits = String(input || "").replace(/\D/g, "");
  const set = new Set();
  if (digits.length === 0) return [];
  set.add(digits);
  if (digits.length === 9) {
    set.add(`998${digits}`);
    set.add(`+998${digits}`);
  } else if (digits.startsWith("998") && digits.length >= 12) {
    const tail = digits.slice(3);
    if (tail.length === 9) {
      set.add(tail);
      set.add(`998${tail}`);
      set.add(`+998${tail}`);
    }
  }
  if (digits.startsWith("998") && digits.length === 12) {
    set.add(`+${digits}`);
  }
  return Array.from(set);
}

function getWeekStartDate(date) {
  const d = new Date(date);
  const day = d.getDay();
  const diff = day === 0 ? -6 : 1 - day;
  d.setDate(d.getDate() + diff);
  return d;
}

function getLessonsForGroupRange(groupId, startDate, endDate, subjectId, teacherId) {
  const where = ["l.group_id = ?", "l.lesson_date >= ?", "l.lesson_date <= ?", "g.archived_at IS NULL"];
  const params = [groupId, startDate, endDate];
  if (subjectId) {
    where.push("l.subject_id = ?");
    params.push(subjectId);
  }
  if (teacherId) {
    where.push("u.id = ?");
    params.push(teacherId);
  }
  return db
    .prepare(
      `SELECT l.*, s.name as subject, u.username as teacher, g.name as group_name
       FROM lessons l
       LEFT JOIN subjects s ON s.id = l.subject_id
       JOIN users u ON u.id = l.teacher_id
       JOIN groups g ON g.id = l.group_id
       WHERE ${where.join(" AND ")}
       ORDER BY l.lesson_date, l.time_start`
    )
    .all(...params);
}

function buildGroupCalendar(groupId, view, dateStr, subjectId, teacherId) {
  const group = getGroupById(groupId);
  if (!group) return null;
  const baseDate = isValidDateString(dateStr)
    ? new Date(`${dateStr}T00:00:00`)
    : new Date();
  const dayNames = ["", "Dushanba", "Seshanba", "Chorshanba", "Payshanba", "Juma", "Shanba", "Yakshanba"];

  let startDate = baseDate;
  let endDate = baseDate;
  if (view === "week") {
    startDate = getWeekStartDate(baseDate);
    endDate = addDays(startDate, 6);
  } else if (view === "month") {
    startDate = new Date(baseDate.getFullYear(), baseDate.getMonth(), 1);
    endDate = new Date(baseDate.getFullYear(), baseDate.getMonth() + 1, 0);
  }

  const startKey = formatDateKey(startDate);
  const endKey = formatDateKey(endDate);
  const lessons = getLessonsForGroupRange(groupId, startKey, endKey, subjectId, teacherId);

  if (view === "month") {
    const days = [];
    for (let d = new Date(startDate); d <= endDate; d.setDate(d.getDate() + 1)) {
      days.push({
        date: formatDateKey(d),
        day: d.getDate(),
        items: lessons.filter((l) => l.lesson_date === formatDateKey(d))
      });
    }
    return { group, view, days, dayNames, lessons, startKey, endKey };
  }

  const days = [];
  for (let d = new Date(startDate); d <= endDate; d.setDate(d.getDate() + 1)) {
    const key = formatDateKey(d);
    days.push({
      date: key,
      label: dayNames[getDayNumber(key)],
      day: d.getDate()
    });
  }

  const slotMap = new Map();
  lessons.forEach((l) => {
    const key = `${l.time_start}-${l.time_end}`;
    if (!slotMap.has(key)) slotMap.set(key, { start: l.time_start, end: l.time_end });
  });
  let slots = Array.from(slotMap.values()).sort((a, b) => a.start.localeCompare(b.start));
  if (slots.length === 0) {
    slots = [];
    for (let h = 8; h <= 20; h += 1) {
      const start = `${String(h).padStart(2, "0")}:00`;
      const end = `${String(h + 1).padStart(2, "0")}:00`;
      slots.push({ start, end });
    }
  }

  const rows = slots.map((slot, index) => {
    const cells = days.map((d) => {
      const items = lessons.filter(
        (l) =>
          l.lesson_date === d.date &&
          l.time_start === slot.start &&
          l.time_end === slot.end
      );
      return { date: d.date, items };
    });
    return { index: index + 1, slot, cells };
  });

  return {
    group,
    view,
    days,
    rows,
    dayNames,
    startKey,
    endKey
  };
}

function authenticate(username, password) {
  const loginInput = String(username || "").trim();
  const phoneCandidates = buildPhoneCandidates(loginInput);
  const phonePlaceholders = phoneCandidates.map(() => "?").join(", ");
  const whereParts = ["login_code = ?"];
  const params = [loginInput];
  if (phoneCandidates.length > 0) {
    whereParts.push(`(role = 'teacher' AND phone IN (${phonePlaceholders}))`);
    params.push(...phoneCandidates);
  }
  const user = db
    .prepare(
      `SELECT id, username, password_hash, role, active
       FROM users
       WHERE ${whereParts.join(" OR ")}`
    )
    .get(...params);
  if (!user || user.active !== 1) return null;
  const ok = bcrypt.compareSync(password, user.password_hash);
  if (!ok) return null;
  return {
    id: user.id,
    username: user.username,
    role: user.role
  };
}

function authenticateAdminByEmail(email, password) {
  const user = db
    .prepare(
      "SELECT id, username, email, avatar_url, password_hash, role, active FROM users WHERE email = ? AND role IN ('admin','super_admin')"
    )
    .get(email);
  if (!user || user.active !== 1) return null;
  const ok = bcrypt.compareSync(password, user.password_hash);
  if (!ok) return null;
  return {
    id: user.id,
    username: user.username,
    role: user.role,
    email: user.email,
    avatar_url: user.avatar_url || null
  };
}


function getGroups() {
  return db
    .prepare(
      `SELECT g.id, g.name, g.created_at, g.subject_id
       FROM groups g
       WHERE g.archived_at IS NULL
       ORDER BY g.name`
    )
    .all();
}

function getGroupsDetailed() {
  return db
    .prepare(
      `SELECT g.id, g.name, g.created_at, s.name as subject,
              (SELECT COUNT(*) FROM group_students gs WHERE gs.group_id = g.id) as student_count,
              (SELECT COUNT(*) FROM lessons l WHERE l.group_id = g.id) as lesson_count,
              MIN(l.time_start) as time_start,
              MAX(l.time_end) as time_end
       FROM groups g
       LEFT JOIN subjects s ON s.id = g.subject_id
       LEFT JOIN lessons l ON l.group_id = g.id
       WHERE g.archived_at IS NULL
       GROUP BY g.id
       ORDER BY g.name`
    )
    .all();
}

function getArchivedGroupsDetailed() {
  return db
    .prepare(
      `SELECT g.id, g.name, g.created_at, g.archived_at, s.name as subject,
              (SELECT COUNT(*) FROM group_students gs WHERE gs.group_id = g.id) as student_count,
              (SELECT COUNT(*) FROM lessons l WHERE l.group_id = g.id) as lesson_count,
              MIN(l.time_start) as time_start,
              MAX(l.time_end) as time_end
       FROM groups g
       LEFT JOIN subjects s ON s.id = g.subject_id
       LEFT JOIN lessons l ON l.group_id = g.id
       WHERE g.archived_at IS NOT NULL
       GROUP BY g.id
       ORDER BY g.archived_at DESC`
    )
    .all();
}

function getGroupLessonSummary(groupId) {
  const base = db
    .prepare(
      `SELECT l.teacher_id, l.subject_id as subject_id, l.time_start, l.time_end, l.lesson_date
       FROM lessons l
       WHERE l.group_id = ?
       ORDER BY l.lesson_date ASC, l.time_start ASC
       LIMIT 1`
    )
    .get(groupId);
  if (!base) {
    return {
      teacher_id: null,
      subject_id: null,
      time_start: "",
      time_end: "",
      start_date: "",
      end_date: "",
      weekdays: []
    };
  }

  const dates = db
    .prepare(
      "SELECT MIN(lesson_date) as start_date, MAX(lesson_date) as end_date FROM lessons WHERE group_id = ?"
    )
    .get(groupId);
  const weekdays = db
    .prepare(
      "SELECT DISTINCT day_of_week FROM lessons WHERE group_id = ? ORDER BY day_of_week"
    )
    .all(groupId)
    .map((row) => row.day_of_week);

  return {
    teacher_id: base.teacher_id,
    subject_id: base.subject_id,
    time_start: base.time_start,
    time_end: base.time_end,
    start_date: dates?.start_date || "",
    end_date: dates?.end_date || "",
    weekdays
  };
}

function getGroupViewData(groupId) {
  const group = getGroupById(groupId);
  if (!group) return null;
  const summary = getGroupLessonSummary(group.id);
  const storedWeekdays = group.weekdays
    ? group.weekdays
        .split(",")
        .map((v) => parseInt(v, 10))
        .filter(Boolean)
    : [];
  const weekdays = storedWeekdays.length ? storedWeekdays : summary.weekdays || [];
  const teacherId = group.teacher_id || summary.teacher_id;
  const subjectId = group.subject_id || summary.subject_id;
  const teacher = teacherId
    ? db.prepare("SELECT username FROM users WHERE id = ?").get(teacherId)?.username
    : null;
  const subject = subjectId
    ? db.prepare("SELECT name FROM subjects WHERE id = ?").get(subjectId)?.name
    : null;
  const location = group.location_id
    ? db.prepare("SELECT name FROM locations WHERE id = ?").get(group.location_id)?.name
    : null;
  const students = getGroupStudents(group.id);
  const lessonCount = db
    .prepare("SELECT COUNT(*) as count FROM lessons WHERE group_id = ?")
    .get(group.id).count;
  return {
    id: group.id,
    name: group.name,
    start_date: group.start_date || summary.start_date || "",
    end_date: group.end_date || summary.end_date || "",
    time_start: group.time_start || summary.time_start || "",
    time_end: group.time_end || summary.time_end || "",
    weekdays,
    teacher: teacher || "-",
    subject: subject || "-",
    location: location || "-",
    students,
    student_count: students.length,
    lesson_count: lessonCount || 0,
    academic_hours: lessonCount ? lessonCount * 1 : 0
  };
}

function getGroupsForSubject(subjectId) {
  return db
    .prepare(
      `SELECT g.id, g.name
       FROM groups g
       WHERE g.subject_id = ? AND g.archived_at IS NULL
       ORDER BY g.name`
    )
    .all(subjectId);
}

function getGroupsWithSubjects() {
  return db
    .prepare(
      `SELECT g.id, g.name, g.subject_id, g.location_id, s.name as subject, loc.name as location_name
       FROM groups g
       LEFT JOIN subjects s ON s.id = g.subject_id
       LEFT JOIN locations loc ON loc.id = g.location_id
       WHERE g.archived_at IS NULL
       ORDER BY g.name`
    )
    .all();
}

function getGroupById(id) {
  return db
    .prepare(
      `SELECT g.id, g.name, g.location_id,
              g.teacher_id, g.subject_id, g.start_date, g.end_date,
              g.time_start, g.time_end, g.weekdays
       FROM groups g
       WHERE g.id = ?`
    )
    .get(id);
}

function getSubjects() {
  return db.prepare("SELECT id, name FROM subjects ORDER BY name").all();
}

function getSubjectById(id) {
  return db.prepare("SELECT id, name FROM subjects WHERE id = ?").get(id);
}

function getLocations() {
  return db
    .prepare(
      "SELECT id, name, branch, section, active FROM locations ORDER BY name"
    )
    .all();
}

function groupLocations(locations) {
  const map = new Map();
  locations.forEach((loc) => {
    const branch = loc.branch || "WECAN";
    const section = loc.section || branch;
    const label = `${branch} / ${section}`;
    if (!map.has(label)) {
      map.set(label, { label, items: [] });
    }
    map.get(label).items.push(loc);
  });

  const groups = Array.from(map.values()).sort((a, b) =>
    a.label.localeCompare(b.label)
  );
  const rootLabel = "WECAN / .";
  if (!groups.find((g) => g.label === rootLabel)) {
    groups.unshift({ label: rootLabel, items: [] });
  }
  return groups;
}

function getSetting(key) {
  return db.prepare("SELECT value FROM settings WHERE key = ?").get(key);
}

function setSetting(key, value) {
  db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)").run(
    key,
    value
  );
}

function getTeacherSubjectIds(teacherId) {
  return db
    .prepare("SELECT subject_id FROM teacher_subjects WHERE teacher_id = ?")
    .all(teacherId)
    .map((row) => row.subject_id);
}

function getTeacherSubjects(teacherId) {
  return db
    .prepare(
      "SELECT s.id, s.name FROM teacher_subjects ts JOIN subjects s ON s.id = ts.subject_id WHERE ts.teacher_id = ? ORDER BY s.name"
    )
    .all(teacherId);
}


function getLeadStages() {
  return [
    { key: "new", label: "Ko'rib chiqilmagan" },
    { key: "callback", label: "Qayta bog'lanish" },
    { key: "scheduled", label: "Darsga qo'yildi" },
    { key: "attended", label: "Darsga kirdi" }
  ];
}

function getLeadsByStage() {
  const stages = getLeadStages();
  const map = {};
  stages.forEach((s) => {
    map[s.key] = [];
  });
  const rows = db
    .prepare(
      `SELECT * FROM leads WHERE is_client = 0 AND archived_at IS NULL
       ORDER BY datetime(updated_at) DESC`
    )
    .all();
  rows.forEach((row) => {
    if (!map[row.stage]) map[row.stage] = [];
    map[row.stage].push(row);
  });
  return { stages, map };
}

function getClientsFromLeads() {
  return db
    .prepare(
      `SELECT * FROM leads WHERE is_client = 1 AND archived_at IS NULL ORDER BY datetime(updated_at) DESC`
    )
    .all();
}

function getArchivedClientsFromLeads() {
  return db
    .prepare(
      `SELECT * FROM leads WHERE is_client = 1 AND archived_at IS NOT NULL ORDER BY datetime(archived_at) DESC`
    )
    .all();
}

function getTeacherOptions() {
  return db
    .prepare(
      "SELECT id, username FROM users WHERE role = 'teacher' AND archived_at IS NULL ORDER BY username"
    )
    .all();
}

function getArchivedLeads() {
  return db
    .prepare(
      `SELECT * FROM leads WHERE archived_at IS NOT NULL ORDER BY datetime(archived_at) DESC`
    )
    .all();
}


function getParentStudents(parentId) {
  return db
    .prepare(
      `SELECT u.id, COALESCE(l.full_name, u.full_name, u.username) as username
       FROM parent_students ps
       JOIN users u ON u.id = ps.student_id
       LEFT JOIN leads l ON l.id = u.lead_id
       WHERE ps.parent_id = ?
       ORDER BY u.username`
    )
    .all(parentId);
}

function getParentStudentIds(parentId) {
  return db
    .prepare("SELECT student_id FROM parent_students WHERE parent_id = ?")
    .all(parentId)
    .map((row) => row.student_id);
}

function getStudentById(id) {
  return db
    .prepare(
      `SELECT u.id, COALESCE(l.full_name, u.full_name, u.username) as username
       FROM users u
       LEFT JOIN leads l ON l.id = u.lead_id
       WHERE u.id = ?`
    )
    .get(id);
}

function getGroupStudents(groupId) {
  return db
    .prepare(
      `SELECT u.id, COALESCE(l.full_name, u.full_name, u.username) as username
       FROM group_students gs
       JOIN users u ON u.id = gs.student_id
       LEFT JOIN leads l ON l.id = u.lead_id
       WHERE gs.group_id = ? AND u.role = 'student'
       ORDER BY u.username`
    )
    .all(groupId);
}

function getGroupStudentIds(groupId) {
  return db
    .prepare("SELECT student_id FROM group_students WHERE group_id = ?")
    .all(groupId)
    .map((row) => row.student_id);
}

function getUserGroupIds(userId) {
  return db
    .prepare("SELECT group_id FROM group_students WHERE student_id = ?")
    .all(userId)
    .map((row) => row.group_id);
}

function getUserGroupNames(userId) {
  return db
    .prepare(
      `SELECT g.name
       FROM group_students gs
       JOIN groups g ON g.id = gs.group_id
       WHERE gs.student_id = ?
       ORDER BY g.name`
    )
    .all(userId)
    .map((row) => row.name);
}

function getAllStudents() {
  return db
    .prepare(
      `SELECT u.id,
              COALESCE(l.full_name, u.full_name, u.username) as username
       FROM users u
       LEFT JOIN leads l ON l.id = u.lead_id
       WHERE u.role = 'student' AND u.archived_at IS NULL AND u.active = 1
       ORDER BY username`
    )
    .all();
}

function getActiveClientStudents() {
  return db
    .prepare(
      `SELECT u.id, l.id as lead_id, COALESCE(l.full_name, u.full_name, u.username) as username
       FROM users u
       JOIN leads l ON l.id = u.lead_id
       WHERE u.role = 'student'
         AND u.archived_at IS NULL
         AND u.active = 1
         AND l.is_client = 1
         AND l.archived_at IS NULL
       ORDER BY u.username`
    )
    .all();
}

function getClientLeads() {
  return db
    .prepare(
      `SELECT l.id, l.full_name, l.phone, l.contacts_json, l.contact_note,
              u.login_code, u.init_password
       FROM leads l
       LEFT JOIN users u ON u.lead_id = l.id AND u.role = 'student'
       WHERE l.is_client = 1 AND l.archived_at IS NULL
       ORDER BY l.full_name`
    )
    .all();
}

function getGroupLeadIds(groupId) {
  return db
    .prepare(
      "SELECT u.lead_id FROM group_students gs JOIN users u ON u.id = gs.student_id WHERE gs.group_id = ? AND u.lead_id IS NOT NULL"
    )
    .all(groupId)
    .map((row) => row.lead_id);
}

function ensureStudentForLead(leadId) {
  const existing = db
    .prepare("SELECT id FROM users WHERE lead_id = ?")
    .get(leadId);
  if (existing) return existing.id;
  const lead = db.prepare("SELECT * FROM leads WHERE id = ?").get(leadId);
  if (!lead) return null;

  let contactsJsonValue = lead.contacts_json || null;
  let primaryPhone = lead.phone || null;
  let primaryNote = lead.contact_note || null;
  if (contactsJsonValue) {
    try {
      const parsed = JSON.parse(contactsJsonValue);
      if (Array.isArray(parsed) && parsed[0]) {
        primaryPhone = parsed[0].value || primaryPhone;
        primaryNote = parsed[0].note || primaryNote;
      }
    } catch (err) {}
  }

  let loginCode = generateLoginCode();
  while (db.prepare("SELECT 1 FROM users WHERE login_code = ?").get(loginCode)) {
    loginCode = generateLoginCode();
  }
  const initPassword = generatePassword();
  const hash = bcrypt.hashSync(initPassword, 10);
  const info = db
    .prepare(
      `INSERT INTO users (username, full_name, login_code, init_password, password_hash, role, active, phone, birth_date, gender, note, contact_note, contacts_json, lead_id)
       VALUES (?, ?, ?, ?, ?, 'student', 1, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      loginCode,
      lead.full_name ? String(lead.full_name).trim() : null,
      loginCode,
      initPassword,
      hash,
      primaryPhone ? String(primaryPhone).trim() : null,
      lead.birth_date ? String(lead.birth_date).trim() : null,
      lead.gender ? String(lead.gender).trim() : null,
      lead.notes ? String(lead.notes).trim() : null,
      primaryNote ? String(primaryNote).trim() : null,
      contactsJsonValue,
      leadId
    );
  return info.lastInsertRowid;
}

function getLessonsForTeacher(teacherId) {
  const lessons = db
    .prepare(
      `SELECT l.*, s.name as subject, g.name as group_name, loc.name as location_name
       FROM lessons l
       LEFT JOIN subjects s ON s.id = l.subject_id
       LEFT JOIN groups g ON g.id = l.group_id
       LEFT JOIN locations loc ON loc.id = g.location_id
       WHERE l.teacher_id = ?
         AND (l.group_id IS NULL OR g.archived_at IS NULL)
       ORDER BY (l.lesson_date IS NULL), l.lesson_date, l.time_start`
    )
    .all(teacherId);
  return lessons.map((l) => ({
    ...l,
    link_date: l.lesson_date || getNearestDateForWeekday(l.day_of_week)
  }));
}

function getAllLessons() {
  return getAllLessonsFiltered({});
}

function getAllLessonsFiltered({ subjectId, groupId }) {
  const where = [];
  const params = [];
  if (subjectId) {
    where.push("l.subject_id = ?");
    params.push(subjectId);
  }
  if (groupId) {
    where.push("l.group_id = ?");
    params.push(groupId);
  }
  where.push("(l.group_id IS NULL OR g.archived_at IS NULL)");
  const whereSql = where.length ? `WHERE ${where.join(" AND ")}` : "";
  return db
    .prepare(
      `SELECT l.*, s.name as subject, u.username as teacher,
              g.name as group_name,
              COUNT(DISTINCT gs.student_id) as group_count
       FROM lessons l
       LEFT JOIN subjects s ON s.id = l.subject_id
       JOIN users u ON u.id = l.teacher_id
       LEFT JOIN groups g ON g.id = l.group_id
       LEFT JOIN group_students gs ON gs.group_id = g.id
       ${whereSql}
       GROUP BY l.id
       ORDER BY (l.lesson_date IS NULL), l.lesson_date, l.time_start`
    )
    .all(...params);
}

function getLessonsForGroup(groupId) {
  return db
    .prepare(
      `SELECT l.*, s.name as subject, u.username as teacher
       FROM lessons l
       LEFT JOIN subjects s ON s.id = l.subject_id
       JOIN users u ON u.id = l.teacher_id
       WHERE l.group_id = ?
       ORDER BY l.day_of_week, l.time_start`
    )
    .all(groupId);
}

function buildGroupSchedule(groupId) {
  const group = getGroupById(groupId);
  if (!group) return null;
  const lessons = getLessonsForGroup(groupId);
  const dayNames = ["", "Dush", "Sesh", "Chor", "Pay", "Jum", "Shan", "Yak"];

  const slotMap = new Map();
  lessons.forEach((l) => {
    const key = `${l.time_start}-${l.time_end}`;
    if (!slotMap.has(key)) {
      slotMap.set(key, { start: l.time_start, end: l.time_end });
    }
  });
  const slots = Array.from(slotMap.values()).sort((a, b) =>
    a.start.localeCompare(b.start)
  );

  const rows = slots.map((slot, index) => {
    const cells = [];
    for (let day = 1; day <= 7; day += 1) {
      const items = lessons.filter(
        (l) =>
          l.day_of_week === day &&
          l.time_start === slot.start &&
          l.time_end === slot.end
      );
      cells.push(items);
    }
    return {
      index: index + 1,
      slot,
      cells
    };
  });

  return { group, dayNames, rows };
}

function getLessonsForStudent(studentId) {
  return db
    .prepare(
      `SELECT l.*, s.name as subject, u.username as teacher, g.name as group_name, loc.name as location_name
       FROM lessons l
       JOIN users u ON u.id = l.teacher_id
       LEFT JOIN groups g ON g.id = l.group_id
       LEFT JOIN locations loc ON loc.id = g.location_id
       LEFT JOIN subjects s ON s.id = l.subject_id
       WHERE (l.group_id IS NULL OR g.archived_at IS NULL)
         AND (
           (g.id IS NOT NULL AND EXISTS (
             SELECT 1 FROM group_students gs
             WHERE gs.group_id = g.id AND gs.student_id = ?
           ))
           OR
           (g.id IS NULL AND EXISTS (
             SELECT 1 FROM lesson_students ls
             WHERE ls.lesson_id = l.id AND ls.student_id = ?
           ))
         )
       ORDER BY (l.lesson_date IS NULL), l.lesson_date, l.time_start`
    )
    .all(studentId, studentId);
}

function getTeacherGroupsWithStudents(teacherId) {
  const groups = db
    .prepare(
      `SELECT g.id, g.name, loc.name as location_name
       FROM groups g
       LEFT JOIN locations loc ON loc.id = g.location_id
       WHERE g.teacher_id = ? AND g.archived_at IS NULL
       ORDER BY g.name`
    )
    .all(teacherId);
  return groups.map((g) => ({
    ...g,
    students: getGroupStudents(g.id)
  }));
}

function getLessonComments(lessonId, date) {
  return db
    .prepare(
      `SELECT lc.*, u.username as author_name, st.username as student_name
       FROM lesson_comments lc
       LEFT JOIN users u ON u.id = lc.author_id
       LEFT JOIN users st ON st.id = lc.student_id
       WHERE lc.lesson_id = ? AND lc.lesson_date = ?
       ORDER BY datetime(lc.created_at) DESC`
    )
    .all(lessonId, date);
}

function getDailyThread(teacherId, date, studentId) {
  return db
    .prepare(
      `SELECT lc.*, u.username as author_name, st.username as student_name
       FROM lesson_comments lc
       JOIN lessons l ON l.id = lc.lesson_id
       LEFT JOIN users u ON u.id = lc.author_id
       LEFT JOIN users st ON st.id = lc.student_id
       WHERE l.teacher_id = ? AND lc.lesson_date = ? AND lc.student_id = ?
       ORDER BY datetime(lc.created_at) ASC`
    )
    .all(teacherId, date, studentId);
}

function getLessonCommentById(id) {
  return db
    .prepare(
      `SELECT lc.*, u.username as author_name, st.username as student_name, l.teacher_id
       FROM lesson_comments lc
       JOIN lessons l ON l.id = lc.lesson_id
       LEFT JOIN users u ON u.id = lc.author_id
       LEFT JOIN users st ON st.id = lc.student_id
       WHERE lc.id = ?`
    )
    .get(id);
}

function getTeacherParentMessages(teacherId, limit = 50) {
  return db
    .prepare(
      `SELECT lc.*, l.title as lesson_title, s.name as subject, g.name as group_name,
              st.username as student_name, u.username as parent_name
       FROM lesson_comments lc
       JOIN lessons l ON l.id = lc.lesson_id
       LEFT JOIN subjects s ON s.id = l.subject_id
       LEFT JOIN groups g ON g.id = l.group_id
       LEFT JOIN users st ON st.id = lc.student_id
       LEFT JOIN users u ON u.id = lc.author_id
       WHERE l.teacher_id = ? AND lc.author_role = 'parent'
       ORDER BY datetime(lc.created_at) DESC
       LIMIT ?`
    )
    .all(teacherId, limit);
}

function getTeacherParentMessageCount(teacherId, after) {
  if (after) {
    return db
      .prepare(
        `SELECT COUNT(*) as count
         FROM lesson_comments lc
         JOIN lessons l ON l.id = lc.lesson_id
         WHERE l.teacher_id = ? AND lc.author_role = 'parent' AND datetime(lc.created_at) > datetime(?)`
      )
      .get(teacherId, after);
  }
  return db
    .prepare(
      `SELECT COUNT(*) as count
       FROM lesson_comments lc
       JOIN lessons l ON l.id = lc.lesson_id
       WHERE l.teacher_id = ? AND lc.author_role = 'parent'`
    )
    .get(teacherId);
}

function getLessonStudents(lessonId) {
  return db
    .prepare(
      `SELECT u.id, COALESCE(l.full_name, u.full_name, u.username) as username
       FROM lesson_students ls
       JOIN users u ON u.id = ls.student_id
       LEFT JOIN leads l ON l.id = u.lead_id
       WHERE ls.lesson_id = ? AND u.role = 'student'
       ORDER BY u.username`
    )
    .all(lessonId);
}

function getLessonStudentIds(lessonId) {
  return db
    .prepare("SELECT student_id FROM lesson_students WHERE lesson_id = ?")
    .all(lessonId)
    .map((row) => row.student_id);
}

function getStudentsForLesson(lessonId, groupId) {
  if (groupId) return getGroupStudents(groupId);
  const assigned = getLessonStudents(lessonId);
  if (assigned.length > 0) return assigned;
  return getAllStudents();
}

function getPresenceMap(date) {
  const rows = db
    .prepare("SELECT student_id, time_in, time_out FROM student_presence WHERE presence_date = ?")
    .all(date);
  const map = {};
  rows.forEach((row) => {
    map[row.student_id] = { time_in: row.time_in, time_out: row.time_out };
  });
  return map;
}


function getTeacherSubjectNames(teacherId) {
  return db
    .prepare(
      "SELECT s.name FROM teacher_subjects ts JOIN subjects s ON s.id = ts.subject_id WHERE ts.teacher_id = ? ORDER BY s.name"
    )
    .all(teacherId)
    .map((row) => row.name);
}

function getParentsDetailed() {
  const parents = db
    .prepare(
      "SELECT id, username, full_name, email, phone, login_code, init_password FROM users WHERE role = 'parent' AND archived_at IS NULL ORDER BY username"
    )
    .all();
  return parents.map((p) => ({
    ...p,
    students: getParentStudents(p.id)
  }));
}

function renderClientsPage(res, error) {
  const clients = getClientsFromLeads();
  const archivedClients = getArchivedClientsFromLeads();
  const teachers = getTeacherOptions();
  return res.render("admin-clients", {
    clients,
    archivedClients,
    teachers,
    error: error || null
  });
}

function getTeachers() {
  return db
    .prepare("SELECT id, username FROM users WHERE role = 'teacher' AND archived_at IS NULL AND active = 1 ORDER BY username")
    .all();
}

function getAdminSections() {
  return [
    { key: "analytics", label: "Analitika", path: "/admin/analytics" },
    { key: "lessons", label: "Darslar", path: "/admin/lessons" },
    { key: "clients", label: "Mijozlar", path: "/admin/clients" },
    { key: "exams", label: "Imtihonlar", path: "/admin/exams" },
    { key: "groups", label: "Guruhlar", path: "/admin/groups" },
    { key: "users", label: "Pedagoglar", path: "/admin/users" },
    { key: "presence", label: "Moliya", path: "/admin/presence" },
    { key: "leads", label: "Lidlar", path: "/admin/leads" },
    { key: "hr", label: "HR", path: "/admin/hr" },
    { key: "settings", label: "Sozlamalar", path: "/admin/settings" }
  ];
}

function resolveAdminSection(pathname) {
  if (!pathname) return null;
  const mappings = [
    { key: "analytics", prefix: "/admin/analytics" },
    { key: "lessons", prefix: "/admin/lessons" },
    { key: "clients", prefix: "/admin/clients" },
    { key: "exams", prefix: "/admin/exams" },
    { key: "groups", prefix: "/admin/groups" },
    { key: "users", prefix: "/admin/users" },
    { key: "presence", prefix: "/admin/presence" },
    { key: "leads", prefix: "/admin/leads" },
    { key: "hr", prefix: "/admin/hr" },
    { key: "settings", prefix: "/admin/settings" },
    { key: "analytics", prefix: "/admin/ai" }
  ];
  const match = mappings.find((m) => pathname.startsWith(m.prefix));
  return match ? match.key : null;
}

function getAdminPermissions(userId) {
  return db
    .prepare("SELECT section_key FROM admin_permissions WHERE user_id = ?")
    .all(userId)
    .map((row) => row.section_key);
}

function setAdminPermissions(userId, sections) {
  const tx = db.transaction(() => {
    db.prepare("DELETE FROM admin_permissions WHERE user_id = ?").run(userId);
    const insert = db.prepare(
      "INSERT OR IGNORE INTO admin_permissions (user_id, section_key) VALUES (?, ?)"
    );
    sections.forEach((key) => insert.run(userId, key));
  });
  tx();
}

function getAdminUsers() {
  return db
    .prepare(
      `SELECT id, username, role, active, phone, gender, email, avatar_url, last_login_at
       FROM users
       WHERE role IN ('admin','super_admin')
       ORDER BY username`
    )
    .all();
}

function getTeachersDetailed(isArchived) {
  const archivedSql = isArchived ? "u.archived_at IS NOT NULL" : "u.archived_at IS NULL";
  return db
    .prepare(
      `SELECT u.*, COALESCE(GROUP_CONCAT(s.name, ', '), '') as subjects
       FROM users u
       LEFT JOIN teacher_subjects ts ON ts.teacher_id = u.id
       LEFT JOIN subjects s ON s.id = ts.subject_id
       WHERE u.role = 'teacher' AND ${archivedSql}
       GROUP BY u.id
       ORDER BY u.username`
    )
    .all();
}

function getParentStudentNames(parentId) {
  return db
    .prepare(
      `SELECT COALESCE(l.full_name, u.full_name, u.username) as username
       FROM parent_students ps
       JOIN users u ON u.id = ps.student_id
       LEFT JOIN leads l ON l.id = u.lead_id
       WHERE ps.parent_id = ?
       ORDER BY u.username`
    )
    .all(parentId)
    .map((row) => row.username);
}

function getQuestionTotal() {
  return db.prepare("SELECT COUNT(*) as count FROM questions").get().count;
}

function getQuestionByIndex(sessionId, index) {
  return db
    .prepare(
      `SELECT q.*
       FROM quiz_session_questions qsq
       JOIN questions q ON q.id = qsq.question_id
       WHERE qsq.session_id = ?
       ORDER BY qsq.position
       LIMIT 1 OFFSET ?`
    )
    .get(sessionId, index - 1);
}

function getOptions(questionId) {
  return db
    .prepare(
      "SELECT id, text, is_correct, position FROM options WHERE question_id = ? ORDER BY position"
    )
    .all(questionId);
}

function parseSelected(raw) {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      return parsed.map((id) => parseInt(id, 10)).filter(Boolean);
    }
  } catch (err) {
    // ignore
  }
  const num = parseInt(raw, 10);
  return Number.isNaN(num) ? [] : [num];
}

function shuffleArray(items) {
  const arr = items.slice();
  for (let i = arr.length - 1; i > 0; i -= 1) {
    const j = Math.floor(Math.random() * (i + 1));
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}

function parseCsv(text) {
  const rows = [];
  let row = [];
  let current = "";
  let inQuotes = false;
  const normalized = text.replace(/^\uFEFF/, "");
  for (let i = 0; i < normalized.length; i += 1) {
    const ch = normalized[i];
    if (ch === "\"") {
      if (inQuotes && normalized[i + 1] === "\"") {
        current += "\"";
        i += 1;
      } else {
        inQuotes = !inQuotes;
      }
      continue;
    }
    if (ch === "," && !inQuotes) {
      row.push(current);
      current = "";
      continue;
    }
    if ((ch === "\n" || ch === "\r") && !inQuotes) {
      if (ch === "\r" && normalized[i + 1] === "\n") i += 1;
      row.push(current);
      rows.push(row);
      row = [];
      current = "";
      continue;
    }
    current += ch;
  }
  if (current.length > 0 || row.length > 0) {
    row.push(current);
    rows.push(row);
  }
  return rows;
}

function normalizeHeader(value) {
  return String(value || "").trim().toLowerCase();
}

function renderAdminQuestions(res, extra = {}) {
  const questions = db
    .prepare(
      "SELECT q.id, q.question, q.created_at FROM questions q ORDER BY q.id DESC"
    )
    .all();
  res.render("admin", {
    questions,
    importError: null,
    importSuccess: null,
    ...extra
  });
}

function createSession(userId) {
  const questions = db.prepare("SELECT id FROM questions").all();

  const order = shuffleArray(questions.map((q) => q.id));
  const total = order.length;

  const info = db
    .prepare(
      "INSERT INTO quiz_sessions (user_id, total, score, expires_at) VALUES (?, ?, 0, NULL)"
    )
    .run(userId, total);
  const sessionId = info.lastInsertRowid;

  const insertOrder = db.prepare(
    "INSERT INTO quiz_session_questions (session_id, question_id, position) VALUES (?, ?, ?)"
  );
  const insertMany = db.transaction((ids) => {
    ids.forEach((id, idx) => insertOrder.run(sessionId, id, idx + 1));
  });
  insertMany(order);

  return sessionId;
}

function getSession(sessionId) {
  return db
    .prepare("SELECT qs.* FROM quiz_sessions qs WHERE qs.id = ?")
    .get(sessionId);
}

function findActiveSession(userId) {
  return db
    .prepare(
      `SELECT id
       FROM quiz_sessions
       WHERE user_id = ?
         AND finished_at IS NULL
         AND (expires_at IS NULL OR datetime(expires_at) > datetime('now'))
       ORDER BY id DESC
       LIMIT 1`
    )
    .get(userId);
}

app.get("/", (req, res) => {
  if (!req.session.user) return res.redirect("/login");
  if (req.session.user.role === "admin") return res.redirect("/admin");
  if (req.session.user.role === "teacher") return res.redirect("/teacher");
  if (req.session.user.role === "parent") return res.redirect("/parent");
  return res.redirect("/student");
});

app.get("/login", (req, res) => {
  const loginLogo = getSetting("login_logo");
  const siteLogo = getSetting("site_logo");
  const loginLogoDark = getSetting("login_logo_dark");
  const siteLogoDark = getSetting("site_logo_dark");
  const logoValue = loginLogo?.value || siteLogo?.value || "";
  const logoDarkValue = loginLogoDark?.value || siteLogoDark?.value || "";
  res.render("login", {
    error: null,
    loginLogo: logoValue,
    loginLogoDark: logoDarkValue
  });
});

app.get("/about", (req, res) => {
  res.render("about");
});

app.get("/biz-haqimizda", (req, res) => {
  res.redirect("/about");
});

app.post("/login", loginLimiter, (req, res) => {
  const { username, password } = req.body;
  const user = authenticate(username, password);
  if (!user) {
    const loginLogo = getSetting("login_logo");
    const siteLogo = getSetting("site_logo");
    const loginLogoDark = getSetting("login_logo_dark");
    const siteLogoDark = getSetting("site_logo_dark");
    const logoValue = loginLogo?.value || siteLogo?.value || "";
    const logoDarkValue = loginLogoDark?.value || siteLogoDark?.value || "";
    return res.render("login", {
      error: "Login yoki parol noto'g'ri",
      loginLogo: logoValue,
      loginLogoDark: logoDarkValue
    });
  }
  req.session.user = user;
  if (user.role === "admin" || user.role === "super_admin") return res.redirect("/admin");
  if (user.role === "teacher") return res.redirect("/teacher");
  if (user.role === "parent") return res.redirect("/parent");
  return res.redirect("/student");
});

app.get("/admin/login", (req, res) => {
  res.render("admin-login", { error: null });
});

app.post("/admin/login", loginLimiter, (req, res) => {
  const { email, password } = req.body;
  const user = authenticateAdminByEmail(email, password);
  if (!user) {
    return res.render("admin-login", { error: "E-mail yoki parol noto'g'ri" });
  }
  db.prepare("UPDATE users SET last_login_at = datetime('now') WHERE id = ?").run(user.id);
  req.session.user = user;
  return res.redirect("/admin");
});

app.get("/logout", (req, res) => {
  req.session.destroy(() => res.redirect("/login"));
});

app.get("/settings.json", (req, res) => {
  const bg = getSetting("background_image");
  const siteLogo = getSetting("site_logo");
  const siteLogoSmall = getSetting("site_logo_small");
  const siteLogoDark = getSetting("site_logo_dark");
  const siteLogoSmallDark = getSetting("site_logo_small_dark");
  const primaryColor = getSetting("primary_color");
  const loginLogo = getSetting("login_logo");
  const loginLogoDark = getSetting("login_logo_dark");
  const brandTopbar = getSetting("brand_topbar");
  const brandCards = getSetting("brand_cards");
  const useDarkLogo = getSetting("use_dark_logo");
  res.json({
    background_image: bg ? bg.value : "",
    site_logo: siteLogo ? siteLogo.value : "",
    site_logo_small: siteLogoSmall ? siteLogoSmall.value : "",
    site_logo_dark: siteLogoDark ? siteLogoDark.value : "",
    site_logo_small_dark: siteLogoSmallDark ? siteLogoSmallDark.value : "",
    primary_color: primaryColor ? primaryColor.value : "",
    login_logo: loginLogo ? loginLogo.value : "",
    login_logo_dark: loginLogoDark ? loginLogoDark.value : "",
    brand_topbar: brandTopbar ? brandTopbar.value : "",
    brand_cards: brandCards ? brandCards.value : "",
    use_dark_logo: useDarkLogo ? useDarkLogo.value : ""
  });
});

app.get("/student", requireStudent, (req, res) => {
  const lessons = getLessonsForStudent(req.session.user.id);
  const dayNames = ["", "Dushanba", "Seshanba", "Chorshanba", "Payshanba", "Juma", "Shanba", "Yakshanba"];
  res.render("student", { lessons, dayNames });
});

app.get("/student/password", requireStudent, (req, res) => {
  res.render("account-password", { title: "O'quvchi", error: null, success: null });
});

app.post("/student/password", requireStudent, (req, res) => {
  const { current_password, new_password, confirm_password } = req.body || {};
  const current = current_password ? String(current_password) : "";
  const next = new_password ? String(new_password) : "";
  const confirm = confirm_password ? String(confirm_password) : "";
  if (!current || !next) {
    return res.render("account-password", {
      title: "O'quvchi",
      error: "Joriy va yangi parol majburiy",
      success: null
    });
  }
  if (next !== confirm) {
    return res.render("account-password", {
      title: "O'quvchi",
      error: "Yangi parollar mos emas",
      success: null
    });
  }
  const user = db
    .prepare("SELECT password_hash FROM users WHERE id = ?")
    .get(req.session.user.id);
  if (!user || !bcrypt.compareSync(current, user.password_hash)) {
    return res.render("account-password", {
      title: "O'quvchi",
      error: "Joriy parol noto'g'ri",
      success: null
    });
  }
  const hash = bcrypt.hashSync(next, 10);
  db.prepare("UPDATE users SET password_hash = ?, init_password = NULL WHERE id = ?").run(
    hash,
    req.session.user.id
  );
  res.render("account-password", {
    title: "O'quvchi",
    error: null,
    success: "Parol yangilandi"
  });
});

app.get("/teacher", requireTeacher, (req, res) => {
  const subjects = getTeacherSubjects(req.session.user.id);
  const lessons = getLessonsForTeacher(req.session.user.id);
  const groups = getTeacherGroupsWithStudents(req.session.user.id);
  res.render("teacher", { subjects, lessons, groups });
});

app.get("/teacher/lessons", requireTeacher, (req, res) => {
  const lessons = getLessonsForTeacher(req.session.user.id);
  const dayNames = ["", "Dushanba", "Seshanba", "Chorshanba", "Payshanba", "Juma", "Shanba", "Yakshanba"];
  res.render("teacher-lessons", { lessons, dayNames });
});

app.get("/teacher/attendance/:lessonId", requireTeacher, (req, res) => {
  const lessonId = parseInt(req.params.lessonId, 10);
  const lesson = db
    .prepare("SELECT * FROM lessons WHERE id = ? AND teacher_id = ?")
    .get(lessonId, req.session.user.id);
  if (!lesson) return res.redirect("/teacher/lessons");
  const date = req.query.date || new Date().toISOString().slice(0, 10);
  let students = [];
  if (lesson.group_id) {
    students = getGroupStudents(lesson.group_id);
  }
  if (students.length === 0) {
    students = getLessonStudents(lessonId);
  }
  if (students.length === 0) {
    students = getAllStudents();
  }
  const marksRows = db
    .prepare(
      "SELECT student_id, mark FROM lesson_attendance WHERE lesson_id = ? AND lesson_date = ?"
    )
    .all(lessonId, date);
  const marks = {};
  marksRows.forEach((row) => {
    marks[row.student_id] = row.mark;
  });
  res.render("teacher-attendance", { lesson, students, marks, date, error: null });
});

app.post("/teacher/attendance/:lessonId", requireTeacher, (req, res) => {
  const lessonId = parseInt(req.params.lessonId, 10);
  const lesson = db
    .prepare("SELECT * FROM lessons WHERE id = ? AND teacher_id = ?")
    .get(lessonId, req.session.user.id);
  if (!lesson) return res.redirect("/teacher/lessons");
  const date = req.query.date || new Date().toISOString().slice(0, 10);
  const students = getStudentsForLesson(lessonId, lesson.group_id);

  const isValidMark = (val) => {
    if (!val) return true;
    const v = String(val).trim().toLowerCase();
    if (v === "dq") return true;
    return /^[1-5]$/.test(v);
  };

  for (const s of students) {
    const value = req.body[`mark_${s.id}`];
    if (!isValidMark(value)) {
      const marks = {};
      students.forEach((st) => {
        const v = req.body[`mark_${st.id}`];
        marks[st.id] = v || "";
      });
      return res.render("teacher-attendance", {
        lesson,
        students,
        marks,
        date,
        error: "Faqat 1-5 yoki dq yozish mumkin"
      });
    }
  }

  const insert = db.prepare(
    "INSERT OR REPLACE INTO lesson_attendance (lesson_id, student_id, lesson_date, mark) VALUES (?, ?, ?, ?)"
  );
  const clear = db.prepare(
    "DELETE FROM lesson_attendance WHERE lesson_id = ? AND student_id = ? AND lesson_date = ?"
  );
  const tx = db.transaction(() => {
    students.forEach((s) => {
      const raw = req.body[`mark_${s.id}`];
      const val = raw ? String(raw).trim().toLowerCase() : "";
      if (!val) {
        clear.run(lessonId, s.id, date);
      } else {
        insert.run(lessonId, s.id, date, val);
      }
    });
  });
  tx();

  res.redirect(`/teacher/attendance/${lessonId}?date=${date}`);
});

app.get("/teacher/journal", requireTeacher, (req, res) => {
  const lessons = getLessonsForTeacher(req.session.user.id);
  res.render("teacher-journal-list", { lessons });
});

app.get("/teacher/journal/:lessonId", requireTeacher, (req, res) => {
  const lessonId = parseInt(req.params.lessonId, 10);
  const lesson = db
    .prepare(
      `SELECT l.*, s.name as subject, g.name as group_name
       FROM lessons l
       LEFT JOIN subjects s ON s.id = l.subject_id
       LEFT JOIN groups g ON g.id = l.group_id
       WHERE l.id = ? AND l.teacher_id = ?`
    )
    .get(lessonId, req.session.user.id);
  if (!lesson) return res.redirect("/teacher/journal");

  const date = req.query.date || new Date().toISOString().slice(0, 10);
  const students = getStudentsForLesson(lessonId, lesson.group_id);
  const comments = getLessonComments(lessonId, date);
  const teacherCommentRow = comments.find(
    (c) => c.author_role === "teacher" && c.author_id === req.session.user.id
  );
  const parentComments = comments.filter((c) => c.author_role === "parent");
  const marksRows = db
    .prepare(
      "SELECT student_id, mark FROM lesson_attendance WHERE lesson_id = ? AND lesson_date = ?"
    )
    .all(lessonId, date);
  const marks = {};
  marksRows.forEach((row) => {
    marks[row.student_id] = row.mark;
  });

  const history = db
    .prepare(
      `SELECT lesson_date,
         SUM(CASE WHEN mark = 'dq' THEN 1 ELSE 0 END) as absent,
         SUM(CASE WHEN mark != 'dq' THEN 1 ELSE 0 END) as present
       FROM lesson_attendance
       WHERE lesson_id = ?
       GROUP BY lesson_date
       ORDER BY lesson_date DESC
       LIMIT 8`
    )
    .all(lessonId);

  res.render("teacher-journal", {
    lesson,
    students,
    marks,
    date,
    history,
    error: null,
    teacherComment: teacherCommentRow ? teacherCommentRow.comment : "",
    parentComments
  });
});

app.post("/teacher/journal/:lessonId", requireTeacher, (req, res) => {
  const lessonId = parseInt(req.params.lessonId, 10);
  const lesson = db
    .prepare("SELECT * FROM lessons WHERE id = ? AND teacher_id = ?")
    .get(lessonId, req.session.user.id);
  if (!lesson) return res.redirect("/teacher/journal");

  const date = req.query.date || new Date().toISOString().slice(0, 10);
  const students = getStudentsForLesson(lessonId, lesson.group_id);

  const isValidMark = (val) => {
    if (!val) return true;
    const v = String(val).trim().toLowerCase();
    if (v === "dq") return true;
    return /^[1-5]$/.test(v);
  };

  for (const s of students) {
    const value = req.body[`mark_${s.id}`];
    if (!isValidMark(value)) {
      const marks = {};
      students.forEach((st) => {
        const v = req.body[`mark_${st.id}`];
        marks[st.id] = v || "";
      });
      const history = db
        .prepare(
          `SELECT lesson_date,
             SUM(CASE WHEN mark = 'dq' THEN 1 ELSE 0 END) as absent,
             SUM(CASE WHEN mark != 'dq' THEN 1 ELSE 0 END) as present
           FROM lesson_attendance
           WHERE lesson_id = ?
           GROUP BY lesson_date
           ORDER BY lesson_date DESC
           LIMIT 8`
        )
        .all(lessonId);
      return res.render("teacher-journal", {
        lesson,
        students,
        marks,
        date,
        history,
        error: "Faqat 1-5 yoki dq yozish mumkin"
      });
    }
  }

  const insert = db.prepare(
    "INSERT OR REPLACE INTO lesson_attendance (lesson_id, student_id, lesson_date, mark) VALUES (?, ?, ?, ?)"
  );
  const clear = db.prepare(
    "DELETE FROM lesson_attendance WHERE lesson_id = ? AND student_id = ? AND lesson_date = ?"
  );
  const tx = db.transaction(() => {
    students.forEach((s) => {
      const raw = req.body[`mark_${s.id}`];
      const val = raw ? String(raw).trim().toLowerCase() : "";
      if (!val) {
        clear.run(lessonId, s.id, date);
      } else {
        insert.run(lessonId, s.id, date, val);
      }
    });
  });
  tx();

  res.redirect(`/teacher/journal/${lessonId}?date=${date}`);
});

app.post("/teacher/journal/:lessonId/comment", requireTeacher, (req, res) => {
  const lessonId = parseInt(req.params.lessonId, 10);
  const lesson = db
    .prepare("SELECT id FROM lessons WHERE id = ? AND teacher_id = ?")
    .get(lessonId, req.session.user.id);
  if (!lesson) return res.redirect("/teacher/journal");
  const date = req.query.date || new Date().toISOString().slice(0, 10);
  const comment = req.body.comment ? String(req.body.comment).trim() : "";

  const del = db.prepare(
    "DELETE FROM lesson_comments WHERE lesson_id = ? AND lesson_date = ? AND author_role = 'teacher' AND author_id = ?"
  );
  del.run(lessonId, date, req.session.user.id);
  if (comment) {
    db.prepare(
      "INSERT INTO lesson_comments (lesson_id, lesson_date, author_id, author_role, comment) VALUES (?, ?, ?, 'teacher', ?)"
    ).run(lessonId, date, req.session.user.id, comment);
  }
  res.redirect(`/teacher/journal/${lessonId}?date=${date}`);
});

app.get("/teacher/messages", requireTeacher, (req, res) => {
  const messages = getTeacherParentMessages(req.session.user.id, 80);
  res.render("teacher-messages", { messages });
});

app.get("/teacher/messages/count", requireTeacher, (req, res) => {
  const after = req.query.after ? String(req.query.after) : "";
  const row = getTeacherParentMessageCount(req.session.user.id, after);
  res.json({ count: row && row.count ? row.count : 0 });
});

app.get("/teacher/chat/stream", requireTeacher, (req, res) => {
  const lessonId = parseInt(req.query.lesson_id, 10);
  const studentId = parseInt(req.query.student_id, 10);
  const date = req.query.date ? String(req.query.date).trim() : "";
  if (!lessonId || !studentId || !date) return res.status(400).end();
  const lesson = db
    .prepare("SELECT id, teacher_id FROM lessons WHERE id = ? AND teacher_id = ?")
    .get(lessonId, req.session.user.id);
  if (!lesson) return res.status(403).end();

  const key = getChatKey(lesson.teacher_id, studentId, date);
  res.writeHead(200, {
    "Content-Type": "text/event-stream",
    "Cache-Control": "no-cache",
    Connection: "keep-alive"
  });
  res.write("retry: 2000\n\n");
  addChatStream(key, res);
  req.on("close", () => removeChatStream(key, res));
});

app.get("/parent/chat/stream", requireParent, (req, res) => {
  const lessonId = parseInt(req.query.lesson_id, 10);
  const studentId = parseInt(req.query.student_id, 10);
  const date = req.query.date ? String(req.query.date).trim() : "";
  if (!lessonId || !studentId || !date) return res.status(400).end();

  const owns = db
    .prepare("SELECT 1 FROM parent_students WHERE parent_id = ? AND student_id = ?")
    .get(req.session.user.id, studentId);
  if (!owns) return res.status(403).end();

  const lesson = db
    .prepare(
      `SELECT l.id, l.teacher_id
       FROM lessons l
       LEFT JOIN groups g ON g.id = l.group_id
       WHERE l.id = ?
         AND (
           (g.id IS NOT NULL AND EXISTS (
             SELECT 1 FROM group_students gs WHERE gs.group_id = g.id AND gs.student_id = ?
           ))
           OR (g.id IS NULL AND EXISTS (
             SELECT 1 FROM lesson_students ls WHERE ls.lesson_id = l.id AND ls.student_id = ?
           ))
         )`
    )
    .get(lessonId, studentId, studentId);
  if (!lesson) return res.status(403).end();

  const key = getChatKey(lesson.teacher_id, studentId, date);
  res.writeHead(200, {
    "Content-Type": "text/event-stream",
    "Cache-Control": "no-cache",
    Connection: "keep-alive"
  });
  res.write("retry: 2000\n\n");
  addChatStream(key, res);
  req.on("close", () => removeChatStream(key, res));
});

app.get("/teacher/lesson/:lessonId", requireTeacher, (req, res) => {
  const lessonId = parseInt(req.params.lessonId, 10);
  const studentId = parseInt(req.query.student_id, 10);
  const date = req.query.date || new Date().toISOString().slice(0, 10);
  if (!lessonId || !studentId) return res.redirect("/teacher/journal");
  const lesson = db
    .prepare(
      `SELECT l.*, s.name as subject, g.name as group_name
       FROM lessons l
       LEFT JOIN subjects s ON s.id = l.subject_id
       LEFT JOIN groups g ON g.id = l.group_id
       WHERE l.id = ? AND l.teacher_id = ?`
    )
    .get(lessonId, req.session.user.id);
  if (!lesson) return res.redirect("/teacher/journal");
  const student = getStudentById(studentId);
  if (!student) return res.redirect(`/teacher/journal/${lessonId}?date=${date}`);
  const thread = getDailyThread(req.session.user.id, date, studentId);
  res.render("teacher-lesson-chat", { lesson, student, date, thread, error: null });
});

app.post("/teacher/lesson/:lessonId/comment", requireTeacher, uploadImages.single("image"), (req, res) => {
  const lessonId = parseInt(req.params.lessonId, 10);
  const studentId = parseInt(req.body.student_id, 10);
  const date = req.body.lesson_date ? String(req.body.lesson_date).trim() : "";
  const comment = req.body.comment ? String(req.body.comment).trim() : "";
  const attachmentUrl = req.file ? `/uploads/${req.file.filename}` : "";
  const attachmentType = req.file ? req.file.mimetype : "";
  if (!lessonId || !studentId || !date || (!comment && !attachmentUrl)) {
    return res.redirect(`/teacher/lesson/${lessonId}?date=${date}&student_id=${studentId}`);
  }
  const lesson = db
    .prepare("SELECT id FROM lessons WHERE id = ? AND teacher_id = ?")
    .get(lessonId, req.session.user.id);
  if (!lesson) return res.redirect("/teacher/journal");
  const info = db.prepare(
    "INSERT INTO lesson_comments (lesson_id, lesson_date, author_id, author_role, student_id, comment, attachment_url, attachment_type) VALUES (?, ?, ?, 'teacher', ?, ?, ?, ?)"
  ).run(lessonId, date, req.session.user.id, studentId, comment || "", attachmentUrl || null, attachmentType || null);
  const msg = getLessonCommentById(info.lastInsertRowid);
  if (msg) {
    const key = getChatKey(req.session.user.id, studentId, date);
    broadcastChat(key, msg);
  }
  res.redirect(`/teacher/lesson/${lessonId}?date=${date}&student_id=${studentId}`);
});

app.get("/parent", requireParent, (req, res) => {
  const children = getParentStudents(req.session.user.id);
  const dayNames = ["", "Dushanba", "Seshanba", "Chorshanba", "Payshanba", "Juma", "Shanba", "Yakshanba"];
  const today = new Date().toISOString().slice(0, 10);
  const students = children.map((child) => {
    const sessions = db
      .prepare(
        `SELECT qs.score, qs.total, qs.started_at, qs.finished_at
         FROM quiz_sessions qs
         WHERE qs.user_id = ?
         ORDER BY qs.id DESC
         LIMIT 5`
      )
      .all(child.id);

    const marks = db
      .prepare(
        `SELECT la.lesson_date, la.mark, l.title as lesson_title, s.name as subject
         FROM lesson_attendance la
         JOIN lessons l ON l.id = la.lesson_id
         LEFT JOIN subjects s ON s.id = l.subject_id
         WHERE la.student_id = ?
         ORDER BY la.lesson_date DESC
         LIMIT 10`
      )
      .all(child.id);

    const presenceLogs = db
      .prepare(
        `SELECT presence_date, time_in, time_out
         FROM student_presence
         WHERE student_id = ?
         ORDER BY presence_date DESC
         LIMIT 7`
      )
      .all(child.id);

    const lessons = getLessonsForStudent(child.id).map((l) => ({
      ...l,
      displayDate: l.lesson_date || dayNames[l.day_of_week] || "",
      chat_date: l.lesson_date || today
    }));
    const lessonIds = lessons.map((l) => l.id).filter(Boolean);
    let teacherCommentMap = {};
    let parentCommentMap = {};
    if (lessonIds.length > 0) {
      const placeholders = lessonIds.map(() => "?").join(", ");
      const teacherRows = db
        .prepare(
          `SELECT lesson_id, lesson_date, comment
           FROM lesson_comments
           WHERE author_role = 'teacher' AND lesson_id IN (${placeholders})`
        )
        .all(...lessonIds);
      teacherRows.forEach((row) => {
        teacherCommentMap[`${row.lesson_id}|${row.lesson_date}`] = row.comment;
      });

      const parentRows = db
        .prepare(
          `SELECT lesson_id, lesson_date, comment
           FROM lesson_comments
           WHERE author_role = 'parent' AND author_id = ? AND student_id = ? AND lesson_id IN (${placeholders})`
        )
        .all(req.session.user.id, child.id, ...lessonIds);
      parentRows.forEach((row) => {
        parentCommentMap[`${row.lesson_id}|${row.lesson_date}`] = row.comment;
      });
    }

    const attendance = db
      .prepare(
        `SELECT
           SUM(CASE WHEN mark = 'dq' THEN 1 ELSE 0 END) as absent,
           SUM(CASE WHEN mark != 'dq' THEN 1 ELSE 0 END) as present
         FROM lesson_attendance
         WHERE student_id = ?`
      )
      .get(child.id);

    return {
      id: child.id,
      username: child.username,
      sessions,
      marks,
      presenceLogs,
      lessons: lessons.map((l) => ({
        ...l,
        teacher_comment: teacherCommentMap[`${l.id}|${l.lesson_date}`] || "",
        parent_comment: parentCommentMap[`${l.id}|${l.lesson_date}`] || ""
      })),
      attendance: {
        present: attendance && attendance.present ? attendance.present : 0,
        absent: attendance && attendance.absent ? attendance.absent : 0
      }
    };
  });

  res.render("parent", { students });
});

app.get("/parent/password", requireParent, (req, res) => {
  res.render("account-password", { title: "Ota-ona", error: null, success: null });
});

app.post("/parent/password", requireParent, (req, res) => {
  const { current_password, new_password, confirm_password } = req.body || {};
  const current = current_password ? String(current_password) : "";
  const next = new_password ? String(new_password) : "";
  const confirm = confirm_password ? String(confirm_password) : "";
  if (!current || !next) {
    return res.render("account-password", {
      title: "Ota-ona",
      error: "Joriy va yangi parol majburiy",
      success: null
    });
  }
  if (next !== confirm) {
    return res.render("account-password", {
      title: "Ota-ona",
      error: "Yangi parollar mos emas",
      success: null
    });
  }
  const user = db
    .prepare("SELECT password_hash FROM users WHERE id = ?")
    .get(req.session.user.id);
  if (!user || !bcrypt.compareSync(current, user.password_hash)) {
    return res.render("account-password", {
      title: "Ota-ona",
      error: "Joriy parol noto'g'ri",
      success: null
    });
  }
  const hash = bcrypt.hashSync(next, 10);
  db.prepare("UPDATE users SET password_hash = ?, init_password = NULL WHERE id = ?").run(
    hash,
    req.session.user.id
  );
  res.render("account-password", {
    title: "Ota-ona",
    error: null,
    success: "Parol yangilandi"
  });
});

app.post("/parent/comment", requireParent, (req, res) => {
  const lessonId = parseInt(req.body.lesson_id, 10);
  const studentId = parseInt(req.body.student_id, 10);
  const lessonDate = req.body.lesson_date ? String(req.body.lesson_date).trim() : "";
  const comment = req.body.comment ? String(req.body.comment).trim() : "";
  if (!lessonId || !studentId || !lessonDate) return res.redirect("/parent");

  const owns = db
    .prepare("SELECT 1 FROM parent_students WHERE parent_id = ? AND student_id = ?")
    .get(req.session.user.id, studentId);
  if (!owns) return res.redirect("/parent");

  const lessonOk = db
    .prepare(
      `SELECT l.id
       FROM lessons l
       LEFT JOIN groups g ON g.id = l.group_id
       WHERE l.id = ?
         AND (
           (g.id IS NOT NULL AND EXISTS (
             SELECT 1 FROM group_students gs WHERE gs.group_id = g.id AND gs.student_id = ?
           ))
           OR (g.id IS NULL AND EXISTS (
             SELECT 1 FROM lesson_students ls WHERE ls.lesson_id = l.id AND ls.student_id = ?
           ))
         )`
    )
    .get(lessonId, studentId, studentId);
  if (!lessonOk) return res.redirect("/parent");

  db.prepare(
    "DELETE FROM lesson_comments WHERE lesson_id = ? AND lesson_date = ? AND author_role = 'parent' AND author_id = ? AND student_id = ?"
  ).run(lessonId, lessonDate, req.session.user.id, studentId);
  if (comment) {
    db.prepare(
      "INSERT INTO lesson_comments (lesson_id, lesson_date, author_id, author_role, student_id, parent_id, comment) VALUES (?, ?, ?, 'parent', ?, ?, ?)"
    ).run(lessonId, lessonDate, req.session.user.id, studentId, req.session.user.id, comment);
  }

  res.redirect("/parent");
});

app.get("/parent/lesson/:lessonId", requireParent, (req, res) => {
  const lessonId = parseInt(req.params.lessonId, 10);
  const studentId = parseInt(req.query.student_id, 10);
  const date = req.query.date ? String(req.query.date).trim() : "";
  if (!lessonId || !studentId || !date) return res.redirect("/parent");

  const owns = db
    .prepare("SELECT 1 FROM parent_students WHERE parent_id = ? AND student_id = ?")
    .get(req.session.user.id, studentId);
  if (!owns) return res.redirect("/parent");

  const lesson = db
    .prepare(
      `SELECT l.*, s.name as subject, g.name as group_name
       FROM lessons l
       LEFT JOIN subjects s ON s.id = l.subject_id
       LEFT JOIN groups g ON g.id = l.group_id
       WHERE l.id = ?`
    )
    .get(lessonId);
  if (!lesson) return res.redirect("/parent");

  const student = getStudentById(studentId);
  const thread = getDailyThread(lesson.teacher_id, date, studentId);
  const classComment = db
    .prepare(
      "SELECT comment FROM lesson_comments WHERE lesson_id = ? AND lesson_date = ? AND author_role = 'teacher' AND student_id IS NULL ORDER BY datetime(created_at) DESC LIMIT 1"
    )
    .get(lessonId, date);
  res.render("parent-lesson-chat", {
    lesson,
    student,
    date,
    thread,
    classComment: classComment ? classComment.comment : "",
    error: null
  });
});

app.post("/parent/lesson/:lessonId/comment", requireParent, uploadImages.single("image"), (req, res) => {
  const lessonId = parseInt(req.params.lessonId, 10);
  const studentId = parseInt(req.body.student_id, 10);
  const date = req.body.lesson_date ? String(req.body.lesson_date).trim() : "";
  const comment = req.body.comment ? String(req.body.comment).trim() : "";
  const attachmentUrl = req.file ? `/uploads/${req.file.filename}` : "";
  const attachmentType = req.file ? req.file.mimetype : "";
  if (!lessonId || !studentId || !date || (!comment && !attachmentUrl)) {
    return res.redirect(`/parent/lesson/${lessonId}?date=${date}&student_id=${studentId}`);
  }

  const owns = db
    .prepare("SELECT 1 FROM parent_students WHERE parent_id = ? AND student_id = ?")
    .get(req.session.user.id, studentId);
  if (!owns) return res.redirect("/parent");

  const lessonOk = db
    .prepare(
      `SELECT l.id
       FROM lessons l
       LEFT JOIN groups g ON g.id = l.group_id
       WHERE l.id = ?
         AND (
           (g.id IS NOT NULL AND EXISTS (
             SELECT 1 FROM group_students gs WHERE gs.group_id = g.id AND gs.student_id = ?
           ))
           OR (g.id IS NULL AND EXISTS (
             SELECT 1 FROM lesson_students ls WHERE ls.lesson_id = l.id AND ls.student_id = ?
           ))
         )`
    )
    .get(lessonId, studentId, studentId);
  if (!lessonOk) return res.redirect("/parent");

  const info = db.prepare(
    "INSERT INTO lesson_comments (lesson_id, lesson_date, author_id, author_role, student_id, parent_id, comment, attachment_url, attachment_type) VALUES (?, ?, ?, 'parent', ?, ?, ?, ?, ?)"
  ).run(lessonId, date, req.session.user.id, studentId, req.session.user.id, comment || "", attachmentUrl || null, attachmentType || null);

  const msg = getLessonCommentById(info.lastInsertRowid);
  if (msg) {
    const key = getChatKey(msg.teacher_id, studentId, date);
    broadcastChat(key, msg);
  }

  res.redirect(`/parent/lesson/${lessonId}?date=${date}&student_id=${studentId}`);
});

app.get("/quiz", requireStudent, (req, res) => {
  const restart = req.query.restart === "1";
  const autoNext = req.query.answered === "1";
  const total = getQuestionTotal();
  if (total === 0) {
    return res.render("quiz", {
      total: 0,
      index: 0,
      question: null,
      options: [],
      selectedOptions: [],
      progress: 0,
      locked: true,
      correctOptionId: null,
      answeredCount: 0,
      autoNext: false
    });
  }

  if (!req.session.quizSessionId) {
    if (!restart) {
      const existing = findActiveSession(req.session.user.id);
      if (existing && existing.id) {
        req.session.quizSessionId = existing.id;
      }
    }
    if (!req.session.quizSessionId) {
      req.session.quizSessionId = createSession(req.session.user.id);
    }
  }

  const index = Math.min(Math.max(parseInt(req.query.q || 1, 10), 1), total);
  const question = getQuestionByIndex(req.session.quizSessionId, index);
  if (!question) {
    req.session.quizSessionId = null;
    return res.redirect("/quiz?restart=1");
  }
  const options = getOptions(question.id);
  const answerRow = db
    .prepare(
      "SELECT selected_option, is_correct FROM quiz_answers WHERE session_id = ? AND question_id = ?"
    )
    .get(req.session.quizSessionId, question.id);
  const selectedOptions = answerRow
    ? parseSelected(answerRow.selected_option)
    : [];
  const correctOption = options.find((o) => o.is_correct);

  const progress = db
    .prepare("SELECT COUNT(*) as count FROM quiz_answers WHERE session_id = ?")
    .get(req.session.quizSessionId).count;

  const pagerRows = db
    .prepare(
      `SELECT qsq.position, qa.is_correct
       FROM quiz_session_questions qsq
       LEFT JOIN quiz_answers qa
         ON qa.session_id = qsq.session_id AND qa.question_id = qsq.question_id
       WHERE qsq.session_id = ?
       ORDER BY qsq.position`
    )
    .all(req.session.quizSessionId);
  const pagerStatus = {};
  pagerRows.forEach((row) => {
    if (row.is_correct === 0 || row.is_correct === 1) {
      pagerStatus[row.position] = row.is_correct;
    }
  });

  const sessionData = getSession(req.session.quizSessionId);
  const isExpired = sessionData && sessionData.expires_at && new Date() >= new Date(sessionData.expires_at) && !sessionData.finished_at;
  
  if (isExpired) {
    return res.redirect("/quiz/timeout");
  }

  res.render("quiz", {
    total,
    index,
    question,
    options,
    selectedOptions,
    progress,
    locked: Boolean(answerRow),
    correctOptionId: correctOption ? correctOption.id : null,
    answeredCount: progress,
    autoNext,
    expiresAt: sessionData ? sessionData.expires_at : null,
    pagerStatus
  });
});

app.post("/quiz/timeout", requireStudent, (req, res) => {
  const sessionId = req.session.quizSessionId;
  if (!sessionId) return res.redirect("/quiz");
  
  const sessionData = getSession(sessionId);
  if (!sessionData || sessionData.finished_at) return res.redirect("/quiz/result");
  
  // Find all unanswered questions and mark them as incorrect
  const allSessionQuestionIds = db.prepare("SELECT question_id FROM quiz_session_questions WHERE session_id = ?").all(sessionId).map(q => q.question_id);
  const answeredQuestionIds = db.prepare("SELECT question_id FROM quiz_answers WHERE session_id = ?").all(sessionId).map(q => q.question_id);
  const unansweredIds = allSessionQuestionIds.filter(id => !answeredQuestionIds.includes(id));
  
  const insertAnswer = db.prepare(
    "INSERT OR IGNORE INTO quiz_answers (session_id, question_id, selected_option, is_correct) VALUES (?, ?, 'time_up', 0)"
  );
  
  const tx = db.transaction(() => {
    unansweredIds.forEach(qId => insertAnswer.run(sessionId, qId));
    db.prepare("UPDATE quiz_sessions SET finished_at = datetime('now') WHERE id = ?").run(sessionId);
  });
  
  tx();
  return res.redirect("/quiz/result");
});
app.get("/quiz/timeout", requireStudent, (req, res) => { res.redirect("/quiz/result"); });

app.post("/quiz/answer", requireStudent, (req, res) => {
  const { question_id, selected_option, current_index } = req.body;
  const sessionId = req.session.quizSessionId;
  if (!sessionId) return res.redirect("/quiz?restart=1");

  const sessionData = getSession(sessionId);
  if (sessionData && sessionData.expires_at && new Date() >= new Date(sessionData.expires_at)) {
    return res.redirect("/quiz/timeout");
  }

  const question = db.prepare("SELECT * FROM questions WHERE id = ?").get(question_id);
  if (!question) return res.redirect("/quiz");
  const existing = db
    .prepare(
      "SELECT id FROM quiz_answers WHERE session_id = ? AND question_id = ?"
    )
    .get(sessionId, question.id);
  if (existing) {
    return res.redirect(`/quiz?q=${current_index || 1}`);
  }
  if (!selected_option) {
    return res.redirect(`/quiz?q=${current_index || 1}`);
  }
  const selectedId = parseInt(selected_option, 10);
  if (!selectedId) return res.redirect(`/quiz?q=${current_index || 1}`);

  const correctId = db
    .prepare("SELECT id FROM options WHERE question_id = ? AND is_correct = 1")
    .get(question.id);
  const isCorrect = correctId && correctId.id === selectedId ? 1 : 0;

  db.prepare(
    "INSERT INTO quiz_answers (session_id, question_id, selected_option, is_correct) VALUES (?, ?, ?, ?)"
  ).run(sessionId, question.id, String(selectedId), isCorrect);

  const score = db
    .prepare(
      "SELECT COUNT(*) as count FROM quiz_answers WHERE session_id = ? AND is_correct = 1"
    )
    .get(sessionId).count;

  const answered = db
    .prepare("SELECT COUNT(*) as count FROM quiz_answers WHERE session_id = ?")
    .get(sessionId).count;

  const session = getSession(sessionId);
  if (session) {
    db.prepare("UPDATE quiz_sessions SET score = ? WHERE id = ?").run(score, sessionId);
    if (!session.finished_at && answered >= session.total) {
      db.prepare("UPDATE quiz_sessions SET finished_at = datetime('now') WHERE id = ?").run(
        sessionId
      );
    }
    return res.redirect(`/quiz?q=${current_index || 1}&answered=1`);
  }

  return res.redirect("/quiz");
});

app.get("/quiz/result", requireStudent, (req, res) => {
  const sessionId = req.session.quizSessionId;
  if (!sessionId) return res.redirect("/quiz");
  const session = getSession(sessionId);
  if (!session) return res.redirect("/quiz");

  const wrongRaw = db
    .prepare(
      `SELECT qa.question_id, qa.selected_option, q.question
       FROM quiz_answers qa
       JOIN questions q ON q.id = qa.question_id
       WHERE qa.session_id = ? AND qa.is_correct = 0
       ORDER BY qa.id DESC`
    )
    .all(sessionId);
  const wrongAnswers = wrongRaw.map((row) => {
    const selectedIds = parseSelected(row.selected_option);
    const options = getOptions(row.question_id);
    const correctTexts = options.filter((o) => o.is_correct).map((o) => o.text);
    const selectedTexts = options.filter((o) => selectedIds.includes(o.id)).map((o) => o.text);
    return {
      question: row.question,
      correct: correctTexts,
      selected: selectedTexts
    };
  });

  const percent = session.total > 0 ? Math.round((session.score / session.total) * 100) : 0;

  res.render("quiz-result", {
    session,
    percent,
    wrongAnswers
  });
});

app.get("/admin", requireAdmin, (req, res) => {
  renderAdminQuestions(res);
});

app.get("/admin/ai", requireAdmin, (req, res) => {
  res.render("admin-ai");
});

app.get("/admin/analytics", requireAdmin, (req, res) => {
  res.render("admin-analytics");
});

app.post("/admin/import-csv", requireAdmin, upload.single("csv_file"), (req, res) => {
  if (!req.file) {
    return renderAdminQuestions(res, {
      importError: "CSV fayl tanlanmadi"
    });
  }

  let csvText = "";
  try {
    csvText = fs.readFileSync(req.file.path, "utf8");
  } catch (err) {
    return renderAdminQuestions(res, {
      importError: "CSV fayl o'qib bo'lmadi"
    });
  } finally {
    fs.unlink(req.file.path, () => {});
  }

  const rows = parseCsv(csvText).filter((row) =>
    row.some((cell) => String(cell || "").trim().length > 0)
  );
  if (rows.length < 2) {
    return renderAdminQuestions(res, {
      importError: "CSV bo'sh yoki sarlavha qatori yo'q"
    });
  }

  const headers = rows[0].map(normalizeHeader);
  const dataRows = rows.slice(1);
  const items = [];
  const errors = [];

  const getValue = (row, name) => {
    const idx = headers.indexOf(name);
    if (idx === -1) return "";
    return String(row[idx] ?? "").trim();
  };

  dataRows.forEach((row, index) => {
    const rowNumber = index + 2;
    const questionText = getValue(row, "question") || getValue(row, "savol");
    if (!questionText) {
      errors.push(`Qator ${rowNumber}: savol yo'q`);
      return;
    }

    const optionEntries = [];
    headers.forEach((header, colIndex) => {
      const match = header.match(/^(option|javob)[_\\s]?([a-d]|\\d+)$/i);
      if (!match) return;
      const suffix = match[2].toLowerCase();
      let order = 0;
      if (suffix >= "a" && suffix <= "d") {
        order = "abcd".indexOf(suffix) + 1;
      } else {
        order = parseInt(suffix, 10);
      }
      if (!order) return;
      optionEntries.push({
        order,
        text: String(row[colIndex] ?? "").trim()
      });
    });
    optionEntries.sort((a, b) => a.order - b.order);
    const options = optionEntries
      .map((opt) => opt.text)
      .filter((text) => text.length > 0);

    if (options.length < 2) {
      errors.push(`Qator ${rowNumber}: kamida 2 ta javob bo'lishi kerak`);
      return;
    }

    const rawCorrect =
      getValue(row, "correct_option") ||
      getValue(row, "correct") ||
      getValue(row, "answer") ||
      getValue(row, "togri");
    let correctIndex = null;
    if (/^[a-d]$/i.test(rawCorrect)) {
      correctIndex = "abcd".indexOf(rawCorrect.toLowerCase());
    } else if (/^\\d+$/.test(rawCorrect)) {
      correctIndex = parseInt(rawCorrect, 10) - 1;
    }
    if (correctIndex === null || correctIndex < 0 || correctIndex >= options.length) {
      errors.push(`Qator ${rowNumber}: to'g'ri javob noto'g'ri`);
      return;
    }

    const imageUrl = getValue(row, "image_url");
    items.push({
      question: questionText,
      options,
      correctIndex,
      imageUrl
    });
  });

  if (items.length === 0) {
    return renderAdminQuestions(res, {
      importError: errors.length ? errors.slice(0, 5).join(" | ") : "Import uchun savollar topilmadi"
    });
  }

  const insertQuestion = db.prepare(
    "INSERT INTO questions (question, option_a, option_b, option_c, option_d, correct_option, image_url) VALUES (?, ?, ?, ?, ?, ?, ?)"
  );
  const insertOption = db.prepare(
    "INSERT INTO options (question_id, text, is_correct, position) VALUES (?, ?, ?, ?)"
  );
  const tx = db.transaction((rowsToInsert) => {
    rowsToInsert.forEach((row) => {
      const optionA = row.options[0] || "";
      const optionB = row.options[1] || "";
      const optionC = row.options[2] || "";
      const optionD = row.options[3] || "";
      const correctLetter =
        row.correctIndex >= 0 && row.correctIndex < 4
          ? ["A", "B", "C", "D"][row.correctIndex]
          : "A";
      const info = insertQuestion.run(
        row.question,
        optionA,
        optionB,
        optionC,
        optionD,
        correctLetter,
        row.imageUrl || null
      );
      const questionId = info.lastInsertRowid;
      row.options.forEach((optText, idx) => {
        insertOption.run(questionId, optText, idx === row.correctIndex ? 1 : 0, idx + 1);
      });
    });
  });
  tx(items);

  const successMsg = `${items.length} ta savol import qilindi`;
  const errorMsg = errors.length ? ` | Xatolar: ${errors.slice(0, 3).join(" | ")}` : "";
  return renderAdminQuestions(res, {
    importSuccess: successMsg + errorMsg
  });
});

app.post("/admin/import-excel", requireAdmin, upload.single("excel_file"), async (req, res) => {
  if (!req.file) {
    return renderAdminQuestions(res, { importError: "Excel fayl tanlanmadi" });
  }

  try {
    const workbook = new ExcelJS.Workbook();
    await workbook.xlsx.readFile(req.file.path);
    const worksheet = workbook.worksheets[0];
    if (!worksheet) {
      throw new Error("Excel faylda varaq (sheet) topilmadi");
    }

    // 1. Find headers
    const headerRow = worksheet.getRow(1);
    const headers = [];
    headerRow.eachCell((cell, colNumber) => {
      headers[colNumber] = String(cell.value || "").trim().toLowerCase();
    });

    const getColIndex = (names) => {
      for (let i = 1; i < headers.length; i++) {
        if (headers[i] && names.includes(headers[i])) return i;
      }
      return -1;
    };

    const qCol = getColIndex(["savol", "question"]);
    const aCol = getColIndex(["a", "option_a"]);
    const bCol = getColIndex(["b", "option_b"]);
    const cCol = getColIndex(["c", "option_c"]);
    const dCol = getColIndex(["d", "option_d"]);
    const eCol = getColIndex(["e", "option_e"]); // optional
    const correctCol = getColIndex(["to'g'ri javob", "togri", "correct", "answer"]);

    if (qCol === -1 || aCol === -1 || bCol === -1 || correctCol === -1) {
      throw new Error("Kutayotgan ustunlar topilmadi (Savol, A, B, To'g'ri javob)");
    }

    // 2. Extract images
    // Har bir qatordagi birinchi rasmni olamiz (ustuni muhim emas),
    // shuning uchun foydalanuvchi rasmlarni "Rasm" ustuniga yoki shu qatorga joylashtirsa kifoya.
    const imagesMap = new Map(); // rowNumber -> imagePath
    const worksheetImages = worksheet.getImages ? worksheet.getImages() : [];

    for (const image of worksheetImages) {
      // image.range.tl.nativeRow 0-based bo'ladi, Excel qatori esa 1-based
      const rowNum = Math.floor(image.range.tl.nativeRow) + 1;

      // Agar bu qator uchun rasm allaqachon yozilgan bo'lsa, yangisini ustiga yozmaymiz
      if (imagesMap.has(rowNum)) continue;

      const imgObj = workbook.model.media.find((m) => m.index === image.imageId);
      if (!imgObj || !imgObj.buffer) continue;

      const extension = imgObj.extension || "png";
      const fileName = `excel_${Date.now()}_${rowNum}.${extension}`;
      const filePath = path.join(uploadDir, fileName);
      fs.writeFileSync(filePath, imgObj.buffer);
      imagesMap.set(rowNum, `/uploads/${fileName}`);
    }

    // 3. Parse questions
    const items = [];
    const errors = [];

    worksheet.eachRow((row, rowNumber) => {
      if (rowNumber === 1) return; // skip header

      // Handle rich text for question and options
      const getRealVal = (col) => {
        if (col === -1) return "";
        const cell = row.getCell(col);
        if (cell.value && cell.value.richText) {
          return cell.value.richText.map((rt) => rt.text).join("").trim();
        }
        return String(cell.value || "").trim();
      };

      const questionText = getRealVal(qCol);
      if (!questionText) return; // skip empty rows

      const opts = [];
      const pushOpt = (colIdx) => {
        const val = getRealVal(colIdx);
        if (val) opts.push(val);
      };

      pushOpt(aCol);
      pushOpt(bCol);
      pushOpt(cCol);
      pushOpt(dCol);
      if (eCol !== -1) pushOpt(eCol);

      if (opts.length < 2) {
        errors.push(`Qator ${rowNumber}: kamida 2 ta javob kerak`);
        return;
      }

      const rawCorrect = getRealVal(correctCol);
      let correctIndex = -1;

      const normalizedCorrect = rawCorrect.toUpperCase();
      const alphaMatch = "ABCDE".indexOf(normalizedCorrect);
      if (alphaMatch !== -1 && alphaMatch < opts.length) {
        correctIndex = alphaMatch;
      } else {
        const numMatch = parseInt(rawCorrect, 10);
        if (!Number.isNaN(numMatch) && numMatch > 0 && numMatch <= opts.length) {
          correctIndex = numMatch - 1;
        }
      }

      if (correctIndex === -1) {
        errors.push(`Qator ${rowNumber}: to'g'ri javob ("${rawCorrect}") noto'g'ri`);
        return;
      }

      const imageUrl = imagesMap.get(rowNumber) || null;

      items.push({
        question: questionText,
        options: opts,
        correctIndex,
        imageUrl
      });
    });

    // Agar MS Excel bilan yaratilgan faylda worksheet.getImages() bo'sh bo'lsa,
    // zaxira varianti sifatida workbook.model.media dagi rasmlarni ketma-ket
    // savollarga biriktirib chiqamiz (1‑rasm 1‑savolga, 2‑rasm 2‑savolga va hokazo).
    if (worksheetImages.length === 0 && items.length > 0 && workbook.model && Array.isArray(workbook.model.media)) {
      const mediaImages = workbook.model.media.filter((m) => m.type === "image" || m.extension);
      let imgIdx = 0;
      for (const item of items) {
        if (item.imageUrl) continue;
        const imgObj = mediaImages[imgIdx];
        if (!imgObj || !imgObj.buffer) break;
        const extension = imgObj.extension || "png";
        const fileName = `excel_media_${Date.now()}_${imgIdx + 1}.${extension}`;
        const filePath = path.join(uploadDir, fileName);
        fs.writeFileSync(filePath, imgObj.buffer);
        item.imageUrl = `/uploads/${fileName}`;
        imgIdx += 1;
        if (imgIdx >= mediaImages.length) break;
      }
    }

    if (items.length === 0) {
      throw new Error("Yaroqli savollar topilmadi. " + errors.join(" | "));
    }

    // 4. Save to DB
    const insertQuestion = db.prepare(
      "INSERT INTO questions (question, option_a, option_b, option_c, option_d, correct_option, image_url) VALUES (?, ?, ?, ?, ?, ?, ?)"
    );
    const insertOption = db.prepare(
      "INSERT INTO options (question_id, text, is_correct, position) VALUES (?, ?, ?, ?)"
    );

    const tx = db.transaction((rowsToInsert) => {
      rowsToInsert.forEach((row) => {
        const optionA = row.options[0] || "";
        const optionB = row.options[1] || "";
        const optionC = row.options[2] || "";
        const optionD = row.options[3] || "";
        const correctLetter = ["A", "B", "C", "D", "E"][row.correctIndex] || "A";
        
        const info = insertQuestion.run(
          row.question,
          optionA,
          optionB,
          optionC,
          optionD,
          correctLetter,
          row.imageUrl
        );
        const questionId = info.lastInsertRowid;
        
        row.options.forEach((optText, idx) => {
          insertOption.run(questionId, optText, idx === row.correctIndex ? 1 : 0, idx + 1);
        });
      });
    });

    tx(items);

    const successMsg = `${items.length} ta savol Exceldan import qilindi.`;
    const errorMsg = errors.length ? ` | Xatolar: ${errors.slice(0, 3).join(", ")}` : "";
    return renderAdminQuestions(res, { importSuccess: successMsg + errorMsg });
    
  } catch (err) {
    console.error(err);
    return renderAdminQuestions(res, { importError: `Xatolik: ${err.message}` });
  } finally {
    if (req.file && fs.existsSync(req.file.path)) {
      fs.unlinkSync(req.file.path);
    }
  }
});

app.get("/admin/new", requireAdmin, (req, res) => {
  res.render("admin-form", {
    mode: "new",
    question: null,
    error: null,
    options: [
      { text: "", is_correct: 0 },
      { text: "", is_correct: 0 },
      { text: "", is_correct: 0 },
      { text: "", is_correct: 0 }
    ]
  });
});

app.post("/admin/new", requireAdmin, upload.single("image_file"), (req, res) => {
  const {
    question,
    option_text,
    option_correct,
    image_url
  } = req.body;
  const optionTexts = Array.isArray(option_text) ? option_text : [option_text];
  const correctIndex = option_correct !== undefined ? parseInt(option_correct, 10) : null;
  const cleanedOptions = optionTexts
    .map((text, idx) => ({
      text: text ? String(text).trim() : "",
      is_correct: correctIndex === idx ? 1 : 0,
      position: idx + 1
    }))
    .filter((opt) => opt.text.length > 0);

  if (!question || cleanedOptions.length < 2 || correctIndex === null || Number.isNaN(correctIndex)) {
    return res.render("admin-form", {
      mode: "new",
      question: req.body,
      error: "Iltimos, savol va kamida 2 ta javob kiriting, to'g'ri javobni belgilang",
      options: cleanedOptions
    });
  }
  const uploadedPath = req.file ? `/uploads/${req.file.filename}` : null;
  const finalImage = uploadedPath || (image_url ? image_url.trim() : null);
  const info = db
    .prepare(
      "INSERT INTO questions (question, option_a, option_b, option_c, option_d, correct_option, image_url) VALUES (?, ?, ?, ?, ?, ?, ?)"
    )
    .run(
      question,
      cleanedOptions[0] ? cleanedOptions[0].text : "",
      cleanedOptions[1] ? cleanedOptions[1].text : "",
      cleanedOptions[2] ? cleanedOptions[2].text : "",
      cleanedOptions[3] ? cleanedOptions[3].text : "",
      "A",
      finalImage
    );

  const questionId = info.lastInsertRowid;
  const insertOption = db.prepare(
    "INSERT INTO options (question_id, text, is_correct, position) VALUES (?, ?, ?, ?)"
  );
  const insertMany = db.transaction((rows) => {
    rows.forEach((opt) => insertOption.run(questionId, opt.text, opt.is_correct, opt.position));
  });
  insertMany(cleanedOptions);
  res.redirect("/admin");
});

app.get("/admin/edit/:id", requireAdmin, (req, res) => {
  const question = db.prepare("SELECT * FROM questions WHERE id = ?").get(req.params.id);
  if (!question) return res.redirect("/admin");
  const options = getOptions(question.id);
  res.render("admin-form", {
    mode: "edit",
    question,
    error: null,
    options
  });
});

app.post("/admin/edit/:id", requireAdmin, upload.single("image_file"), (req, res) => {
  const {
    question,
    option_text,
    option_correct,
    image_url
  } = req.body;
  const optionTexts = Array.isArray(option_text) ? option_text : [option_text];
  const correctIndex = option_correct !== undefined ? parseInt(option_correct, 10) : null;
  const cleanedOptions = optionTexts
    .map((text, idx) => ({
      text: text ? String(text).trim() : "",
      is_correct: correctIndex === idx ? 1 : 0,
      position: idx + 1
    }))
    .filter((opt) => opt.text.length > 0);

  if (!question || cleanedOptions.length < 2 || correctIndex === null || Number.isNaN(correctIndex)) {
    return res.render("admin-form", {
      mode: "edit",
      question: { id: req.params.id, ...req.body },
      error: "Iltimos, savol va kamida 2 ta javob kiriting, to'g'ri javobni belgilang",
      options: cleanedOptions
    });
  }
  const uploadedPath = req.file ? `/uploads/${req.file.filename}` : null;
  const finalImage = uploadedPath || (image_url ? image_url.trim() : null);
  db.prepare(
    "UPDATE questions SET question = ?, option_a = ?, option_b = ?, option_c = ?, option_d = ?, correct_option = ?, image_url = ? WHERE id = ?"
  ).run(
    question,
    cleanedOptions[0] ? cleanedOptions[0].text : "",
    cleanedOptions[1] ? cleanedOptions[1].text : "",
    cleanedOptions[2] ? cleanedOptions[2].text : "",
    cleanedOptions[3] ? cleanedOptions[3].text : "",
    "A",
    finalImage,
    req.params.id
  );

  db.prepare("DELETE FROM options WHERE question_id = ?").run(req.params.id);
  const insertOption = db.prepare(
    "INSERT INTO options (question_id, text, is_correct, position) VALUES (?, ?, ?, ?)"
  );
  const insertMany = db.transaction((rows) => {
    rows.forEach((opt) =>
      insertOption.run(req.params.id, opt.text, opt.is_correct, opt.position)
    );
  });
  insertMany(cleanedOptions);
  res.redirect("/admin");
});

app.post("/admin/delete/:id", requireAdmin, (req, res) => {
  db.prepare("DELETE FROM questions WHERE id = ?").run(req.params.id);
  res.redirect("/admin");
});

function renderGroupsPage(res, error) {
  const groups = getGroupsDetailed();
  const archivedGroups = getArchivedGroupsDetailed();
  res.render("admin-groups", {
    groups,
    archivedGroups,
    teachers: getTeachers(),
    subjects: getSubjects(),
    locations: getLocations(),
    error: error || null
  });
}

app.get("/admin/groups", requireAdmin, (req, res) => {
  renderGroupsPage(res, null);
});

app.get("/admin/groups/details/:id", requireAdmin, (req, res) => {
  const group = getGroupById(req.params.id);
  if (!group) return res.status(404).json({ error: "Not found" });
  const summary = getGroupLessonSummary(group.id);
  const storedWeekdays = group.weekdays
    ? group.weekdays
        .split(",")
        .map((v) => parseInt(v, 10))
        .filter(Boolean)
    : [];
  const payload = {
    id: group.id,
    name: group.name,
    location_id: group.location_id || null,
    teacher_id: group.teacher_id || summary.teacher_id,
    subject_id: group.subject_id || summary.subject_id,
    start_date: group.start_date || summary.start_date,
    end_date: group.end_date || summary.end_date,
    time_start: group.time_start || summary.time_start,
    time_end: group.time_end || summary.time_end,
    weekdays: storedWeekdays.length ? storedWeekdays : summary.weekdays
  };
  res.json({
    ...payload
  });
});

app.get("/admin/groups/summary/:id", requireAdmin, (req, res) => {
  const data = getGroupViewData(parseInt(req.params.id, 10));
  if (!data) return res.status(404).json({ error: "Not found" });
  res.json(data);
});

app.get("/admin/groups/view/:id", requireAdmin, (req, res) => {
  const data = getGroupViewData(parseInt(req.params.id, 10));
  if (!data) return res.redirect("/admin/groups");
  res.render("admin-group-view", { group: data });
});

app.get("/admin/users", requireAdmin, (req, res) => {
  const teachers = getTeachersDetailed(false);
  const archivedTeachers = getTeachersDetailed(true);
  res.render("admin-users", {
    teachers,
    archivedTeachers,
    subjects: getSubjects(),
    error: null
  });
});

app.get("/admin/users/details/:id", requireAdmin, (req, res) => {
  const userId = parseInt(req.params.id, 10);
  if (!userId) return res.status(404).json({ error: "Not found" });
  const user = db.prepare("SELECT * FROM users WHERE id = ?").get(userId);
  if (!user) return res.status(404).json({ error: "Not found" });
  const subjectIds = db
    .prepare("SELECT subject_id FROM teacher_subjects WHERE teacher_id = ?")
    .all(userId)
    .map((row) => row.subject_id);
  res.json({ user, subjectIds });
});

app.post("/admin/users/new", requireAdmin, (req, res) => {
  const {
    username,
    birth_date,
    gender,
    note,
    passport,
    passport_issued_by,
    passport_issue_date,
    card_number,
    contacts_json,
    color,
    subject_ids
  } = req.body;
  if (!username) {
    return res.render("admin-users", {
      teachers: getTeachersDetailed(false),
      archivedTeachers: getTeachersDetailed(true),
      subjects: getSubjects(),
      error: "FIO kiritilishi shart"
    });
  }
  const existing = db.prepare("SELECT 1 FROM users WHERE username = ?").get(username.trim());
  if (existing) {
    return res.render("admin-users", {
      teachers: getTeachersDetailed(false),
      archivedTeachers: getTeachersDetailed(true),
      subjects: getSubjects(),
      error: "Bunday pedagog mavjud"
    });
  }

  let phone = null;
  let contactNote = null;
  if (contacts_json) {
    try {
      const parsed = JSON.parse(contacts_json);
      if (Array.isArray(parsed) && parsed[0]) {
        phone = parsed[0].value || null;
        contactNote = parsed[0].note || null;
      }
    } catch (err) {}
  }

  let loginCode = generateLoginCode();
  while (db.prepare("SELECT 1 FROM users WHERE login_code = ?").get(loginCode)) {
    loginCode = generateLoginCode();
  }
  const initPassword = generatePassword();
  const hash = bcrypt.hashSync(initPassword, 10);
  const info = db
    .prepare(
      `INSERT INTO users (username, full_name, login_code, init_password, password_hash, role, active, phone, birth_date, gender, note,
                          contact_note, contacts_json, passport, passport_issued_by, passport_issue_date,
                          card_number, color)
       VALUES (?, ?, ?, ?, ?, 'teacher', 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      username.trim(),
      username.trim(),
      loginCode,
      initPassword,
      hash,
      phone ? String(phone).trim() : null,
      birth_date ? String(birth_date).trim() : null,
      gender ? String(gender).trim() : null,
      note ? String(note).trim() : null,
      contactNote ? String(contactNote).trim() : null,
      contacts_json || null,
      passport ? String(passport).trim() : null,
      passport_issued_by ? String(passport_issued_by).trim() : null,
      passport_issue_date ? String(passport_issue_date).trim() : null,
      card_number ? String(card_number).trim() : null,
      color ? String(color).trim() : null
    );

  const subjectIdNum = parseInt(subject_ids, 10);
  if (subjectIdNum) {
    db.prepare("INSERT OR IGNORE INTO teacher_subjects (teacher_id, subject_id) VALUES (?, ?)")
      .run(info.lastInsertRowid, subjectIdNum);
  }

  res.redirect("/admin/users");
});

app.post("/admin/users/edit/:id", requireAdmin, (req, res) => {
  const userId = parseInt(req.params.id, 10);
  if (!userId) return res.redirect("/admin/users");
  const {
    username,
    birth_date,
    gender,
    note,
    passport,
    passport_issued_by,
    passport_issue_date,
    card_number,
    contacts_json,
    color,
    subject_ids
  } = req.body;

  let phone = null;
  let contactNote = null;
  if (contacts_json) {
    try {
      const parsed = JSON.parse(contacts_json);
      if (Array.isArray(parsed) && parsed[0]) {
        phone = parsed[0].value || null;
        contactNote = parsed[0].note || null;
      }
    } catch (err) {}
  }

  db.prepare(
    `UPDATE users
     SET username = ?, phone = ?, birth_date = ?, gender = ?, note = ?, contact_note = ?, contacts_json = ?,
         passport = ?, passport_issued_by = ?, passport_issue_date = ?, card_number = ?, color = ?
     WHERE id = ?`
  ).run(
    username ? String(username).trim() : "",
    phone ? String(phone).trim() : null,
    birth_date ? String(birth_date).trim() : null,
    gender ? String(gender).trim() : null,
    note ? String(note).trim() : null,
    contactNote ? String(contactNote).trim() : null,
    contacts_json || null,
    passport ? String(passport).trim() : null,
    passport_issued_by ? String(passport_issued_by).trim() : null,
    passport_issue_date ? String(passport_issue_date).trim() : null,
    card_number ? String(card_number).trim() : null,
    color ? String(color).trim() : null,
    userId
  );

  db.prepare("DELETE FROM teacher_subjects WHERE teacher_id = ?").run(userId);
  const subjectIdNum = parseInt(subject_ids, 10);
  if (subjectIdNum) {
    db.prepare("INSERT OR IGNORE INTO teacher_subjects (teacher_id, subject_id) VALUES (?, ?)")
      .run(userId, subjectIdNum);
  }

  res.redirect("/admin/users");
});

app.post("/admin/users/archive/:id", requireAdmin, (req, res) => {
  const userId = parseInt(req.params.id, 10);
  if (!userId) return res.redirect("/admin/users");
  db.prepare("UPDATE users SET archived_at = datetime('now'), active = 0 WHERE id = ?").run(userId);
  res.redirect("/admin/users");
});

app.get("/admin/users/credentials/:id", requireAdmin, (req, res) => {
  const userId = parseInt(req.params.id, 10);
  if (!userId) return res.redirect("/admin/users");
  const user = db
    .prepare(
      "SELECT id, username, login_code, init_password FROM users WHERE id = ? AND role = 'teacher'"
    )
    .get(userId);
  if (!user) return res.redirect("/admin/users");
  res.render("admin-user-credentials", { user, newPassword: null });
});

app.post("/admin/users/reset/:id", requireAdmin, (req, res) => {
  const userId = parseInt(req.params.id, 10);
  if (!userId) return res.redirect("/admin/users");
  const user = db
    .prepare(
      "SELECT id, username, login_code, init_password FROM users WHERE id = ? AND role = 'teacher'"
    )
    .get(userId);
  if (!user) return res.redirect("/admin/users");
  const newPwd = generatePassword();
  const hash = bcrypt.hashSync(newPwd, 10);
  db.prepare("UPDATE users SET password_hash = ?, init_password = ? WHERE id = ?").run(
    hash,
    newPwd,
    userId
  );
  const updated = db
    .prepare(
      "SELECT id, username, login_code, init_password FROM users WHERE id = ? AND role = 'teacher'"
    )
    .get(userId);
  res.render("admin-user-credentials", { user: updated, newPassword: newPwd });
});

app.post("/admin/users/restore/:id", requireAdmin, (req, res) => {
  const userId = parseInt(req.params.id, 10);
  if (!userId) return res.redirect("/admin/users");
  db.prepare("UPDATE users SET archived_at = NULL, active = 1 WHERE id = ?").run(userId);
  res.redirect("/admin/users");
});

app.post("/admin/users/hard-delete/:id", requireAdmin, (req, res) => {
  const userId = parseInt(req.params.id, 10);
  if (!userId) return res.redirect("/admin/users");
  const tx = db.transaction(() => {
    db.prepare("DELETE FROM teacher_subjects WHERE teacher_id = ?").run(userId);
    db.prepare("DELETE FROM users WHERE id = ?").run(userId);
  });
  tx();
  res.redirect("/admin/users");
});

app.get("/admin/groups/new", requireAdmin, (req, res) => {
  res.render("admin-group-form", {
    mode: "new",
    group: null,
    error: null
  });
});

app.post("/admin/groups/new", requireAdmin, (req, res) => {
  const { name, teacher_id, subject_id, start_date, end_date, time_start, time_end, weekdays, location_id } = req.body;
  if (!name) {
    return renderGroupsPage(res, "Guruh nomi kiritilishi shart");
  }
  try {
    const selectedDays = Array.isArray(weekdays)
      ? weekdays.map((v) => parseInt(v, 10)).filter(Boolean)
      : weekdays
        ? [parseInt(weekdays, 10)].filter(Boolean)
        : [];
    const teacherIdNum = parseInt(teacher_id, 10);
    const subjectIdNum = parseInt(subject_id, 10);
    const dateStart = start_date ? String(start_date).trim() : "";
    const dateEnd = end_date ? String(end_date).trim() : "";
    const locationIdNum = parseInt(location_id, 10);

    const info = db
      .prepare(
        "INSERT INTO groups (name, location_id, teacher_id, subject_id, start_date, end_date, time_start, time_end, weekdays) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
      )
      .run(
        name.trim(),
        locationIdNum || null,
        teacherIdNum || null,
        subjectIdNum || null,
        dateStart || null,
        dateEnd || null,
        time_start || null,
        time_end || null,
        selectedDays.join(",")
      );
    const groupId = info.lastInsertRowid;

    if (selectedDays.length > 0 && dateStart && time_start && time_end && teacherIdNum && subjectIdNum) {
      const start = new Date(dateStart);
      const end = dateEnd ? new Date(dateEnd) : new Date(dateStart);
      const insertLesson = db.prepare(
        "INSERT INTO lessons (teacher_id, subject_id, group_id, title, lesson_date, day_of_week, time_start, time_end) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
      );
      const tx = db.transaction(() => {
        for (let d = new Date(start); d <= end; d.setDate(d.getDate() + 1)) {
          const dateStr = d.toISOString().slice(0, 10);
          const dayNum = getDayNumber(dateStr);
          if (!selectedDays.includes(dayNum)) continue;
          insertLesson.run(
            teacherIdNum,
            subjectIdNum,
            groupId,
            name.trim(),
            dateStr,
            dayNum,
            time_start,
            time_end
          );
        }
      });
      tx();
    }
  } catch (err) {
    return renderGroupsPage(res, "Bunday guruh mavjud");
  }
  res.redirect("/admin/groups");
});

app.get("/admin/groups/edit/:id", requireAdmin, (req, res) => {
  const group = getGroupById(req.params.id);
  if (!group) return res.redirect("/admin/groups");
  res.render("admin-group-form", {
    mode: "edit",
    group,
    error: null
  });
});

app.post("/admin/groups/edit/:id", requireAdmin, (req, res) => {
  const {
    name,
    teacher_id,
    subject_id,
    start_date,
    end_date,
    time_start,
    time_end,
    weekdays,
    location_id
  } = req.body;

  if (!name) {
    return renderGroupsPage(res, "Guruh nomi kiritilishi shart");
  }

  try {
    const current = getGroupById(req.params.id);
    if (!current) return res.redirect("/admin/groups");
    const currentSummary = getGroupLessonSummary(current.id);

    const existing = db
      .prepare("SELECT id FROM groups WHERE name = ? AND id != ?")
      .get(name.trim(), req.params.id);
    if (existing) {
      return renderGroupsPage(res, "Bunday guruh mavjud");
    }

    const selectedDays = Array.isArray(weekdays)
      ? weekdays.map((v) => parseInt(v, 10)).filter(Boolean)
      : weekdays
        ? [parseInt(weekdays, 10)].filter(Boolean)
        : current.weekdays
          ? current.weekdays.split(",").map((v) => parseInt(v, 10)).filter(Boolean)
          : currentSummary.weekdays || [];
    const teacherIdNum = parseInt(teacher_id, 10) || current.teacher_id || currentSummary.teacher_id;
    const subjectIdNum = parseInt(subject_id, 10) || current.subject_id || currentSummary.subject_id;
    const dateStart = (start_date ? String(start_date).trim() : "") || current.start_date || currentSummary.start_date || "";
    const dateEnd = (end_date ? String(end_date).trim() : "") || current.end_date || currentSummary.end_date || "";
    const timeStartValue = (time_start || "").trim() || current.time_start || currentSummary.time_start || "";
    const timeEndValue = (time_end || "").trim() || current.time_end || currentSummary.time_end || "";

    if (!teacherIdNum || !subjectIdNum || !dateStart || !timeStartValue || !timeEndValue || selectedDays.length === 0) {
      return renderGroupsPage(res, "Fan, pedagog, kunlar va dars vaqti to'ldirilishi shart");
    }

    const locationIdNum = parseInt(location_id, 10);
    const weekdaysValue = selectedDays.join(",");
    db.prepare(
      "UPDATE groups SET name = ?, location_id = ?, teacher_id = ?, subject_id = ?, start_date = ?, end_date = ?, time_start = ?, time_end = ?, weekdays = ? WHERE id = ?"
    ).run(
      name.trim(),
      locationIdNum || null,
      teacherIdNum || null,
      subjectIdNum || null,
      dateStart || null,
      dateEnd || null,
      timeStartValue || null,
      timeEndValue || null,
      weekdaysValue,
      req.params.id
    );

    const scheduleChanged =
      teacherIdNum !== (current.teacher_id || currentSummary.teacher_id) ||
      subjectIdNum !== (current.subject_id || currentSummary.subject_id) ||
      dateStart !== (current.start_date || currentSummary.start_date || "") ||
      (dateEnd || "") !== (current.end_date || currentSummary.end_date || "") ||
      timeStartValue !== (current.time_start || currentSummary.time_start || "") ||
      timeEndValue !== (current.time_end || currentSummary.time_end || "") ||
      weekdaysValue !== (current.weekdays || (currentSummary.weekdays || []).join(","));

    if (scheduleChanged) {
      const start = new Date(dateStart);
      const end = dateEnd ? new Date(dateEnd) : new Date(dateStart);
      const deleteLessons = db.prepare(
        "DELETE FROM lessons WHERE group_id = ?"
      );
      const insertLesson = db.prepare(
        "INSERT INTO lessons (teacher_id, subject_id, group_id, title, lesson_date, day_of_week, time_start, time_end) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
      );
      const tx = db.transaction(() => {
        deleteLessons.run(req.params.id);
        for (let d = new Date(start); d <= end; d.setDate(d.getDate() + 1)) {
          const dateStr = d.toISOString().slice(0, 10);
          const dayNum = getDayNumber(dateStr);
          if (!selectedDays.includes(dayNum)) continue;
          insertLesson.run(
            teacherIdNum,
            subjectIdNum,
            req.params.id,
            name.trim(),
            dateStr,
            dayNum,
            timeStartValue,
            timeEndValue
          );
        }
      });
      tx();
    } else if (name && name.trim() !== current.name) {
      db.prepare("UPDATE lessons SET title = ? WHERE group_id = ?").run(
        name.trim(),
        req.params.id
      );
    }
  } catch (err) {
    return renderGroupsPage(res, "Bunday guruh mavjud");
  }
  res.redirect("/admin/groups");
});

app.post("/admin/groups/archive/:id", requireAdmin, (req, res) => {
  const groupId = req.params.id;
  const tx = db.transaction(() => {
    db.prepare("UPDATE groups SET archived_at = datetime('now') WHERE id = ?").run(groupId);
    db.prepare("DELETE FROM lessons WHERE group_id = ?").run(groupId);
    db.prepare("DELETE FROM group_students WHERE group_id = ?").run(groupId);
  });
  tx();
  res.redirect("/admin/groups");
});

app.post("/admin/groups/copy/:id", requireAdmin, (req, res) => {
  const group = getGroupById(req.params.id);
  if (!group) return res.status(404).json({ error: "Not found" });
  const name = `${group.name} (copy)`;
  const info = db
    .prepare(
      `INSERT INTO groups (name, location_id, teacher_id, subject_id, start_date, end_date, time_start, time_end, weekdays)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      name,
      group.location_id || null,
      group.teacher_id || null,
      group.subject_id || null,
      group.start_date || null,
      group.end_date || null,
      group.time_start || null,
      group.time_end || null,
      group.weekdays || null
    );
  res.json({ ok: true, id: info.lastInsertRowid });
});

app.post("/admin/groups/restore/:id", requireAdmin, (req, res) => {
  db.prepare("UPDATE groups SET archived_at = NULL WHERE id = ?").run(
    req.params.id
  );
  res.redirect("/admin/groups");
});

app.post("/admin/groups/hard-delete/:id", requireAdmin, (req, res) => {
  const lessonIds = db
    .prepare("SELECT id FROM lessons WHERE group_id = ?")
    .all(req.params.id)
    .map((row) => row.id);
  const tx = db.transaction(() => {
    if (lessonIds.length > 0) {
      const placeholders = lessonIds.map(() => "?").join(", ");
      db.prepare(`DELETE FROM lesson_students WHERE lesson_id IN (${placeholders})`).run(
        ...lessonIds
      );
      db.prepare(`DELETE FROM lesson_attendance WHERE lesson_id IN (${placeholders})`).run(
        ...lessonIds
      );
    }
    db.prepare("DELETE FROM lessons WHERE group_id = ?").run(req.params.id);
    db.prepare("DELETE FROM group_students WHERE group_id = ?").run(req.params.id);
    db.prepare("DELETE FROM groups WHERE id = ?").run(req.params.id);
  });
  tx();
  res.redirect("/admin/groups");
});

app.get("/admin/groups/assign/:id", requireAdmin, (req, res) => {
  const group = getGroupById(req.params.id);
  if (!group) return res.redirect("/admin/groups");
  const clients = getClientLeads();
  const selectedIds = getGroupLeadIds(req.params.id);
  res.render("admin-group-assign", {
    group,
    clients,
    selectedIds,
    error: null
  });
});

app.post("/admin/groups/assign/:id", requireAdmin, (req, res) => {
  const group = getGroupById(req.params.id);
  if (!group) return res.redirect("/admin/groups");

  const leadIdsRaw = req.body.client_ids;
  const selectedIds = Array.isArray(leadIdsRaw)
    ? leadIdsRaw.map((id) => parseInt(id, 10)).filter(Boolean)
    : leadIdsRaw
      ? [parseInt(leadIdsRaw, 10)].filter(Boolean)
      : [];

  const insert = db.prepare(
    "INSERT OR IGNORE INTO group_students (group_id, student_id) VALUES (?, ?)"
  );
  const clear = db.prepare("DELETE FROM group_students WHERE group_id = ?");
  const tx = db.transaction(() => {
    clear.run(group.id);
    selectedIds.forEach((leadId) => {
      const studentId = ensureStudentForLead(leadId);
      if (studentId) insert.run(group.id, studentId);
    });
  });
  tx();

  res.redirect("/admin/groups");
});

app.get("/admin/subjects", requireAdmin, (req, res) => {
  const subjects = getSubjects();
  res.render("admin-subjects", { subjects, error: null });
});

app.get("/admin/subjects/new", requireAdmin, (req, res) => {
  res.render("admin-subject-form", { mode: "new", subject: null, error: null });
});

app.post("/admin/subjects/new", requireAdmin, (req, res) => {
  const { name } = req.body;
  if (!name) {
    return res.render("admin-subject-form", {
      mode: "new",
      subject: null,
      error: "Fan nomi kiritilishi shart"
    });
  }
  try {
    db.prepare("INSERT INTO subjects (name) VALUES (?)").run(name.trim());
  } catch (err) {
    return res.render("admin-subject-form", {
      mode: "new",
      subject: { name },
      error: "Bunday fan mavjud"
    });
  }
  res.redirect("/admin/subjects");
});

app.get("/admin/subjects/edit/:id", requireAdmin, (req, res) => {
  const subject = db.prepare("SELECT * FROM subjects WHERE id = ?").get(req.params.id);
  if (!subject) return res.redirect("/admin/subjects");
  res.render("admin-subject-form", { mode: "edit", subject, error: null });
});

app.post("/admin/subjects/edit/:id", requireAdmin, (req, res) => {
  const { name } = req.body;
  if (!name) {
    return res.render("admin-subject-form", {
      mode: "edit",
      subject: { id: req.params.id, name },
      error: "Fan nomi kiritilishi shart"
    });
  }
  try {
    db.prepare("UPDATE subjects SET name = ? WHERE id = ?").run(
      name.trim(),
      req.params.id
    );
  } catch (err) {
    return res.render("admin-subject-form", {
      mode: "edit",
      subject: { id: req.params.id, name },
      error: "Bunday fan mavjud"
    });
  }
  res.redirect("/admin/subjects");
});

app.post("/admin/subjects/delete/:id", requireAdmin, (req, res) => {
  const hasTeachers = db
    .prepare("SELECT COUNT(*) as count FROM teacher_subjects WHERE subject_id = ?")
    .get(req.params.id).count;
  if (hasTeachers > 0) {
    const subjects = getSubjects();
    return res.render("admin-subjects", {
      subjects,
      error: "Bu fan bilan bog'langan ustozlar bor"
    });
  }
  db.prepare("DELETE FROM subjects WHERE id = ?").run(req.params.id);
  res.redirect("/admin/subjects");
});

function renderLocationsPage(res, error) {
  const locations = getLocations();
  const groups = groupLocations(locations);
  res.render("admin-locations", {
    groups,
    totalCount: locations.length,
    error: error || null
  });
}

app.get("/admin/settings", requireAdmin, requireSuperAdmin, (req, res) => {
  const admins = getAdminUsers().map((u) => ({
    ...u,
    permissions: getAdminPermissions(u.id)
  }));
  const bg = getSetting("background_image");
  const loginLogo = getSetting("login_logo");
  const siteLogo = getSetting("site_logo");
  const siteLogoSmall = getSetting("site_logo_small");
  const primaryColor = getSetting("primary_color");
  const siteLogoDark = getSetting("site_logo_dark");
  const siteLogoSmallDark = getSetting("site_logo_small_dark");
  const loginLogoDark = getSetting("login_logo_dark");
  const brandTopbar = getSetting("brand_topbar");
  const brandCards = getSetting("brand_cards");
  const useDarkLogo = getSetting("use_dark_logo");
  const formatDateTime = (value) => {
    if (!value) return { time: "-", date: "-" };
    const raw = String(value).replace(" ", "T");
    const dt = new Date(raw);
    if (Number.isNaN(dt.getTime())) return { time: "-", date: "-" };
    const time = dt.toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit" });
    const date = dt
      .toLocaleDateString("ru-RU", { day: "2-digit", month: "2-digit", year: "numeric" })
      .replace(/\//g, ".");
    return { time, date };
  };
  res.render("admin-settings-crm", {
    admins,
    adminSections: getAdminSections(),
    formatDateTime,
    error: null,
    design: {
      background_image: bg ? bg.value : "",
      login_logo: loginLogo ? loginLogo.value : "",
      site_logo: siteLogo ? siteLogo.value : "",
      site_logo_small: siteLogoSmall ? siteLogoSmall.value : "",
      primary_color: primaryColor ? primaryColor.value : "",
      site_logo_dark: siteLogoDark ? siteLogoDark.value : "",
      site_logo_small_dark: siteLogoSmallDark ? siteLogoSmallDark.value : "",
      login_logo_dark: loginLogoDark ? loginLogoDark.value : "",
      brand_topbar: brandTopbar ? brandTopbar.value : "",
      brand_cards: brandCards ? brandCards.value : "",
      use_dark_logo: useDarkLogo ? useDarkLogo.value : ""
    }
  });
});


app.post(
  "/admin/settings/design",
  requireAdmin,
  requireSuperAdmin,
  upload.fields([
    { name: "background_image", maxCount: 1 },
    { name: "login_logo", maxCount: 1 },
    { name: "site_logo", maxCount: 1 },
    { name: "site_logo_small", maxCount: 1 },
    { name: "login_logo_dark", maxCount: 1 },
    { name: "site_logo_dark", maxCount: 1 },
    { name: "site_logo_small_dark", maxCount: 1 }
  ]),
  (req, res) => {
    const bgFile = req.files && req.files.background_image ? req.files.background_image[0] : null;
    const logoFile = req.files && req.files.login_logo ? req.files.login_logo[0] : null;
    const siteLogoFile = req.files && req.files.site_logo ? req.files.site_logo[0] : null;
    const siteLogoSmallFile = req.files && req.files.site_logo_small ? req.files.site_logo_small[0] : null;
    const loginLogoDarkFile =
      req.files && req.files.login_logo_dark ? req.files.login_logo_dark[0] : null;
    const siteLogoDarkFile =
      req.files && req.files.site_logo_dark ? req.files.site_logo_dark[0] : null;
    const siteLogoSmallDarkFile =
      req.files && req.files.site_logo_small_dark ? req.files.site_logo_small_dark[0] : null;
    const removeBg = Object.prototype.hasOwnProperty.call(req.body, "remove_background");
    const removeLogo = Object.prototype.hasOwnProperty.call(req.body, "remove_logo");
    const removeSiteLogo = Object.prototype.hasOwnProperty.call(req.body, "remove_site_logo");
    const removeSiteLogoSmall = Object.prototype.hasOwnProperty.call(req.body, "remove_site_logo_small");
    const removeLoginLogoDark = Object.prototype.hasOwnProperty.call(req.body, "remove_login_logo_dark");
    const removeSiteLogoDark = Object.prototype.hasOwnProperty.call(req.body, "remove_site_logo_dark");
    const removeSiteLogoSmallDark = Object.prototype.hasOwnProperty.call(
      req.body,
      "remove_site_logo_small_dark"
    );
    const brandTopbarEnabled = Object.prototype.hasOwnProperty.call(req.body, "brand_topbar")
      ? "1"
      : "";
    const brandCardsEnabled = Object.prototype.hasOwnProperty.call(req.body, "brand_cards")
      ? "1"
      : "";
    const useDarkLogoEnabled = Object.prototype.hasOwnProperty.call(req.body, "use_dark_logo")
      ? "1"
      : "";
    const removePrimary = Object.prototype.hasOwnProperty.call(req.body, "remove_primary_color");
    const primaryColorRaw = req.body.primary_color
      ? String(req.body.primary_color).trim()
      : req.body.primary_color_pick
        ? String(req.body.primary_color_pick).trim()
        : "";

    if (removeBg) {
      setSetting("background_image", "");
    } else if (bgFile) {
      setSetting("background_image", `/uploads/${bgFile.filename}`);
    }

    if (removeLogo) {
      setSetting("login_logo", "");
    } else if (logoFile) {
      setSetting("login_logo", `/uploads/${logoFile.filename}`);
    }

    if (removeLoginLogoDark) {
      setSetting("login_logo_dark", "");
    } else if (loginLogoDarkFile) {
      setSetting("login_logo_dark", `/uploads/${loginLogoDarkFile.filename}`);
    }

    if (removeSiteLogo) {
      setSetting("site_logo", "");
    } else if (siteLogoFile) {
      setSetting("site_logo", `/uploads/${siteLogoFile.filename}`);
    }

    if (removeSiteLogoSmall) {
      setSetting("site_logo_small", "");
    } else if (siteLogoSmallFile) {
      setSetting("site_logo_small", `/uploads/${siteLogoSmallFile.filename}`);
    }

    if (removeSiteLogoDark) {
      setSetting("site_logo_dark", "");
    } else if (siteLogoDarkFile) {
      setSetting("site_logo_dark", `/uploads/${siteLogoDarkFile.filename}`);
    }

    if (removeSiteLogoSmallDark) {
      setSetting("site_logo_small_dark", "");
    } else if (siteLogoSmallDarkFile) {
      setSetting("site_logo_small_dark", `/uploads/${siteLogoSmallDarkFile.filename}`);
    }

    if (removePrimary) {
      setSetting("primary_color", "");
    } else if (primaryColorRaw) {
      setSetting("primary_color", primaryColorRaw);
    }

    setSetting("brand_topbar", brandTopbarEnabled);
    setSetting("brand_cards", brandCardsEnabled);
    setSetting("use_dark_logo", useDarkLogoEnabled);

    res.redirect("/admin/settings");
  }
);

app.get("/admin/settings/locations", requireAdmin, requireSuperAdmin, (req, res) => {
  renderLocationsPage(res, null);
});

app.post("/admin/settings/locations/new", requireAdmin, requireSuperAdmin, (req, res) => {
  const name = req.body.name ? String(req.body.name).trim() : "";
  if (!name) return renderLocationsPage(res, "Xona nomi kiritilishi shart");
  try {
    db.prepare("INSERT INTO locations (name) VALUES (?)").run(name);
  } catch (err) {
    return renderLocationsPage(res, "Bunday xona mavjud");
  }
  res.redirect("/admin/settings/locations");
});

app.post("/admin/settings/locations/edit/:id", requireAdmin, requireSuperAdmin, (req, res) => {
  const locationId = parseInt(req.params.id, 10);
  const name = req.body.name ? String(req.body.name).trim() : "";
  if (!locationId || !name) return renderLocationsPage(res, "Ma'lumot noto'g'ri");
  try {
    db.prepare("UPDATE locations SET name = ? WHERE id = ?").run(name, locationId);
  } catch (err) {
    return renderLocationsPage(res, "Bunday xona mavjud");
  }
  res.redirect("/admin/settings/locations");
});

app.post("/admin/settings/locations/toggle/:id", requireAdmin, requireSuperAdmin, (req, res) => {
  const locationId = parseInt(req.params.id, 10);
  if (!locationId) return res.redirect("/admin/settings/locations");
  const current = db.prepare("SELECT active FROM locations WHERE id = ?").get(locationId);
  if (!current) return res.redirect("/admin/settings/locations");
  const nextValue = current.active === 1 ? 0 : 1;
  db.prepare("UPDATE locations SET active = ? WHERE id = ?").run(nextValue, locationId);
  res.redirect("/admin/settings/locations");
});

app.post("/admin/settings/locations/delete/:id", requireAdmin, requireSuperAdmin, (req, res) => {
  const locationId = parseInt(req.params.id, 10);
  if (!locationId) return res.redirect("/admin/settings/locations");
  const groupCount = db
    .prepare("SELECT COUNT(*) as count FROM groups WHERE location_id = ?")
    .get(locationId).count;
  if (groupCount > 0) {
    return renderLocationsPage(res, "Bu xonaga bog'langan guruhlar bor");
  }
  db.prepare("DELETE FROM locations WHERE id = ?").run(locationId);
  res.redirect("/admin/settings/locations");
});

app.post("/admin/settings/admins/new", requireSuperAdmin, (req, res) => {
  const { username, password, role, email, phone, gender, ui_lang } = req.body;
  const cleanName = username ? String(username).trim() : "";
  const cleanEmail = email ? String(email).trim().toLowerCase() : "";
  if (!cleanName || !password || !cleanEmail) {
    return res.redirect("/admin/settings");
  }
  const existing = db.prepare("SELECT 1 FROM users WHERE username = ?").get(cleanName);
  if (existing) {
    return res.redirect("/admin/settings");
  }
  const emailExists = db.prepare("SELECT 1 FROM users WHERE email = ?").get(cleanEmail);
  if (emailExists) {
    return res.redirect("/admin/settings");
  }
  const finalRole = role === "super_admin" ? "super_admin" : "admin";
  const hash = bcrypt.hashSync(String(password), 10);
  const info = db
    .prepare(
      "INSERT INTO users (username, email, password_hash, role, active, phone, gender, ui_lang) VALUES (?, ?, ?, ?, 1, ?, ?, ?)"
    )
    .run(
      cleanName,
      cleanEmail,
      hash,
      finalRole,
      phone ? String(phone).trim() : null,
      gender ? String(gender).trim() : null,
      ui_lang ? String(ui_lang).trim() : null
    );
  if (finalRole === "admin") {
    const defaultSections = ["analytics", "lessons", "clients"];
    setAdminPermissions(info.lastInsertRowid, defaultSections);
  }
  res.redirect("/admin/settings");
});

app.post("/admin/settings/admins/update/:id", requireSuperAdmin, (req, res) => {
  const userId = parseInt(req.params.id, 10);
  if (!userId) return res.redirect("/admin/settings");
  const role = req.body.role === "super_admin" ? "super_admin" : "admin";
  db.prepare("UPDATE users SET role = ? WHERE id = ?").run(role, userId);
  if (role === "super_admin") {
    setAdminPermissions(userId, []);
  } else {
    const raw = req.body.sections;
    const sections = Array.isArray(raw) ? raw : raw ? [raw] : [];
    setAdminPermissions(userId, sections);
  }
  res.redirect("/admin/settings");
});

app.post("/admin/settings/admins/delete/:id", requireSuperAdmin, (req, res) => {
  const userId = parseInt(req.params.id, 10);
  if (!userId) return res.redirect("/admin/settings");
  if (req.session.user.id === userId) return res.redirect("/admin/settings");
  const tx = db.transaction(() => {
    db.prepare("DELETE FROM admin_permissions WHERE user_id = ?").run(userId);
    db.prepare("DELETE FROM teacher_subjects WHERE teacher_id = ?").run(userId);
    db.prepare("DELETE FROM users WHERE id = ?").run(userId);
  });
  tx();
  res.redirect("/admin/settings");
});

app.get("/admin/profile", requireAdmin, (req, res) => {
  const user = db.prepare("SELECT * FROM users WHERE id = ?").get(req.session.user.id);
  if (!user) return res.redirect("/admin/login");
  const error = req.query.error ? String(req.query.error) : null;
  const success = req.query.success ? "Saqlandi" : null;
  res.render("admin-profile", { user, error, success });
});

app.post("/admin/profile", requireAdmin, (req, res) => {
  const userId = req.session.user.id;
  const user = db.prepare("SELECT * FROM users WHERE id = ?").get(userId);
  if (!user) return res.redirect("/admin/login");
  const { username, email, phone, gender, birth_date, note, new_password, confirm_password, ui_lang } = req.body;
  if (!username) {
    return res.render("admin-profile", { user, error: "FIO kiritilishi shart", success: null });
  }
  const cleanName = String(username).trim();
  const cleanEmail = email ? String(email).trim().toLowerCase() : "";
  if (!cleanEmail) {
    return res.render("admin-profile", { user, error: "E-mail kiritilishi shart", success: null });
  }
  const exists = db
    .prepare("SELECT 1 FROM users WHERE username = ? AND id != ?")
    .get(cleanName, userId);
  if (exists) {
    return res.render("admin-profile", {
      user,
      error: "Bunday login allaqachon mavjud",
      success: null
    });
  }
  const emailExists = db
    .prepare("SELECT 1 FROM users WHERE email = ? AND id != ?")
    .get(cleanEmail, userId);
  if (emailExists) {
    return res.render("admin-profile", {
      user,
      error: "Bu e-mail allaqachon mavjud",
      success: null
    });
  }
  if (new_password || confirm_password) {
    if (new_password !== confirm_password) {
      return res.render("admin-profile", { user, error: "Parollar mos emas", success: null });
    }
    const hash = bcrypt.hashSync(String(new_password), 10);
    db.prepare("UPDATE users SET password_hash = ? WHERE id = ?").run(hash, userId);
  }
  db.prepare(
    "UPDATE users SET username = ?, email = ?, phone = ?, gender = ?, birth_date = ?, note = ?, ui_lang = ? WHERE id = ?"
  ).run(
    cleanName,
    cleanEmail,
    phone ? String(phone).trim() : null,
    gender || null,
    birth_date || null,
    note ? String(note).trim() : null,
    ui_lang ? String(ui_lang).trim() : null,
    userId
  );
  req.session.user.username = cleanName;
  req.session.user.email = cleanEmail;
  const updated = db.prepare("SELECT * FROM users WHERE id = ?").get(userId);
  res.render("admin-profile", { user: updated, error: null, success: "Saqlandi" });
});

app.post("/admin/profile/avatar", requireAdmin, upload.single("avatar"), (req, res) => {
  if (!req.file) {
    return res.redirect("/admin/profile?error=Rasm%20tanlanmadi");
  }
  if (!req.file.mimetype || !req.file.mimetype.startsWith("image/")) {
    try {
      fs.unlinkSync(req.file.path);
    } catch (err) {}
    return res.redirect("/admin/profile?error=Faqat%20rasm%20fayl%20yuklash%20mumkin");
  }
  const avatarUrl = `/uploads/${req.file.filename}`;
  db.prepare("UPDATE users SET avatar_url = ? WHERE id = ?").run(
    avatarUrl,
    req.session.user.id
  );
  req.session.user.avatar_url = avatarUrl;
  return res.redirect("/admin/profile?success=1");
});

app.post("/admin/profile/avatar/delete", requireAdmin, (req, res) => {
  const userId = req.session.user.id;
  const current = db.prepare("SELECT avatar_url FROM users WHERE id = ?").get(userId);
  if (current && current.avatar_url) {
    const filePath = path.join(__dirname, "public", current.avatar_url.replace(/^\/+/, ""));
    try {
      if (fs.existsSync(filePath)) {
        fs.unlinkSync(filePath);
      }
    } catch (err) {}
  }
  db.prepare("UPDATE users SET avatar_url = NULL WHERE id = ?").run(userId);
  req.session.user.avatar_url = null;
  return res.redirect("/admin/profile?success=1");
});

app.get("/admin/lessons", requireAdmin, (req, res) => {
  const dateStr =
    req.query.date && isValidDateString(req.query.date)
      ? req.query.date
      : formatDateKey(new Date());
  const view =
    req.query.view === "week" || req.query.view === "month" ? req.query.view : "day";
  const todayKey = formatDateKey(new Date());
  const baseDate = isValidDateString(dateStr)
    ? new Date(`${dateStr}T00:00:00`)
    : new Date();
  const displayDate = baseDate.toLocaleDateString("ru-RU", {
    day: "numeric",
    month: "long",
    year: "numeric"
  });
  const weekdayLabel = baseDate.toLocaleDateString("ru-RU", { weekday: "long" });
  const prevDate =
    view === "month"
      ? formatDateKey(new Date(baseDate.getFullYear(), baseDate.getMonth() - 1, 1))
      : view === "week"
        ? formatDateKey(addDays(getWeekStartDate(baseDate), -7))
        : formatDateKey(addDays(baseDate, -1));
  const nextDate =
    view === "month"
      ? formatDateKey(new Date(baseDate.getFullYear(), baseDate.getMonth() + 1, 1))
      : view === "week"
        ? formatDateKey(addDays(getWeekStartDate(baseDate), 7))
        : formatDateKey(addDays(baseDate, 1));

  const scheduleStartHour = 8;
  const scheduleEndHour = 20;
  const slotMinutes = 60;
  const timeSlots = [];
  const dayStartMinutes = scheduleStartHour * 60;
  const dayEndMinutes = (scheduleEndHour + 1) * 60;
  const minutesToTime = (minutes) => {
    const h = Math.floor(minutes / 60);
    const m = minutes % 60;
    return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}`;
  };
  for (let m = dayStartMinutes; m < dayEndMinutes; m += slotMinutes) {
    const start = minutesToTime(m);
    const end = minutesToTime(m + slotMinutes);
    timeSlots.push({ start, end, isHour: start.endsWith(":00") });
  }

  const timeToMinutes = (val) => {
    if (!val) return 0;
    const [h, m] = String(val).split(":").map((v) => parseInt(v, 10));
    return (Number.isFinite(h) ? h : 0) * 60 + (Number.isFinite(m) ? m : 0);
  };

  let roomColumns = [];
  let roomLessons = [];
  let weekDays = [];
  let weekRows = [];
  let monthCells = [];

  if (view === "day") {
    const locations = getLocations();
    roomColumns = locations.map((loc) => ({
      id: String(loc.id),
      name: loc.name
    }));
    roomColumns.push({ id: "none", name: "Bez auditorii" });

    const dayLessons = db
      .prepare(
        `SELECT l.*, g.name as group_name, s.name as subject, u.username as teacher,
                loc.id as location_id, loc.name as location_name
         FROM lessons l
         LEFT JOIN groups g ON g.id = l.group_id
         LEFT JOIN locations loc ON loc.id = g.location_id
         LEFT JOIN subjects s ON s.id = l.subject_id
         JOIN users u ON u.id = l.teacher_id
         WHERE l.lesson_date = ?
         ORDER BY l.time_start`
      )
      .all(dateStr);

    const roomIndexById = {};
    roomColumns.forEach((room, idx) => {
      roomIndexById[room.id] = idx;
    });

    dayLessons.forEach((lesson) => {
      const roomId = lesson.location_id ? String(lesson.location_id) : "none";
      if (!(roomId in roomIndexById)) {
        roomIndexById[roomId] = roomColumns.length;
        roomColumns.push({
          id: roomId,
          name: lesson.location_name || "Auditoriya"
        });
      }
      const startMinutes = timeToMinutes(lesson.time_start);
      const endMinutes = timeToMinutes(lesson.time_end);
      if (endMinutes <= dayStartMinutes || startMinutes >= dayEndMinutes) {
        return;
      }
      const rowStart = Math.max(
        1,
        Math.floor((startMinutes - dayStartMinutes) / slotMinutes) + 1
      );
      const rowEnd = Math.min(
        timeSlots.length + 1,
        Math.ceil((endMinutes - dayStartMinutes) / slotMinutes) + 1
      );
      const rowSpan = Math.max(1, rowEnd - rowStart);
      roomLessons.push({
        ...lesson,
        roomId,
        gridColumn: roomIndexById[roomId] + 2,
        gridRowStart: rowStart,
        gridRowSpan: rowSpan
      });
    });
  } else {
    const rangeStart =
      view === "week"
        ? getWeekStartDate(baseDate)
        : new Date(baseDate.getFullYear(), baseDate.getMonth(), 1);
    const rangeEnd =
      view === "week"
        ? addDays(rangeStart, 6)
        : new Date(baseDate.getFullYear(), baseDate.getMonth() + 1, 0);
    const rangeStartKey = formatDateKey(rangeStart);
    const rangeEndKey = formatDateKey(rangeEnd);

    const rangeLessons = db
      .prepare(
        `SELECT l.*, g.name as group_name, s.name as subject, u.username as teacher,
                loc.id as location_id, loc.name as location_name
         FROM lessons l
         LEFT JOIN groups g ON g.id = l.group_id
         LEFT JOIN locations loc ON loc.id = g.location_id
         LEFT JOIN subjects s ON s.id = l.subject_id
         JOIN users u ON u.id = l.teacher_id
         WHERE l.lesson_date >= ? AND l.lesson_date <= ?
         ORDER BY l.lesson_date, l.time_start`
      )
      .all(rangeStartKey, rangeEndKey);

    const lessonsByDate = {};
    rangeLessons.forEach((lesson) => {
      if (!lessonsByDate[lesson.lesson_date]) lessonsByDate[lesson.lesson_date] = [];
      lessonsByDate[lesson.lesson_date].push(lesson);
    });

    if (view === "week") {
      for (let i = 0; i < 7; i += 1) {
        const d = addDays(rangeStart, i);
        weekDays.push({
          date: formatDateKey(d),
          label: d.toLocaleDateString("ru-RU", { weekday: "short" }),
          day: d.getDate()
        });
      }
      weekRows = timeSlots.map((slot) => {
        const slotStart = timeToMinutes(slot.start);
        const slotEnd = timeToMinutes(slot.end);
        const cells = weekDays.map((day) => {
          const items = (lessonsByDate[day.date] || []).filter((l) => {
            const startMinutes = timeToMinutes(l.time_start);
            const endMinutes = timeToMinutes(l.time_end);
            return startMinutes < slotEnd && endMinutes > slotStart;
          });
          return { date: day.date, items };
        });
        return { slot, cells };
      });
    } else {
      const firstDay = new Date(baseDate.getFullYear(), baseDate.getMonth(), 1);
      const lastDay = new Date(baseDate.getFullYear(), baseDate.getMonth() + 1, 0);
      const startOffset = (firstDay.getDay() + 6) % 7;
      const totalCells = startOffset + lastDay.getDate();
      for (let i = 0; i < totalCells; i += 1) {
        if (i < startOffset) {
          monthCells.push({ isEmpty: true });
        } else {
          const dayNum = i - startOffset + 1;
          const date = new Date(baseDate.getFullYear(), baseDate.getMonth(), dayNum);
          const key = formatDateKey(date);
          monthCells.push({
            isEmpty: false,
            day: dayNum,
            date: key,
            items: lessonsByDate[key] || []
          });
        }
      }
    }
  }

  const rawSubjectId = parseInt(req.query.subject_id, 10);
  const rawGroupId = parseInt(req.query.group_id, 10);
  const subjectId = Number.isFinite(rawSubjectId) && rawSubjectId > 0 ? rawSubjectId : null;
  let groupId = Number.isFinite(rawGroupId) && rawGroupId > 0 ? rawGroupId : null;
  const subjects = getSubjects();
  const groupsFilter = subjectId ? getGroupsForSubject(subjectId) : [];
  if (groupId && groupsFilter.length > 0 && !groupsFilter.some((g) => g.id === groupId)) {
    groupId = null;
  }
  const lessons = groupId ? getAllLessonsFiltered({ subjectId, groupId }) : [];
  const groupsList = getGroupsDetailed();
  const groupsAll = getGroupsWithSubjects();
  const teachersList = getTeachers();
  const dayNames = ["", "Dushanba", "Seshanba", "Chorshanba", "Payshanba", "Juma", "Shanba", "Yakshanba"];
  res.render("admin-lessons", {
    lessons,
    dayNames,
    view,
    dateStr,
    todayKey,
    displayDate,
    weekdayLabel,
    prevDate,
    nextDate,
    roomColumns,
    timeSlots,
    roomLessons,
    weekDays,
    weekRows,
    monthCells,
    subjects,
    groups: groupsFilter,
    groupsAll,
    groupsList,
    teachersList,
    locations: getLocations(),
    selectedSubjectId: subjectId,
    selectedGroupId: groupId
  });
});

app.get("/admin/lessons/info/:id", requireAdmin, (req, res) => {
  const lessonId = parseInt(req.params.id, 10);
  if (!lessonId) return res.status(404).json({ ok: false });
  const lesson = db
    .prepare(
      `SELECT l.*, g.name as group_name, s.name as subject, u.username as teacher,
              loc.name as location_name
       FROM lessons l
       LEFT JOIN groups g ON g.id = l.group_id
       LEFT JOIN locations loc ON loc.id = g.location_id
       LEFT JOIN subjects s ON s.id = l.subject_id
       JOIN users u ON u.id = l.teacher_id
       WHERE l.id = ?`
    )
    .get(lessonId);
  if (!lesson) return res.status(404).json({ ok: false });

  const toMinutes = (val) => {
    if (!val) return 0;
    const [h, m] = String(val).split(":").map((v) => parseInt(v, 10));
    return (Number.isFinite(h) ? h : 0) * 60 + (Number.isFinite(m) ? m : 0);
  };
  const durationMinutes = Math.max(0, toMinutes(lesson.time_end) - toMinutes(lesson.time_start));

  const students = getStudentsForLesson(lessonId, lesson.group_id);
  const selectedIds = getLessonStudentIds(lessonId);

  res.json({
    ok: true,
    lesson: {
      ...lesson,
      duration_minutes: durationMinutes
    },
    students,
    selectedIds
  });
});
app.get("/admin/lessons/group/:id", requireAdmin, (req, res) => {
  const groupId = parseInt(req.params.id, 10);
  if (!groupId) return res.redirect("/admin/lessons");
  const view = req.query.view || "week";
  const dateStr = req.query.date || new Date().toISOString().slice(0, 10);
  const subjectId = req.query.subject_id ? parseInt(req.query.subject_id, 10) : null;
  const teacherId = req.query.teacher_id ? parseInt(req.query.teacher_id, 10) : null;
  const data = buildGroupCalendar(groupId, view, dateStr, subjectId, teacherId);
  if (!data) return res.redirect("/admin/lessons");
  const baseDate = isValidDateString(dateStr) ? new Date(dateStr) : new Date();
  const prevDate =
    view === "month"
      ? new Date(baseDate.getFullYear(), baseDate.getMonth() - 1, 1)
      : view === "day"
        ? addDays(baseDate, -1)
        : addDays(getWeekStartDate(baseDate), -7);
  const nextDate =
    view === "month"
      ? new Date(baseDate.getFullYear(), baseDate.getMonth() + 1, 1)
      : view === "day"
        ? addDays(baseDate, 1)
        : addDays(getWeekStartDate(baseDate), 7);

  res.render("admin-lessons-group", {
    ...data,
    view,
    dateStr,
    prevDate: formatDateKey(prevDate),
    nextDate: formatDateKey(nextDate),
    subjects: getSubjects(),
    teachers: getTeachers(),
    selectedSubjectId: subjectId,
    selectedTeacherId: teacherId,
    isAdmin: true,
    homeUrl: "/admin/lessons",
    homeLabel: "Darslar"
  });
});

app.get("/lessons/group/:id", requireAuth, (req, res) => {
  const groupId = parseInt(req.params.id, 10);
  if (!groupId) return res.redirect("/");
  const view = req.query.view || "week";
  const dateStr = req.query.date || new Date().toISOString().slice(0, 10);
  const data = buildGroupCalendar(groupId, view, dateStr, null, null);
  if (!data) return res.redirect("/");
  const baseDate = isValidDateString(dateStr) ? new Date(dateStr) : new Date();
  const prevDate =
    view === "month"
      ? new Date(baseDate.getFullYear(), baseDate.getMonth() - 1, 1)
      : view === "day"
        ? addDays(baseDate, -1)
        : addDays(getWeekStartDate(baseDate), -7);
  const nextDate =
    view === "month"
      ? new Date(baseDate.getFullYear(), baseDate.getMonth() + 1, 1)
      : view === "day"
        ? addDays(baseDate, 1)
        : addDays(getWeekStartDate(baseDate), 7);
  const role = req.session.user.role;
  const homeMap = {
    admin: "/admin/lessons",
    teacher: "/teacher",
    parent: "/parent",
    student: "/student"
  };
  res.render("admin-lessons-group", {
    ...data,
    view,
    dateStr,
    prevDate: formatDateKey(prevDate),
    nextDate: formatDateKey(nextDate),
    isAdmin: role === "admin",
    homeUrl: homeMap[role] || "/",
    homeLabel: "Bosh sahifa"
  });
});

app.get("/admin/lessons/new", requireAdmin, (req, res) => {
  res.render("admin-lesson-form", {
    mode: "new",
    lesson: null,
    groups: getGroupsWithSubjects(),
    subjects: getSubjects(),
    teachers: getTeachers(),
    error: null,
    selectedGroupId: null,
    selectedSubjectId: null
  });
});

app.post("/admin/lessons/new", requireAdmin, (req, res) => {
  const { title, group_id, subject_id, teacher_id, lesson_date, time_start, time_end, comment } = req.body;
  const isOnline = req.body.is_online ? 1 : 0;
  const groupIdNum = parseInt(group_id, 10);
  const subjectIdNum = parseInt(subject_id, 10);
  const teacherIdNum = parseInt(teacher_id, 10);
  const dateStr = lesson_date ? String(lesson_date).trim() : "";
  const dateOk = isValidDateString(dateStr);

  const groups = getGroupsWithSubjects();
  const subjects = getSubjects();
  const teachers = getTeachers();

  if (!title || !groupIdNum || !subjectIdNum || !teacherIdNum || !dateStr || !time_start || !time_end) {
    return res.render("admin-lesson-form", {
      mode: "new",
      lesson: req.body,
      groups,
      subjects,
      teachers,
      error: "Ma'lumotlarni to'liq kiriting",
      selectedGroupId: groupIdNum || null,
      selectedSubjectId: subjectIdNum || null
    });
  }
  if (!dateOk) {
    return res.render("admin-lesson-form", {
      mode: "new",
      lesson: req.body,
      groups,
      subjects,
      teachers,
      error: "Sana formati noto'g'ri",
      selectedGroupId: groupIdNum || null,
      selectedSubjectId: subjectIdNum || null
    });
  }
  const dayNum = getDayNumber(dateStr);

  db.prepare(
    "INSERT INTO lessons (teacher_id, subject_id, group_id, title, lesson_date, day_of_week, time_start, time_end, comment, is_online) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
  ).run(
    teacherIdNum,
    subjectIdNum,
    groupIdNum,
    title.trim(),
    dateStr,
    dayNum,
    time_start,
    time_end,
    comment ? String(comment).trim() : null,
    isOnline
  );

  res.redirect("/admin/lessons");
});

app.get("/admin/lessons/edit/:id", requireAdmin, (req, res) => {
  const lesson = db
    .prepare("SELECT * FROM lessons WHERE id = ?")
    .get(req.params.id);
  if (!lesson) return res.redirect("/admin/lessons");
  res.render("admin-lesson-form", {
    mode: "edit",
    lesson,
    groups: getGroupsWithSubjects(),
    subjects: getSubjects(),
    teachers: getTeachers(),
    error: null,
    selectedGroupId: lesson.group_id,
    selectedSubjectId: lesson.subject_id
  });
});

app.post("/admin/lessons/edit/:id", requireAdmin, (req, res) => {
  const { title, group_id, subject_id, teacher_id, lesson_date, time_start, time_end, comment } = req.body;
  const current = db.prepare("SELECT comment, is_online FROM lessons WHERE id = ?").get(req.params.id);
  if (!current) return res.redirect("/admin/lessons");
  const hasOnline = Object.prototype.hasOwnProperty.call(req.body, "is_online");
  const isOnline = hasOnline ? (req.body.is_online ? 1 : 0) : current.is_online || 0;
  const commentValue =
    typeof comment !== "undefined" ? (comment ? String(comment).trim() : null) : current.comment;
  const groupIdNum = parseInt(group_id, 10);
  const subjectIdNum = parseInt(subject_id, 10);
  const teacherIdNum = parseInt(teacher_id, 10);
  const dateStr = lesson_date ? String(lesson_date).trim() : "";
  const dateOk = isValidDateString(dateStr);

  const groups = getGroupsWithSubjects();
  const subjects = getSubjects();
  const teachers = getTeachers();

  if (!title || !groupIdNum || !subjectIdNum || !teacherIdNum || !dateStr || !time_start || !time_end) {
    return res.render("admin-lesson-form", {
      mode: "edit",
      lesson: { id: req.params.id, ...req.body },
      groups,
      subjects,
      teachers,
      error: "Ma'lumotlarni to'liq kiriting",
      selectedGroupId: groupIdNum || null,
      selectedSubjectId: subjectIdNum || null
    });
  }
  if (!dateOk) {
    return res.render("admin-lesson-form", {
      mode: "edit",
      lesson: { id: req.params.id, ...req.body },
      groups,
      subjects,
      teachers,
      error: "Sana formati noto'g'ri",
      selectedGroupId: groupIdNum || null,
      selectedSubjectId: subjectIdNum || null
    });
  }
  const dayNum = getDayNumber(dateStr);

  db.prepare(
    "UPDATE lessons SET teacher_id = ?, subject_id = ?, group_id = ?, title = ?, lesson_date = ?, day_of_week = ?, time_start = ?, time_end = ?, comment = ?, is_online = ? WHERE id = ?"
  ).run(
    teacherIdNum,
    subjectIdNum,
    groupIdNum,
    title.trim(),
    dateStr,
    dayNum,
    time_start,
    time_end,
    commentValue,
    isOnline,
    req.params.id
  );

  res.redirect("/admin/lessons");
});

app.post("/admin/lessons/delete/:id", requireAdmin, (req, res) => {
  const lessonId = parseInt(req.params.id, 10);
  if (!lessonId) return res.redirect("/admin/lessons");
  const tx = db.transaction(() => {
    db.prepare("DELETE FROM lesson_attendance WHERE lesson_id = ?").run(lessonId);
    db.prepare("DELETE FROM lesson_students WHERE lesson_id = ?").run(lessonId);
    db.prepare("DELETE FROM lessons WHERE id = ?").run(lessonId);
  });
  tx();
  res.redirect("/admin/lessons");
});

app.post("/admin/lessons/move", requireAdmin, (req, res) => {
  const lessonId = parseInt(req.body.lesson_id, 10);
  const dateStr = req.body.lesson_date ? String(req.body.lesson_date).trim() : "";
  const timeStart = req.body.time_start ? String(req.body.time_start).trim() : "";
  const timeEnd = req.body.time_end ? String(req.body.time_end).trim() : "";
  if (!lessonId || !isValidDateString(dateStr) || !timeStart || !timeEnd) {
    return res.status(400).json({ ok: false });
  }
  const dayNum = getDayNumber(dateStr);
  db.prepare(
    "UPDATE lessons SET lesson_date = ?, day_of_week = ?, time_start = ?, time_end = ? WHERE id = ?"
  ).run(dateStr, dayNum, timeStart, timeEnd, lessonId);
  return res.json({ ok: true });
});

app.get("/admin/lessons/assign/:id", requireAdmin, (req, res) => {
  const lessonId = parseInt(req.params.id, 10);
  const lesson = db
    .prepare(
      `SELECT l.*, s.name as subject, u.username as teacher, g.name as group_name
       FROM lessons l
       LEFT JOIN subjects s ON s.id = l.subject_id
       JOIN users u ON u.id = l.teacher_id
       LEFT JOIN groups g ON g.id = l.group_id
       WHERE l.id = ?`
    )
    .get(lessonId);
  if (!lesson) return res.redirect("/admin/lessons");
  const students = lesson.group_id
    ? getGroupStudents(lesson.group_id)
    : getAllStudents();
  const selectedIds = getLessonStudentIds(lessonId);
  res.render("admin-lesson-assign", {
    lesson,
    students,
    selectedIds,
    error: null
  });
});

app.post("/admin/lessons/assign/:id", requireAdmin, (req, res) => {
  const lessonId = parseInt(req.params.id, 10);
  const lesson = db
    .prepare("SELECT id, group_id FROM lessons WHERE id = ?")
    .get(lessonId);
  if (!lesson) return res.redirect("/admin/lessons");

  const studentIdsRaw = req.body.student_ids;
  const selectedIds = Array.isArray(studentIdsRaw)
    ? studentIdsRaw.map((id) => parseInt(id, 10)).filter(Boolean)
    : studentIdsRaw
      ? [parseInt(studentIdsRaw, 10)].filter(Boolean)
      : [];

  const allowedIds = lesson.group_id
    ? getGroupStudents(lesson.group_id).map((s) => s.id)
    : getAllStudents().map((s) => s.id);
  const filtered = selectedIds.filter((id) => allowedIds.includes(id));

  const insert = db.prepare(
    "INSERT OR IGNORE INTO lesson_students (lesson_id, student_id) VALUES (?, ?)"
  );
  const clear = db.prepare("DELETE FROM lesson_students WHERE lesson_id = ?");
  const tx = db.transaction(() => {
    clear.run(lessonId);
    filtered.forEach((id) => insert.run(lessonId, id));
  });
  tx();

  res.redirect("/admin/lessons");
});

app.get("/admin/presence", requireAdmin, (req, res) => {
  const date = req.query.date || new Date().toISOString().slice(0, 10);
  const students = getAllStudents();
  const values = getPresenceMap(date);
  res.render("admin-presence", { date, students, values, error: null });
});

app.post("/admin/presence", requireAdmin, (req, res) => {
  const date = req.query.date || new Date().toISOString().slice(0, 10);
  const students = getAllStudents();
  const values = {};

  const isValidTime = (val) => {
    if (!val) return true;
    return /^\d{2}:\d{2}$/.test(String(val).trim());
  };

  for (const st of students) {
    const timeIn = req.body[`time_in_${st.id}`] || "";
    const timeOut = req.body[`time_out_${st.id}`] || "";
    if (!isValidTime(timeIn) || !isValidTime(timeOut)) {
      values[st.id] = { time_in: timeIn, time_out: timeOut };
      continue;
    }
    values[st.id] = { time_in: timeIn, time_out: timeOut };
  }

  const hasInvalid = Object.values(values).some(
    (v) => !isValidTime(v.time_in) || !isValidTime(v.time_out)
  );
  if (hasInvalid) {
    return res.render("admin-presence", {
      date,
      students,
      values,
      error: "Vaqt formati noto'g'ri. Masalan: 08:30"
    });
  }

  const upsert = db.prepare(
    `INSERT INTO student_presence (student_id, presence_date, time_in, time_out, recorded_by)
     VALUES (?, ?, ?, ?, ?)
     ON CONFLICT(student_id, presence_date)
     DO UPDATE SET time_in = excluded.time_in, time_out = excluded.time_out, recorded_by = excluded.recorded_by`
  );
  const clear = db.prepare(
    "DELETE FROM student_presence WHERE student_id = ? AND presence_date = ?"
  );

  const tx = db.transaction(() => {
    students.forEach((st) => {
      const timeIn = (req.body[`time_in_${st.id}`] || "").trim();
      const timeOut = (req.body[`time_out_${st.id}`] || "").trim();
      if (!timeIn && !timeOut) {
        clear.run(st.id, date);
      } else {
        upsert.run(st.id, date, timeIn || null, timeOut || null, req.session.user.id);
      }
    });
  });
  tx();

  res.redirect(`/admin/presence?date=${date}`);
});

app.get("/admin/leads", requireAdmin, (req, res) => {
  const { stages, map } = getLeadsByStage();
  const archivedLeads = getArchivedLeads();
  const archivedMap = {};
  stages.forEach((s) => {
    archivedMap[s.key] = [];
  });
  archivedLeads.forEach((row) => {
    if (!archivedMap[row.stage]) archivedMap[row.stage] = [];
    archivedMap[row.stage].push(row);
  });
  res.render("admin-leads", { stages, map, archivedLeads, archivedMap });
});

app.post("/admin/leads/new", requireAdmin, (req, res) => {
  const { full_name, birth_date, gender, phone, source, subject, assigned_to, notes } = req.body;
  if (!full_name || !birth_date || !phone || !source || !notes) {
    return res.redirect("/admin/leads");
  }

  const age = (() => {
    if (!birth_date) return null;
    const [y, m, d] = String(birth_date).split("-").map((v) => parseInt(v, 10));
    if (!y || !m || !d) return null;
    const now = new Date();
    let a = now.getFullYear() - y;
    const hasBirthdayPassed =
      now.getMonth() + 1 > m || (now.getMonth() + 1 === m && now.getDate() >= d);
    if (!hasBirthdayPassed) a -= 1;
    return a;
  })();

  db.prepare(
    `INSERT INTO leads (full_name, age, phone, source, subject, stage, status, assigned_to, notes, trial_date, trial_time, is_client, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 0, datetime('now'))`
  ).run(
    full_name.trim(),
    age,
    phone.trim(),
    source.trim(),
    subject ? subject.trim() : null,
    "new",
    "Ko'rib chiqilmagan",
    assigned_to ? assigned_to.trim() : null,
    notes.trim()
  );

  res.redirect("/admin/leads");
});

app.post("/admin/leads/move", requireAdmin, (req, res) => {
  const { id, stage } = req.body || {};
  if (!id || !stage) return res.status(400).json({ ok: false });
  db.prepare(
    "UPDATE leads SET stage = ?, updated_at = datetime('now') WHERE id = ?"
  ).run(String(stage), parseInt(id, 10));
  res.json({ ok: true });
});

app.post("/admin/leads/convert", requireAdmin, (req, res) => {
  const { id } = req.body || {};
  if (!id) return res.status(400).json({ ok: false });
  db.prepare(
    "UPDATE leads SET is_client = 1, updated_at = datetime('now') WHERE id = ?"
  ).run(parseInt(id, 10));
  res.json({ ok: true });
});

app.post("/admin/leads/delete", requireAdmin, (req, res) => {
  const { id } = req.body || {};
  if (!id) return res.status(400).json({ ok: false });
  db.prepare(
    "UPDATE leads SET archived_at = datetime('now'), updated_at = datetime('now') WHERE id = ?"
  ).run(parseInt(id, 10));
  res.json({ ok: true });
});

app.post("/admin/leads/restore", requireAdmin, (req, res) => {
  const { id } = req.body || {};
  if (!id) return res.status(400).json({ ok: false });
  db.prepare(
    "UPDATE leads SET archived_at = NULL, updated_at = datetime('now') WHERE id = ?"
  ).run(parseInt(id, 10));
  res.json({ ok: true });
});

app.post("/admin/leads/hard-delete", requireAdmin, (req, res) => {
  const { id } = req.body || {};
  if (!id) return res.status(400).json({ ok: false });
  db.prepare("DELETE FROM leads WHERE id = ?").run(parseInt(id, 10));
  res.json({ ok: true });
});

app.get("/admin/clients", requireAdmin, (req, res) => {
  return renderClientsPage(res, null);
});

app.post("/admin/clients/new", requireAdmin, (req, res) => {
  const {
    full_name,
    birth_date,
    gender,
    contacts_json,
    customer_type,
    customer_name,
    passport_number,
    passport_date,
    passport_issued_by,
    source,
    assigned_to,
    notes
  } = req.body || {};
  if (!full_name || !birth_date || !customer_type || !assigned_to || !notes) {
    return renderClientsPage(res, "FIO, tug'ilgan sana, buyurtmachi turi, mas'ul pedagog va izoh majburiy");
  }
  let contactsJsonValue = null;
  let primaryPhone = null;
  let primaryNote = null;
  if (contacts_json) {
    try {
      const parsed = JSON.parse(contacts_json);
      if (Array.isArray(parsed)) {
        contactsJsonValue = JSON.stringify(parsed);
        if (parsed[0]) {
          primaryPhone = parsed[0].value || null;
          primaryNote = parsed[0].note || null;
        }
      }
    } catch (err) {}
  }
  const age = (() => {
    if (!birth_date) return null;
    const [y, m, d] = String(birth_date).split("-").map((v) => parseInt(v, 10));
    if (!y || !m || !d) return null;
    const now = new Date();
    let a = now.getFullYear() - y;
    const hasBirthdayPassed =
      now.getMonth() + 1 > m || (now.getMonth() + 1 === m && now.getDate() >= d);
    if (!hasBirthdayPassed) a -= 1;
    return a;
  })();
  db.prepare(
    `INSERT INTO leads (full_name, age, phone, source, stage, status, assigned_to, notes, is_client, updated_at, birth_date, gender, customer_type, customer_name, passport_number, passport_date, passport_issued_by, contacts_json, contact_note)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, datetime('now'), ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    full_name.trim(),
    age,
    primaryPhone ? primaryPhone.trim() : null,
    source ? source.trim() : null,
    "attended",
    "client",
    assigned_to ? assigned_to.trim() : null,
    notes ? notes.trim() : null,
    birth_date ? birth_date.trim() : null,
    gender ? gender.trim() : null,
    customer_type ? customer_type.trim() : null,
    customer_name ? customer_name.trim() : null,
    passport_number ? passport_number.trim() : null,
    passport_date ? passport_date.trim() : null,
    passport_issued_by ? passport_issued_by.trim() : null,
    contactsJsonValue,
    primaryNote
  );
  res.redirect("/admin/clients");
});

app.get("/admin/clients/details/:id", requireAdmin, (req, res) => {
  const client = db
    .prepare("SELECT * FROM leads WHERE id = ? AND is_client = 1")
    .get(req.params.id);
  if (!client) return res.status(404).json({ error: "Not found" });
  res.json({ client });
});

app.get("/admin/clients/credentials/:id", requireAdmin, (req, res) => {
  const leadId = parseInt(req.params.id, 10);
  if (!leadId) return res.redirect("/admin/clients");
  const lead = db.prepare("SELECT * FROM leads WHERE id = ? AND is_client = 1").get(leadId);
  if (!lead) return res.redirect("/admin/clients");
  const studentId = ensureStudentForLead(leadId);
  if (!studentId) return res.redirect("/admin/clients");
  const student = db
    .prepare("SELECT id, login_code, init_password FROM users WHERE id = ?")
    .get(studentId);
  res.render("admin-client-credentials", {
    lead,
    student,
    newPassword: null
  });
});

app.post("/admin/clients/reset/:id", requireAdmin, (req, res) => {
  const leadId = parseInt(req.params.id, 10);
  if (!leadId) return res.redirect("/admin/clients");
  const lead = db.prepare("SELECT * FROM leads WHERE id = ? AND is_client = 1").get(leadId);
  if (!lead) return res.redirect("/admin/clients");
  const studentId = ensureStudentForLead(leadId);
  if (!studentId) return res.redirect("/admin/clients");
  const newPwd = generatePassword();
  const hash = bcrypt.hashSync(newPwd, 10);
  db.prepare("UPDATE users SET password_hash = ?, init_password = ? WHERE id = ?").run(
    hash,
    newPwd,
    studentId
  );
  const student = db
    .prepare("SELECT id, login_code, init_password FROM users WHERE id = ?")
    .get(studentId);
  res.render("admin-client-credentials", {
    lead,
    student,
    newPassword: newPwd
  });
});

app.post("/admin/clients/edit/:id", requireAdmin, (req, res) => {
  const {
    full_name,
    birth_date,
    gender,
    contacts_json,
    customer_type,
    customer_name,
    passport_number,
    passport_date,
    passport_issued_by,
    source,
    assigned_to,
    notes
  } = req.body || {};
  if (!full_name || !birth_date || !customer_type || !assigned_to || !notes) {
    return renderClientsPage(res, "FIO, tug'ilgan sana, buyurtmachi turi, mas'ul pedagog va izoh majburiy");
  }
  let contactsJsonValue = null;
  let primaryPhone = null;
  let primaryNote = null;
  if (contacts_json) {
    try {
      const parsed = JSON.parse(contacts_json);
      if (Array.isArray(parsed)) {
        contactsJsonValue = JSON.stringify(parsed);
        if (parsed[0]) {
          primaryPhone = parsed[0].value || null;
          primaryNote = parsed[0].note || null;
        }
      }
    } catch (err) {}
  }
  const age = (() => {
    if (!birth_date) return null;
    const [y, m, d] = String(birth_date).split("-").map((v) => parseInt(v, 10));
    if (!y || !m || !d) return null;
    const now = new Date();
    let a = now.getFullYear() - y;
    const hasBirthdayPassed =
      now.getMonth() + 1 > m || (now.getMonth() + 1 === m && now.getDate() >= d);
    if (!hasBirthdayPassed) a -= 1;
    return a;
  })();
  db.prepare(
    `UPDATE leads
     SET full_name = ?, age = ?, phone = ?, source = ?, assigned_to = ?, notes = ?, updated_at = datetime('now'),
         birth_date = ?, gender = ?, customer_type = ?, customer_name = ?, passport_number = ?, passport_date = ?, passport_issued_by = ?, contacts_json = ?, contact_note = ?
     WHERE id = ? AND is_client = 1`
  ).run(
    full_name.trim(),
    age,
    primaryPhone ? primaryPhone.trim() : null,
    source ? source.trim() : null,
    assigned_to ? assigned_to.trim() : null,
    notes.trim(),
    birth_date ? birth_date.trim() : null,
    gender ? gender.trim() : null,
    customer_type ? customer_type.trim() : null,
    customer_name ? customer_name.trim() : null,
    passport_number ? passport_number.trim() : null,
    passport_date ? passport_date.trim() : null,
    passport_issued_by ? passport_issued_by.trim() : null,
    contactsJsonValue,
    primaryNote,
    parseInt(req.params.id, 10)
  );
  res.redirect("/admin/clients");
});

app.post("/admin/clients/archive", requireAdmin, (req, res) => {
  const { id } = req.body || {};
  if (!id) return res.status(400).json({ ok: false });
  db.prepare(
    "UPDATE leads SET archived_at = datetime('now'), updated_at = datetime('now') WHERE id = ? AND is_client = 1"
  ).run(parseInt(id, 10));
  res.json({ ok: true });
});

app.post("/admin/clients/restore", requireAdmin, (req, res) => {
  const { id } = req.body || {};
  if (!id) return res.status(400).json({ ok: false });
  db.prepare(
    "UPDATE leads SET archived_at = NULL, updated_at = datetime('now') WHERE id = ? AND is_client = 1"
  ).run(parseInt(id, 10));
  res.json({ ok: true });
});

app.post("/admin/clients/hard-delete", requireAdmin, (req, res) => {
  const { id } = req.body || {};
  if (!id) return res.status(400).json({ ok: false });
  db.prepare("DELETE FROM leads WHERE id = ? AND is_client = 1").run(parseInt(id, 10));
  res.json({ ok: true });
});

app.post("/admin/parents/new", requireAdmin, (req, res) => {
  const { full_name, phone, email } = req.body || {};
  const name = full_name ? String(full_name).trim() : "";
  const cleanEmail = email ? String(email).trim().toLowerCase() : "";
  const rawIds = req.body.student_ids;
  const studentIds = Array.isArray(rawIds)
    ? rawIds.map((v) => parseInt(v, 10)).filter(Boolean)
    : rawIds
      ? [parseInt(rawIds, 10)].filter(Boolean)
      : [];

  if (!name) {
    return renderClientsPage(res, "Ota-ona uchun FIO majburiy");
  }
  if (cleanEmail) {
    const emailExists = db.prepare("SELECT 1 FROM users WHERE email = ?").get(cleanEmail);
    if (emailExists) {
      return renderClientsPage(res, "Bu e-mail avval ishlatilgan");
    }
  }

  let loginCode = generateLoginCode();
  while (db.prepare("SELECT 1 FROM users WHERE login_code = ?").get(loginCode)) {
    loginCode = generateLoginCode();
  }
  const initPassword = generatePassword();
  const hash = bcrypt.hashSync(initPassword, 10);
  const info = db
    .prepare(
      "INSERT INTO users (username, full_name, login_code, init_password, email, password_hash, role, active, phone) VALUES (?, ?, ?, ?, ?, ?, 'parent', 1, ?)"
    )
    .run(
      loginCode,
      name,
      loginCode,
      initPassword,
      cleanEmail || null,
      hash,
      phone ? String(phone).trim() : null
    );

  const parentId = info.lastInsertRowid;
  const insert = db.prepare(
    "INSERT OR IGNORE INTO parent_students (parent_id, student_id) VALUES (?, ?)"
  );
  const tx = db.transaction(() => {
    studentIds.forEach((sid) => insert.run(parentId, sid));
  });
  tx();

  res.redirect("/admin/parents");
});

app.get("/admin/parents/details/:id", requireAdmin, (req, res) => {
  const parentId = parseInt(req.params.id, 10);
  if (!parentId) return res.status(404).json({ error: "Not found" });
  const parent = db
    .prepare(
      "SELECT id, username, email, phone, login_code, init_password FROM users WHERE id = ? AND role = 'parent'"
    )
    .get(parentId);
  if (!parent) return res.status(404).json({ error: "Not found" });
  const studentIds = getParentStudentIds(parentId);
  res.json({ parent, studentIds });
});

app.post("/admin/parents/edit/:id", requireAdmin, (req, res) => {
  const parentId = parseInt(req.params.id, 10);
  if (!parentId) return renderClientsPage(res, "Ma'lumot noto'g'ri");
  const { full_name, phone, email } = req.body || {};
  const name = full_name ? String(full_name).trim() : "";
  const cleanEmail = email ? String(email).trim().toLowerCase() : "";
  if (!name) return renderClientsPage(res, "Ota-ona uchun FIO majburiy");

  const current = db
    .prepare("SELECT id, email FROM users WHERE id = ? AND role = 'parent'")
    .get(parentId);
  if (!current) return renderClientsPage(res, "Ota-ona topilmadi");
  if (cleanEmail && cleanEmail !== current.email) {
    const emailExists = db.prepare("SELECT 1 FROM users WHERE email = ?").get(cleanEmail);
    if (emailExists) return renderClientsPage(res, "Bu e-mail avval ishlatilgan");
  }

  db.prepare("UPDATE users SET full_name = ?, email = ?, phone = ? WHERE id = ?").run(
    name,
    cleanEmail || null,
    phone ? String(phone).trim() : null,
    parentId
  );

  const rawIds = req.body.student_ids;
  const studentIds = Array.isArray(rawIds)
    ? rawIds.map((v) => parseInt(v, 10)).filter(Boolean)
    : rawIds
      ? [parseInt(rawIds, 10)].filter(Boolean)
      : [];

  const clear = db.prepare("DELETE FROM parent_students WHERE parent_id = ?");
  const insert = db.prepare(
    "INSERT OR IGNORE INTO parent_students (parent_id, student_id) VALUES (?, ?)"
  );
  const tx = db.transaction(() => {
    clear.run(parentId);
    studentIds.forEach((sid) => insert.run(parentId, sid));
  });
  tx();

  res.redirect("/admin/parents");
});

app.post("/admin/parents/delete/:id", requireAdmin, (req, res) => {
  const parentId = parseInt(req.params.id, 10);
  if (!parentId) return res.status(400).json({ ok: false });
  db.prepare("DELETE FROM parent_students WHERE parent_id = ?").run(parentId);
  db.prepare("DELETE FROM users WHERE id = ? AND role = 'parent'").run(parentId);
  res.json({ ok: true });
});

app.post("/admin/parents/reset/:id", requireAdmin, (req, res) => {
  const parentId = parseInt(req.params.id, 10);
  if (!parentId) return res.status(400).json({ ok: false });
  const parent = db
    .prepare("SELECT id FROM users WHERE id = ? AND role = 'parent'")
    .get(parentId);
  if (!parent) return res.status(404).json({ ok: false });
  const newPwd = generatePassword();
  const hash = bcrypt.hashSync(newPwd, 10);
  db.prepare("UPDATE users SET password_hash = ?, init_password = ? WHERE id = ?").run(
    hash,
    newPwd,
    parentId
  );
  res.json({ ok: true, password: newPwd });
});

app.get("/admin/parents", requireAdmin, (req, res) => {
  const parents = getParentsDetailed();
  const students = getActiveClientStudents();
  res.render("admin-parents", { parents, students, error: null });
});

app.get("/admin/stats", requireAdmin, (req, res) => {
  res.redirect("/admin/leads");
});

app.get("/comments", requireAuth, (req, res) => {
  res.render("comments");
});

app.listen(PORT, "0.0.0.0", () => {
  console.log('KIVO running on port ${PORT}');
});
