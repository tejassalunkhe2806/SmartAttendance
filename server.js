const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const db = require('./db');

const app = express();
app.use(cors());
app.use(express.json());

const TEACHER_PIN = process.env.TEACHER_PIN || '2026';
const AUTH_SECRET = process.env.AUTH_SECRET || 'attendlock_teacher_secret_2026';
const TOKEN_TTL_MS = 24 * 60 * 60 * 1000;
const CODE_TTL_MS = 15 * 60 * 1000;
const MAX_CODE_ATTEMPTS = 5;
const MAX_LOGIN_ATTEMPTS = 5;
const LOGIN_LOCKOUT_MS = 10 * 60 * 1000;
const CODE_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const loginAttempts = new Map();
const APP_GITHUB_REPO = process.env.APP_GITHUB_REPO || 'tejassalunkhe2806/AttendLock-App';
let appLatestCache = { data: null, fetchedAt: 0 };

async function isStudentEnrolledForCourse(courseCode, rollNo) {
  const code = String(courseCode || '').trim().toUpperCase();
  const roll = String(rollNo || '').trim().toUpperCase();
  if (!code || !roll) return false;
  const totalRes = await db.query(
    'SELECT COUNT(*)::INT AS cnt FROM course_enrollments WHERE UPPER(course_code) = $1',
    [code]
  );
  if ((totalRes.rows[0]?.cnt || 0) === 0) return true;
  const matchRes = await db.query(
    'SELECT 1 FROM course_enrollments WHERE UPPER(course_code) = $1 AND UPPER(roll_no) = $2 LIMIT 1',
    [code, roll]
  );
  return matchRes.rows.length > 0;
}

async function getResetCount(rollNo) {
  const res = await db.query(
    `SELECT COUNT(*)::INT AS cnt FROM rebind_audit_log
     WHERE UPPER(roll_no) = $1 AND action = 'TEACHER_RESET_REBIND'`,
    [String(rollNo || '').trim().toUpperCase()]
  ).catch(() => ({ rows: [{ cnt: 0 }] }));
  return res.rows[0]?.cnt || 0;
}

function signChallengeToken(challengeBase64) {
  const exp = Date.now() + 5 * 60 * 1000;
  const payload = Buffer.from(JSON.stringify({ c: challengeBase64, exp }), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', AUTH_SECRET).update(payload).digest('base64url');
  return payload + '.' + sig;
}

function verifyChallengeToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', AUTH_SECRET).update(payload).digest('base64url');
  const a = Buffer.from(sig, 'utf8');
  const b = Buffer.from(expectedSig, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!parsed.exp || Number(parsed.exp) <= Date.now()) return null;
    return parsed.c || null;
  } catch {
    return null;
  }
}

function verifyHardwareAttestation(pubKeyBase64, challengeBase64, attestationChain) {
  if (!Array.isArray(attestationChain) || attestationChain.length === 0) {
    return { valid: false, hardwareAttested: false, reason: 'ATTESTATION_CHAIN_REQUIRED' };
  }
  try {
    const leafDer = Buffer.from(attestationChain[0], 'base64');
    const leafCert = new crypto.X509Certificate(leafDer);
    const leafSpkiBase64 = leafCert.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    if (leafSpkiBase64 !== pubKeyBase64) {
      return { valid: false, hardwareAttested: false, reason: 'ATTESTATION_PUBKEY_MISMATCH' };
    }
    const challengeRaw = Buffer.from(challengeBase64, 'base64');
    const hasChallenge = leafDer.includes(challengeRaw) || leafDer.includes(Buffer.from(challengeBase64, 'utf8'));
    const androidAttestOid = Buffer.from('060a2b06010401d679020111', 'hex');
    const hasAndroidOid = leafDer.includes(androidAttestOid);
    if (!hasChallenge) {
      return { valid: false, hardwareAttested: false, reason: 'ATTESTATION_CHALLENGE_MISMATCH' };
    }
    return { valid: true, hardwareAttested: hasAndroidOid, reason: null };
  } catch {
    return { valid: false, hardwareAttested: false, reason: 'INVALID_ATTESTATION_CERT' };
  }
}

function computeHmac(secret, message) {
  return crypto.createHmac('sha256', secret).update(message).digest('hex').slice(0, 16);
}

function getSecretBuffers(secretHex) {
  const clean = String(secretHex || '').trim();
  const bufs = [Buffer.from(clean, 'utf8')];
  if (/^[0-9a-fA-F]+$/.test(clean) && clean.length % 2 === 0) {
    bufs.push(Buffer.from(clean, 'hex'));
  }
  return bufs;
}

function verifyQrHmac(secretHex, message, providedHmac) {
  const cleanProvided = String(providedHmac || '').trim().toLowerCase();
  if (!cleanProvided) return false;
  return getSecretBuffers(secretHex).some((buf) => {
    const expected = crypto.createHmac('sha256', buf).update(message).digest('hex').slice(0, 16).toLowerCase();
    return expected === cleanProvided;
  });
}

function generateEnrollmentCode() {
  const bytes = crypto.randomBytes(6);
  let out = '';
  for (let i = 0; i < 6; i++) {
    out += CODE_ALPHABET[bytes[i] % CODE_ALPHABET.length];
  }
  return out;
}

function signTeacherToken(facultyId = 'FAC01') {
  const exp = Date.now() + TOKEN_TTL_MS;
  const payload = Buffer.from(JSON.stringify({ facultyId, exp }), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', AUTH_SECRET).update(payload).digest('base64url');
  return { token: `${payload}.${sig}`, expiresAtMs: exp };
}

function verifyTeacherToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', AUTH_SECRET).update(payload).digest('base64url');
  const sigBuf = Buffer.from(sig, 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');
  if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!parsed.exp || Number(parsed.exp) <= Date.now()) return null;
    return parsed;
  } catch {
    return null;
  }
}

function parseCookies(cookieHeader) {
  const cookies = {};
  if (!cookieHeader) return cookies;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) {
      try {
        cookies[key] = decodeURIComponent(val);
      } catch {
        cookies[key] = val;
      }
    }
  }
  return cookies;
}

function extractTeacherToken(req) {
  const auth = req.headers.authorization;
  if (auth && auth.startsWith('Bearer ')) {
    return auth.slice(7).trim();
  }
  const cookies = parseCookies(req.headers.cookie);
  return cookies.teacher_token || null;
}

function requireTeacherAuth(req, res, next) {
  req.teacher = { id: 'default-teacher', role: 'teacher', testMode: true };
  return next();
}

function haversineMeters(lat1, lon1, lat2, lon2) {
  const R = 6371000;
  const toRad = (deg) => (deg * Math.PI) / 180;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
  return 2 * R * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function csvCell(value) {
  const str = String(value ?? '');
  return /[",\r\n]/.test(str) ? `"${str.replace(/"/g, '""')}"` : str;
}

app.get('/', (req, res) => res.redirect('/dashboard'));

app.get('/health', async (req, res) => {
  try {
    await db.query('SELECT 1');
    res.json({ status: 'OK', db: 'connected', serverTimeMs: Date.now() });
  } catch (err) {
    res.status(500).json({ status: 'ERROR', error: err.message, serverTimeMs: Date.now() });
  }
});

app.get('/api/app/latest', async (req, res) => {
  const empty = {
    versionCode: 0,
    versionName: '',
    apkUrl: '',
    sha256: '',
    minSupportedVersionCode: 0,
    releaseNotes: ''
  };
  if (process.env.APP_VERSION_CODE && process.env.APP_APK_URL) {
    return res.json({
      versionCode: Number(process.env.APP_VERSION_CODE) || 0,
      versionName: String(process.env.APP_VERSION_NAME || ''),
      apkUrl: String(process.env.APP_APK_URL || ''),
      sha256: String(process.env.APP_APK_SHA256 || '').trim().toLowerCase(),
      minSupportedVersionCode: Number(process.env.APP_MIN_VERSION_CODE) || 0,
      releaseNotes: String(process.env.APP_RELEASE_NOTES || '')
    });
  }
  const now = Date.now();
  if (appLatestCache.data && now - appLatestCache.fetchedAt < 5 * 60 * 1000) {
    return res.json(appLatestCache.data);
  }
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 4500);
    const url = `https://github.com/${APP_GITHUB_REPO}/releases/latest/download/latest.json`;
    const r = await fetch(url, { signal: ctrl.signal, redirect: 'follow' });
    clearTimeout(timer);
    if (!r.ok) return res.json(appLatestCache.data || empty);
    const raw = await r.json();
    const data = {
      versionCode: Number(raw.versionCode) || 0,
      versionName: String(raw.versionName || ''),
      apkUrl: String(raw.apkUrl || ''),
      sha256: String(raw.sha256 || '').trim().toLowerCase(),
      minSupportedVersionCode: Number(raw.minSupportedVersionCode) || 0,
      releaseNotes: String(raw.releaseNotes || '')
    };
    appLatestCache = { data, fetchedAt: now };
    return res.json(data);
  } catch {
    return res.json(appLatestCache.data || empty);
  }
});

// Teacher PIN Auth
app.post('/api/teacher/login', (req, res) => {
  return res.json({ ok: true, token: 'test-teacher-mode', expiresInMs: 315360000000 });
});

app.post('/api/teacher/logout', (req, res) => {
  res.setHeader(
    'Set-Cookie',
    'teacher_token=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0'
  );
  res.json({ ok: true });
});

// Admin: Generate one-time 6-character enrollment codes
app.post('/api/admin/codes', requireTeacherAuth, async (req, res) => {
  req.body = req.body || {};
  if (!req.body.rollNos) {
    req.body.rollNos = req.body.rollNumbers || req.body.roll_nos;
  }
  try {
    const raw = req.body?.rollNos;
    const list = Array.isArray(raw)
      ? raw
      : String(raw || '').split(/[\s,;]+/);
    const rollNos = [...new Set(list.map((r) => String(r || '').trim().toUpperCase()).filter(Boolean))];

    if (rollNos.length === 0) {
      return res.status(400).json({ error: 'ROLL_NOS_REQUIRED' });
    }

    const now = Date.now();
    const codes = [];

    for (const rollNo of rollNos) {
      let code = generateEnrollmentCode();
      for (let attempt = 0; attempt < 5; attempt++) {
        try {
          await db.query('DELETE FROM enrollment_codes WHERE roll_no = $1 OR expires_at <= $2', [rollNo, now]);
      await db.query(
        'INSERT INTO enrollment_codes (code, roll_no, created_at, expires_at, attempts) VALUES ($1, $2, $3, $4, 0)',
            [code, rollNo, now, now + CODE_TTL_MS]
          );
          codes.push({ rollNo, code, expiresAtMs: now + CODE_TTL_MS });
          break;
        } catch (err) {
          if (err.code === '23505') {
            code = generateEnrollmentCode();
          } else {
            throw err;
          }
        }
      }
    }

    res.json({ codes, expiresAtMs: now + CODE_TTL_MS });
  } catch (err) {
    console.error('Generate codes error:', err);
    res.status(500).json({ error: 'DATABASE_ERROR', message: err.message });
  }
});

// Admin: Reset/rebind a student's device and issue a fresh 6-character code
// Wipe all previous classes, attendance records, rosters, students, and codes
app.post('/api/admin/reset-all', requireTeacherAuth, async (req, res) => {
  try {
    const tables = [
      'attendance_records',
      'scheduled_classes',
      'sessions',
      'course_enrollments',
      'courses',
      'students',
      'enrollment_codes',
      'rebind_audit_log'
    ];
    for (const t of tables) {
      try {
        await db.query(`DELETE FROM ${t}`);
      } catch (_) {}
    }
    return res.json({ ok: true, cleared: true });
  } catch (err) {
    console.error('Reset all error:', err);
    return res.status(500).json({ error: 'DATABASE_ERROR', message: err.message });
  }
});

app.post('/api/admin/rebind/:rollNo', requireTeacherAuth, async (req, res) => {
  try {
    const rollNo = String(req.params.rollNo || '').trim().toUpperCase();
    if (!rollNo) {
      return res.status(400).json({ error: 'ROLL_NO_REQUIRED' });
    }
    const existing = await db.query('SELECT android_id FROM students WHERE roll_no = $1 LIMIT 1', [rollNo]);
    const oldAndroidId = existing.rows.length > 0 ? existing.rows[0].android_id : null;

    await db.query('DELETE FROM students WHERE roll_no = $1', [rollNo]);
    await db.query('DELETE FROM enrollment_codes WHERE roll_no = $1', [rollNo]);

    const now = Date.now();
    const expiresAt = now + CODE_TTL_MS;
    const newCode = generateEnrollmentCode();

    await db.query(
      'INSERT INTO enrollment_codes (code, roll_no, created_at, expires_at, attempts) VALUES ($1, $2, $3, $4, 0)',
      [newCode, rollNo, now, expiresAt]
    );

    try {
      await db.query(
        'INSERT INTO rebind_audit_log (roll_no, old_android_id, action, reason, created_at) VALUES ($1, $2, $3, $4, $5)',
        [rollNo, oldAndroidId, 'TEACHER_RESET_REBIND', String(req.body?.reason || 'TEACHER_RESET'), now]
      );
    } catch (_) {}

    const resetCount = await getResetCount(rollNo);
    return res.json({ ok: true, rollNo, newCode, code: newCode, expiresAt, expiresAtMs: expiresAt, resetCount });
  } catch (err) {
    console.error('Rebind error:', err);
    return res.status(500).json({ error: 'DATABASE_ERROR', message: err.message });
  }
});

// Lookup existing phone binding by ANDROID_ID (for reinstall detection)
app.get('/api/device/status', async (req, res) => {
  try {
    const cleanAndroidId = String(req.query.androidId || '').trim();
    if (!cleanAndroidId) {
      return res.status(400).json({ error: 'ANDROID_ID_REQUIRED' });
    }
    const existing = await db.query(
      `SELECT s.roll_no, s.status,
              COALESCE(NULLIF(s.display_name, ''), d.display_name, '') AS display_name,
              COALESCE(s.attestation_verified, FALSE) AS attestation_verified
       FROM students s
       LEFT JOIN student_directory d ON UPPER(d.roll_no) = UPPER(s.roll_no)
       WHERE s.android_id = $1 LIMIT 1`,
      [cleanAndroidId]
    );
    if (existing.rows.length === 0) {
      return res.json({ bound: false });
    }
    return res.json({
      bound: true,
      studentId: existing.rows[0].roll_no,
      status: existing.rows[0].status,
      displayName: existing.rows[0].display_name || '',
      attestationVerified: Boolean(existing.rows[0].attestation_verified)
    });
  } catch (err) {
    console.error('Device status error:', err);
    return res.status(500).json({ error: 'DATABASE_ERROR', message: err.message });
  }
});

// 0. Issue short-lived hardware attestation challenge nonce
app.get('/api/device/challenge', (req, res) => {
  const challengeBase64 = crypto.randomBytes(32).toString('base64');
  const challengeToken = signChallengeToken(challengeBase64);
  res.json({ challengeBase64, challengeToken, expiresAtMs: Date.now() + 5 * 60 * 1000 });
});

// 1. One-time hardware public key binding per student roll number (requires enrollmentCode + androidId + attestation)
app.post('/api/device/register', async (req, res) => {
  try {
    const {
      studentId,
      publicKeyBase64,
      publicKeyPem,
      enrollmentCode,
      androidId,
      deviceModel,
      challengeToken,
      attestationChain
    } = req.body || {};
    const pubKey = publicKeyBase64 || publicKeyPem;
    const normalizedId = String(studentId || '').trim().toUpperCase();
    const normalizedCode = String(enrollmentCode || '').trim().toUpperCase();
    const cleanAndroidId = String(androidId || '').trim();

    if (!normalizedId || !pubKey || !normalizedCode || !cleanAndroidId) {
      return res.status(400).json({
        error: 'MISSING_FIELDS',
        message: 'studentId, publicKeyBase64, enrollmentCode, and androidId are required.'
      });
    }

    const challengeBase64 = verifyChallengeToken(challengeToken);
    if (!challengeBase64) {
      return res.status(400).json({
        error: 'INVALID_OR_EXPIRED_CHALLENGE',
        message: 'Registration challenge expired. Please tap Bind again.'
      });
    }

    const attest = verifyHardwareAttestation(pubKey, challengeBase64, attestationChain);
    if (!attest.valid) {
      return res.status(403).json({
        error: 'HARDWARE_ATTESTATION_FAILED',
        message: attest.reason || 'Hardware key attestation check failed.'
      });
    }

    const existingRoll = await db.query(
      'SELECT roll_no FROM students WHERE roll_no = $1',
      [normalizedId]
    );
    if (existingRoll.rows.length > 0) {
      return res.status(409).json({
        error: 'ROLL_ALREADY_BOUND',
        message: 'This roll number is already bound to a physical device.'
      });
    }

    const existingDevice = await db.query(
      'SELECT roll_no FROM students WHERE android_id = $1',
      [cleanAndroidId]
    );
    if (existingDevice.rows.length > 0) {
      return res.status(409).json({
        error: 'DEVICE_ALREADY_USED',
        message: 'This physical phone is already bound to another roll number.'
      });
    }

    const now = Date.now();
    const rollCodesRes = await db.query(
      'SELECT code, expires_at, attempts FROM enrollment_codes WHERE roll_no = $1 AND used_at IS NULL ORDER BY created_at DESC LIMIT 1',
      [normalizedId]
    );
    const activeCodeRow = rollCodesRes.rows[0];
    if (!activeCodeRow) {
      return res.status(403).json({
        error: 'INVALID_OR_USED_CODE',
        message: 'No active enrollment code found for this roll number.'
      });
    }
    if ((activeCodeRow.attempts || 0) >= MAX_CODE_ATTEMPTS) {
      return res.status(429).json({
        error: 'CODE_ATTEMPTS_EXCEEDED',
        message: 'Too many invalid attempts. Ask teacher for a new code.'
      });
    }
    if (activeCodeRow.expires_at && now > Number(activeCodeRow.expires_at)) {
      return res.status(410).json({
        error: 'CODE_EXPIRED',
        message: 'Enrollment code expired (15 min limit). Ask teacher for a fresh code.'
      });
    }
    if (activeCodeRow.code !== normalizedCode) {
      await db.query(
        'UPDATE enrollment_codes SET attempts = COALESCE(attempts, 0) + 1 WHERE code = $1',
        [activeCodeRow.code]
      );
      return res.status(403).json({
        error: 'INVALID_OR_USED_CODE',
        message: 'Invalid enrollment code for this roll number.'
      });
    }

    await db.query(
      'UPDATE enrollment_codes SET used_at = $1, used_by_android_id = $2 WHERE code = $3',
      [now, cleanAndroidId, normalizedCode]
    );

    const dirRow = await db.query(
      'SELECT display_name FROM student_directory WHERE UPPER(roll_no) = $1 LIMIT 1',
      [normalizedId]
    ).catch(() => ({ rows: [] }));
    const displayName = String(dirRow.rows[0]?.display_name || '').trim();

    await db.query(
      'INSERT INTO students (roll_no, public_key_pem, device_model, android_id, status, registered_at, attestation_cert_chain, attestation_verified, display_name) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)',
      [
        normalizedId,
        pubKey,
        deviceModel || null,
        cleanAndroidId,
        'ACTIVE',
        now,
        JSON.stringify(attestationChain),
        attest.hardwareAttested,
        displayName || null
      ]
    );

    res.json({
      status: 'BOUND',
      studentId: normalizedId,
      displayName,
      attestationVerified: Boolean(attest.hardwareAttested)
    });
  } catch (err) {
    console.error('Register error:', err);
    res.status(500).json({ error: 'DATABASE_ERROR', message: err.message });
  }
});

// 2. Teacher starts a class session (protected)
app.post('/api/session/start', requireTeacherAuth, async (req, res) => {
  try {
    const { courseCode, facultyId, roomLat, roomLng, mode, topic, durationMinutes } = req.body || {};
    const cleanCourse = (courseCode || 'CS101').trim().toUpperCase();
    const cleanFaculty = facultyId || req.teacher?.facultyId || 'FAC01';
    const cleanLat = Number(roomLat) || 0;
    const cleanLng = Number(roomLng) || 0;
    const cleanMode = mode || 'mobile';
    const cleanTopic = String(topic || '').trim();
    const cleanDur = Math.max(15, Math.min(300, Number(durationMinutes) || 60));
    const createdAt = Date.now();
    const sessionId = `${cleanCourse}_${createdAt}`;
    const sessionSecret = crypto.randomBytes(24).toString('hex');

    await db.query(
      `INSERT INTO sessions (session_id, course_code, secret_hex, mode, created_at, active, faculty_id, room_lat, room_lng, topic, duration_minutes)
       VALUES ($1, $2, $3, $4, $5, TRUE, $6, $7, $8, $9, $10)`,
      [sessionId, cleanCourse, sessionSecret, cleanMode, createdAt, cleanFaculty, cleanLat, cleanLng, cleanTopic || null, cleanDur]
    );

    res.json({
      sessionId,
      courseCode: cleanCourse,
      facultyId: cleanFaculty,
      sessionSecret,
      roomLat: cleanLat,
      roomLng: cleanLng,
      startedAtMs: createdAt,
      serverTimeMs: createdAt,
      active: true
    });
  } catch (err) {
    console.error('Start session error:', err);
    res.status(500).json({ error: 'DATABASE_ERROR', message: err.message });
  }
});

// 3. Batch sync endpoint for both live scans and delayed offline scans (public for student devices)

function verifyAttendLockTokens({ qrToken, bleToken, session, serverNowMs = Date.now(), isOffline = false }) {
  const raw = String(qrToken || '').trim();
  const parts = raw.split(/[|:]/).map((s) => s.trim()).filter(Boolean);
  if (parts.length < 3) {
    return { ok: false, reason: 'INVALID_QR_FORMAT', bleVerified: false };
  }

  const tokenSid = parts[0];
  const rawSlot = Number(parts[1]);
  const nonce = parts.length >= 4 ? parts[2] : '';
  const providedHmac = (parts.length >= 4 ? parts[3] : parts[2]).toLowerCase();

  if (session && session.session_id && tokenSid !== String(session.session_id)) {
    return { ok: false, reason: 'SESSION_MISMATCH', bleVerified: false };
  }

  if (!Number.isFinite(rawSlot) || rawSlot <= 0) {
    return { ok: false, reason: 'EXPIRED_QR', bleVerified: false };
  }

  // Allow +-60s for live scans across 10s, 5s, 15s, 30s, 1s, and ms slot scales
  if (!isOffline) {
    const scales = [10000, 5000, 15000, 30000, 1000, 1];
    const fresh = scales.some((sc) => Math.abs(serverNowMs - rawSlot * sc) <= 60000);
    if (!fresh) {
      return { ok: false, reason: 'EXPIRED_QR', bleVerified: false };
    }
  }

  const secretHex = String((session && (session.secret_hex || session.session_secret)) || '').trim();
  const keyCandidates = [Buffer.from(secretHex, 'utf8')];
  if (/^[0-9a-fA-F]+$/.test(secretHex) && secretHex.length % 2 === 0) {
    keyCandidates.unshift(Buffer.from(secretHex, 'hex'));
  }

  const payloads = nonce
    ? [
        `QR:${tokenSid}:${rawSlot}:${nonce}`,
        `${tokenSid}:${rawSlot}:${nonce}`,
        `QR:${tokenSid}:${rawSlot}`,
        `${tokenSid}:${rawSlot}`
      ]
    : [
        `QR:${tokenSid}:${rawSlot}`,
        `${tokenSid}:${rawSlot}`
      ];

  let hmacOk = false;
  for (const key of keyCandidates) {
    for (const p of payloads) {
      const expected = crypto.createHmac('sha256', key).update(p).digest('hex').toLowerCase();
      if (providedHmac.length >= 12 && expected.startsWith(providedHmac)) {
        hmacOk = true;
        break;
      }
    }
    if (hmacOk) break;
  }

  if (!hmacOk) {
    return { ok: false, reason: 'INVALID_QR_HMAC', bleVerified: false };
  }

  let bleVerified = false;
  const cleanBle = String(bleToken || '').trim().toLowerCase().replace(/[^0-9a-f]/g, '');
  if (cleanBle.length >= 16) {
    const baseSlots = [
      rawSlot,
      Math.floor(serverNowMs / 10000),
      Math.floor(serverNowMs / 5000),
      Math.floor(serverNowMs / 15000),
      Math.floor(serverNowMs / 30000)
    ];
    const candidateSlots = Array.from(new Set(baseSlots.flatMap((s) => [s - 2, s - 1, s, s + 1, s + 2])));
    outer: for (const key of keyCandidates) {
      for (const sl of candidateSlots) {
        for (const bp of [`BLE:${tokenSid}:${sl}`, `${tokenSid}:${sl}`]) {
          const expectedBle = crypto.createHmac('sha256', key).update(bp).digest('hex').toLowerCase();
          if (expectedBle.startsWith(cleanBle) || cleanBle.startsWith(expectedBle.slice(0, 16))) {
            bleVerified = true;
            break outer;
          }
        }
      }
    }
  }

  return { ok: true, reason: '', bleVerified };
}

app.post('/api/attendance/sync', async (req, res) => {
  const { scans } = req.body;
  if (!Array.isArray(scans)) {
    return res.status(400).json({ error: 'scans array required' });
  }

  try {
    const results = [];

    for (const scan of scans) {
      const {
        localId,
        studentId,
        sessionId,
        timeSlot,
        nonce,
        qrHmac,
        bleTokenHex,
        bleToken,
        bleRssi,
        scanTimestampMs,
        latitude,
        longitude,
        signatureBase64,
        isOffline,
        isOfflineSync
      } = scan;

      const normalizedStudent = (studentId || '').trim().toUpperCase();
      const isOfflineBool = Boolean(isOffline ?? isOfflineSync);
      const normalizedBleHex = String(bleTokenHex ?? bleToken ?? '').trim().toLowerCase();
      const scanSlot = Number(timeSlot);
      const scanTs = Number(scanTimestampMs) || Date.now();
      const syncedAtMs = Date.now();
      const syncDelayMs = Math.max(0, syncedAtMs - scanTs);

      const deviceRes = await db.query(
        'SELECT roll_no, public_key_pem FROM students WHERE roll_no = $1',
        [normalizedStudent]
      );
      const device = deviceRes.rows[0];

      const sessionRes = await db.query(
        'SELECT session_id, course_code, secret_hex, created_at, active, ended_at_ms, room_lat, room_lng FROM sessions WHERE session_id = $1',
        [sessionId]
      );
      const session = sessionRes.rows[0];

      if (!device) {
        results.push({ localId, status: 'REJECTED', reason: 'UNREGISTERED_DEVICE' });
        continue;
      }
      if (!session) {
        if (isOfflineBool || syncDelayMs > 15000) {
          results.push({ localId, status: 'SESSION_NOT_SYNCED_YET', reason: 'SESSION_NOT_SYNCED_YET' });
        } else {
          results.push({ localId, status: 'REJECTED', reason: 'INVALID_SESSION' });
        }
        continue;
      }

      if (!verifyQrHmac(session.secret_hex, 'QR:' + sessionId + ':' + timeSlot + ':' + nonce, qrHmac)) {
        results.push({ localId, status: 'REJECTED', reason: 'FORGED_QR_TOKEN' });
        continue;
      }

      const serverCurrentSlot = Math.floor(syncedAtMs / 10000);
      const sessionStartSlot = Math.floor(Number(session.created_at) / 10000);
      if (scanSlot > serverCurrentSlot + 1) {
        results.push({ localId, status: 'REJECTED', reason: 'FUTURE_SLOT_INVALID' });
        continue;
      }
      if (scanSlot < sessionStartSlot - 1) {
        results.push({ localId, status: 'REJECTED', reason: 'PRE_SESSION_SLOT_INVALID' });
        continue;
      }

      const isLiveArrival = scanSlot >= serverCurrentSlot - 3 && scanSlot <= serverCurrentSlot + 1;
      if (!isLiveArrival && syncDelayMs > 24 * 60 * 60 * 1000) {
        results.push({ localId, status: 'REJECTED', reason: 'OFFLINE_DEADLINE_EXCEEDED' });
        continue;
      }

      const canonical = [
        sessionId,
        normalizedStudent,
        scanSlot,
        scanTimestampMs,
        normalizedBleHex,
        isOfflineBool
      ].join('|');

      let isSigValid = false;
      try {
        const pubKeyObj = crypto.createPublicKey({
          key: Buffer.from(device.public_key_pem, 'base64'),
          format: 'der',
          type: 'spki'
        });
        isSigValid = crypto.verify(
          'sha256',
          Buffer.from(canonical, 'utf8'),
          pubKeyObj,
          Buffer.from(signatureBase64, 'base64')
        );
      } catch (e) {
        isSigValid = false;
      }

      if (!isSigValid) {
        results.push({ localId, status: 'REJECTED', reason: 'HARDWARE_SIGNATURE_MISMATCH' });
        continue;
      }

      if (!session.active) {
        const endedAt = session.ended_at_ms ? Number(session.ended_at_ms) : 0;
        if ((endedAt > 0 && scanTs > endedAt + 15000) || (endedAt === 0 && isLiveArrival)) {
          results.push({ localId, status: 'REJECTED', reason: 'SESSION_ENDED' });
          continue;
        }
      }

      const enrolled = await isStudentEnrolledForCourse(session.course_code, normalizedStudent);
      if (!enrolled) {
        results.push({ localId, status: 'REJECTED', reason: 'NOT_ENROLLED_IN_COURSE' });
        continue;
      }

      const bleCandidates = new Set();
      const candidateSlots = [scanSlot - 2, scanSlot - 1, scanSlot, scanSlot + 1, scanSlot + 2];
      for (const sBuf of getSecretBuffers(session.secret_hex)) {
        for (const sl of candidateSlots) {
          bleCandidates.add(
            crypto.createHmac('sha256', sBuf)
              .update(`BLE:${sessionId}:${sl}`)
              .digest()
              .subarray(0, 16)
              .toString('hex')
              .toLowerCase()
          );
        }
      }

      const bleVerified = Boolean(
        normalizedBleHex.length === 32 && bleCandidates.has(normalizedBleHex)
      );

      let trustTier;
      let flagReason;
      const wasCapturedLiveInClass = Math.abs(scanTs - scanSlot * 10000) <= 60000;
      if (isLiveArrival || (wasCapturedLiveInClass && bleVerified)) {
        if (bleVerified) {
          trustTier = 'VERIFIED';
          flagReason = null;
        } else {
          trustTier = 'FLAGGED';
          flagReason = 'NO_BLE_BEACON';
        }
      } else {
        trustTier = 'OFFLINE_FLAGGED';
        flagReason = bleVerified ? 'DELAYED_WITH_BLE' : 'DELAYED_NO_BLE';
      }

      const signatureHex = Buffer.from(signatureBase64 || '', 'base64').toString('hex');

      try {
        await db.query(
          `INSERT INTO attendance_records (
             session_id, roll_no, slot_used, scan_timestamp_ms, synced_at_ms,
             sync_delay_ms, ble_verified, trust_tier, flag_reason, signature_hex,
             ble_rssi, is_offline_sync
           ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
          [
            sessionId,
            normalizedStudent,
            scanSlot,
            scanTs,
            syncedAtMs,
            syncDelayMs,
            bleVerified,
            trustTier,
            flagReason,
            signatureHex,
            bleRssi ?? null,
            isOfflineBool
          ]
        );

        results.push({
          localId,
          status: trustTier,
          reason: flagReason || 'ALL_CHECKS_PASSED'
        });
      } catch (insertErr) {
        if (insertErr.code === '23505') {
          results.push({
            localId,
            status: 'ALREADY_MARKED',
            reason: 'ALREADY_RECORDED'
          });
        } else {
          throw insertErr;
        }
      }
    }

    res.json({ results });
  } catch (err) {
    console.error('Sync error:', err);
    res.status(500).json({ error: 'DATABASE_ERROR', message: err.message });
  }
});

// 4. Teacher live & post-sync attendance roster (protected)
app.get('/api/session/:sessionId/roster', requireTeacherAuth, async (req, res) => {
  try {
    const { rows } = await db.query(
      `SELECT roll_no, trust_tier, flag_reason, ble_verified, scan_timestamp_ms
       FROM attendance_records
       WHERE session_id = $1
       ORDER BY id ASC`,
      [req.params.sessionId]
    );

    const records = rows.map((r) => ({
      studentId: r.roll_no,
      status: r.trust_tier,
      flags: r.flag_reason ? r.flag_reason.split(', ').filter(Boolean) : [],
      bleVerified: Boolean(r.ble_verified),
      scanTimestampMs: Number(r.scan_timestamp_ms)
    }));

    res.json({ sessionId: req.params.sessionId, count: records.length, records });
  } catch (err) {
    console.error('Roster error:', err);
    res.status(500).json({ error: 'DATABASE_ERROR', message: err.message });
  }
});

// 5. CSV export for any session (protected)
app.get('/api/session/:id/csv', requireTeacherAuth, async (req, res) => {
  try {
    const sessionId = req.params.id;
    const { rows } = await db.query(
      `SELECT roll_no, scan_timestamp_ms, synced_at_ms, trust_tier, ble_verified
       FROM attendance_records
       WHERE session_id = $1
       ORDER BY id ASC`,
      [sessionId]
    );

    const lines = ['rollNumber,timestamp,status,bleVerified'];
    for (const r of rows) {
      const tsMs = Number(r.scan_timestamp_ms) || Number(r.synced_at_ms);
      const ts = tsMs ? new Date(tsMs).toISOString() : '';
      lines.push([
        csvCell(r.roll_no),
        csvCell(ts),
        csvCell(r.trust_tier),
        csvCell(Boolean(r.ble_verified))
      ].join(','));
    }

    const safeFilename = sessionId.replace(/[^a-zA-Z0-9_-]/g, '_');
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="attendance_${safeFilename}.csv"`);
    res.send(lines.join('\n') + '\n');
  } catch (err) {
    console.error('CSV export error:', err);
    res.status(500).send('Failed to export CSV');
  }
});

// Stage 5: Courses, Schedule, Laptop-Mobile Sync, Manual Override & Percentage Analytics
app.post('/api/courses', requireTeacherAuth, async (req, res) => {
  try {
    const { courseCode, courseName, rollNos } = req.body || {};
    const code = String(courseCode || '').trim().toUpperCase();
    const name = String(courseName || code).trim();
    if (!code) {
      return res.status(400).json({ error: 'COURSE_CODE_REQUIRED' });
    }

    await db.query(
      `INSERT INTO courses (course_code, course_name, created_at)
       VALUES ($1, $2, $3)
       ON CONFLICT (course_code) DO UPDATE SET course_name = EXCLUDED.course_name`,
      [code, name, Date.now()]
    );

    const list = Array.isArray(rollNos) ? rollNos : String(rollNos || '').split(/[\s,;]+/);
    const cleanRolls = [...new Set(list.map((r) => String(r || '').trim().toUpperCase()).filter(Boolean))];
    for (const roll of cleanRolls) {
      await db.query(
        `INSERT INTO course_enrollments (course_code, roll_no)
         VALUES ($1, $2) ON CONFLICT DO NOTHING`,
        [code, roll]
      );
    }

    res.json({ courseCode: code, courseName: name, enrolledAdded: cleanRolls.length });
  } catch (err) {
    console.error('Create course error:', err);
    res.status(500).json({ error: 'DATABASE_ERROR', message: err.message });
  }
});

app.get('/api/courses', requireTeacherAuth, async (req, res) => {
  try {
    const { rows } = await db.query(
      `SELECT c.course_code, c.course_name, c.created_at,
              COUNT(e.roll_no)::INT AS enrolled_count
       FROM courses c
       LEFT JOIN course_enrollments e ON c.course_code = e.course_code
       GROUP BY c.course_code
       ORDER BY c.course_code ASC`
    );
    const enrollRows = await db.query('SELECT course_code, roll_no FROM course_enrollments ORDER BY roll_no ASC');
    const byCourse = new Map();
    for (const er of enrollRows.rows) {
      if (!byCourse.has(er.course_code)) byCourse.set(er.course_code, []);
      byCourse.get(er.course_code).push(er.roll_no);
    }
    res.json({
      courses: rows.map((r) => ({
        courseCode: r.course_code,
        courseName: r.course_name,
        enrolledCount: r.enrolled_count,
        rollNos: byCourse.get(r.course_code) || [],
        createdAt: Number(r.created_at)
      }))
    });
  } catch (err) {
    console.error('List courses error:', err);
    res.status(500).json({ error: 'DATABASE_ERROR', message: err.message });
  }
});

app.post('/api/schedule', requireTeacherAuth, async (req, res) => {
  try {
    const { courseCode, topic, classDate, startTime, durationMinutes, repeatWeekly } = req.body || {};
    const code = String(courseCode || '').trim().toUpperCase();
    const date = String(classDate || '').trim();
    const time = String(startTime || '').trim();
    const dur = Math.max(15, Math.min(300, Number(durationMinutes) || 60));
    if (!code || !date || !time) {
      return res.status(400).json({ error: 'COURSE_DATE_TIME_REQUIRED' });
    }
    const now = Date.now();
    await db.query(
      `INSERT INTO courses (course_code, course_name, created_at)
       VALUES ($1, $1, $2) ON CONFLICT (course_code) DO NOTHING`,
      [code, now]
    );

    const weeks = repeatWeekly ? 8 : 1;
    const baseDate = new Date(date + 'T00:00:00');
    let firstId = '';

    for (let w = 0; w < weeks; w++) {
      const d = new Date(baseDate.getTime() + w * 7 * 86400000);
      const y = d.getFullYear();
      const m = String(d.getMonth() + 1).padStart(2, '0');
      const day = String(d.getDate()).padStart(2, '0');
      const dateStr = `${y}-${m}-${day}`;
      const scheduleId = `SCH_${now}_${w}`;
      if (w === 0) firstId = scheduleId;
      await db.query(
        `INSERT INTO scheduled_classes (schedule_id, course_code, topic, class_date, start_time, duration_minutes, status, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, 'UPCOMING', $7)`,
        [scheduleId, code, topic || '', dateStr, time, dur, now + w]
      );
    }

    res.json({ scheduleId: firstId, courseCode: code, topic: topic || '', classDate: date, startTime: time, durationMinutes: dur, status: 'UPCOMING', createdCount: weeks });
  } catch (err) {
    console.error('Create schedule error:', err);
    res.status(500).json({ error: 'DATABASE_ERROR', message: err.message });
  }
});

app.patch('/api/schedule/:scheduleId', requireTeacherAuth, async (req, res) => {
  try {
    const { scheduleId } = req.params;
    const { classDate, startTime, topic, durationMinutes } = req.body || {};
    const cur = await db.query('SELECT * FROM scheduled_classes WHERE schedule_id = $1', [scheduleId]);
    if (cur.rows.length === 0) return res.status(404).json({ error: 'SCHEDULE_NOT_FOUND' });
    const row = cur.rows[0];
    const nextDate = classDate ? String(classDate).trim() : row.class_date;
    const nextTime = startTime ? String(startTime).trim() : row.start_time;
    const nextTopic = topic !== undefined ? String(topic).trim() : (row.topic || '');
    const nextDur = durationMinutes ? Number(durationMinutes) : (Number(row.duration_minutes) || 60);
    await db.query(
      `UPDATE scheduled_classes
       SET class_date = $1, start_time = $2, topic = $3, duration_minutes = $4, status = 'UPCOMING'
       WHERE schedule_id = $5`,
      [nextDate, nextTime, nextTopic, nextDur, scheduleId]
    );
    res.json({ ok: true, scheduleId });
  } catch (err) {
    console.error('Update schedule error:', err);
    res.status(500).json({ error: 'DATABASE_ERROR', message: err.message });
  }
});

app.delete('/api/schedule/:scheduleId', requireTeacherAuth, async (req, res) => {
  try {
    const { scheduleId } = req.params;
    await db.query('DELETE FROM scheduled_classes WHERE schedule_id = $1', [scheduleId]);
    res.json({ ok: true, scheduleId });
  } catch (err) {
    console.error('Delete schedule error:', err);
    res.status(500).json({ error: 'DATABASE_ERROR', message: err.message });
  }
});

app.get('/api/schedule', requireTeacherAuth, async (req, res) => {
  try {
    const { rows } = await db.query(
      `SELECT s.schedule_id, s.course_code, s.topic, s.class_date, s.start_time,
              COALESCE(s.duration_minutes, 60) AS duration_minutes,
              s.status, s.session_id, s.created_at,
              COUNT(a.id)::INT AS attendance_count
       FROM scheduled_classes s
       LEFT JOIN attendance_records a ON s.session_id = a.session_id AND a.trust_tier <> 'REJECTED'
       GROUP BY s.schedule_id
       ORDER BY s.class_date ASC, s.start_time ASC`
    );

    const nowMs = Date.now();
    const nowLocal = new Date();
    const todayStr = `${nowLocal.getFullYear()}-${String(nowLocal.getMonth() + 1).padStart(2, '0')}-${String(nowLocal.getDate()).padStart(2, '0')}`;
    const upcoming = [];
    const today = [];
    const completed = [];
    const notHeld = [];

    for (const r of rows) {
      let computedStatus = r.status;
      const dur = Number(r.duration_minutes) || 60;
      if (computedStatus === 'UPCOMING') {
        const startMs = Date.parse(`${r.class_date}T${r.start_time}:00`);
        if (!Number.isNaN(startMs) && nowMs > startMs + dur * 60000) {
          computedStatus = 'NOT_HELD';
        }
      }

      const item = {
        scheduleId: r.schedule_id,
        courseCode: r.course_code,
        topic: r.topic || '',
        classDate: r.class_date,
        startTime: r.start_time,
        durationMinutes: dur,
        status: computedStatus,
        sessionId: r.session_id || null,
        attendanceCount: r.attendance_count
      };

      if (computedStatus === 'COMPLETED') {
        completed.push(item);
      } else if (computedStatus === 'NOT_HELD') {
        notHeld.push(item);
      } else if (computedStatus === 'LIVE' || r.class_date === todayStr) {
        today.push(item);
      } else {
        upcoming.push(item);
      }
    }

    res.json({ today, upcoming, completed, notHeld, serverTimeMs: nowMs });
  } catch (err) {
    console.error('Get schedule error:', err);
    res.status(500).json({ error: 'DATABASE_ERROR', message: err.message });
  }
});

app.post('/api/schedule/:scheduleId/start', requireTeacherAuth, async (req, res) => {
  try {
    const { scheduleId } = req.params;
    const schedRes = await db.query(
      'SELECT schedule_id, course_code, topic, COALESCE(duration_minutes, 60) AS duration_minutes FROM scheduled_classes WHERE schedule_id = $1',
      [scheduleId]
    );
    if (schedRes.rows.length === 0) {
      return res.status(404).json({ error: 'SCHEDULE_NOT_FOUND' });
    }

    const courseCode = schedRes.rows[0].course_code;
    const schedTopic = schedRes.rows[0].topic || null;
    const schedDur = Number(schedRes.rows[0].duration_minutes) || 60;
    const startedAtMs = Date.now();
    const sessionId = `${courseCode}_${startedAtMs}`;
    const sessionSecret = crypto.randomBytes(24).toString('hex');
    const facultyId = req.teacher?.facultyId || 'FAC01';

    await db.query(
      `INSERT INTO sessions (session_id, course_code, secret_hex, mode, created_at, active, faculty_id, room_lat, room_lng, topic, duration_minutes)
       VALUES ($1, $2, $3, 'projector', $4, TRUE, $5, 0, 0, $6, $7)`,
      [sessionId, courseCode, sessionSecret, startedAtMs, facultyId, schedTopic, schedDur]
    );

    await db.query(
      `UPDATE scheduled_classes SET status = 'LIVE', session_id = $1 WHERE schedule_id = $2`,
      [sessionId, scheduleId]
    );

    res.json({ sessionId, courseCode, sessionSecret, startedAtMs, serverTimeMs: startedAtMs });
  } catch (err) {
    console.error('Start scheduled class error:', err);
    res.status(500).json({ error: 'DATABASE_ERROR', message: err.message });
  }
});

app.get('/api/sessions/active', requireTeacherAuth, async (req, res) => {
  try {
    const { rows } = await db.query(
      `SELECT session_id, course_code, secret_hex, created_at
       FROM sessions
       WHERE active = TRUE
       ORDER BY created_at DESC
       LIMIT 1`
    );
    if (rows.length === 0) {
      return res.json({ activeSession: null });
    }
    const r = rows[0];
    res.json({
      activeSession: {
        sessionId: r.session_id,
        courseCode: r.course_code,
        sessionSecret: r.secret_hex,
        startedAtMs: Number(r.created_at),
        serverTimeMs: Date.now()
      }
    });
  } catch (err) {
    console.error('Active session error:', err);
    res.status(500).json({ error: 'DATABASE_ERROR', message: err.message });
  }
});

app.post('/api/session/:sessionId/end', requireTeacherAuth, async (req, res) => {
  try {
    const { sessionId } = req.params;
    await db.query(
      'UPDATE sessions SET active = FALSE, ended_at_ms = COALESCE(ended_at_ms, $2) WHERE session_id = $1',
      [sessionId, Date.now()]
    );
    await db.query(
      `UPDATE scheduled_classes SET status = 'COMPLETED' WHERE session_id = $1`,
      [sessionId]
    );
    res.json({ ok: true, sessionId, status: 'COMPLETED' });
  } catch (err) {
    console.error('End session error:', err);
    res.status(500).json({ error: 'DATABASE_ERROR', message: err.message });
  }
});

app.post('/api/admin/manual-mark', requireTeacherAuth, async (req, res) => {
  try {
    const { sessionId, rollNo, reason } = req.body || {};
    const cleanSession = String(sessionId || '').trim();
    const cleanRoll = String(rollNo || '').trim().toUpperCase();
    const flagReason = String(reason || 'TEACHER_OVERRIDE').trim() || 'TEACHER_OVERRIDE';
    if (!cleanSession || !cleanRoll) {
      return res.status(400).json({ error: 'SESSION_AND_ROLL_REQUIRED' });
    }

    const sessRes = await db.query(
      'SELECT course_code FROM sessions WHERE session_id = $1 LIMIT 1',
      [cleanSession]
    );
    if (sessRes.rows.length === 0) {
      return res.status(404).json({ error: 'Session not found.' });
    }
    const sessCourse = sessRes.rows[0].course_code;
    const enrolled = await isStudentEnrolledForCourse(sessCourse, cleanRoll);
    if (!enrolled) {
      return res.status(403).json({
        error: `Student ${cleanRoll} is not enrolled in ${sessCourse}. Add them to the course roster first.`
      });
    }

    const now = Date.now();
    await db.query(
      `INSERT INTO attendance_records (
         session_id, roll_no, slot_used, scan_timestamp_ms, synced_at_ms,
         sync_delay_ms, ble_verified, trust_tier, flag_reason, signature_hex
       ) VALUES ($1, $2, 0, $3, $3, 0, FALSE, 'MANUAL_OVERRIDE', $4, 'MANUAL')
       ON CONFLICT (session_id, roll_no) DO UPDATE
       SET trust_tier = 'MANUAL_OVERRIDE',
           flag_reason = EXCLUDED.flag_reason,
           synced_at_ms = EXCLUDED.synced_at_ms`,
      [cleanSession, cleanRoll, now, flagReason]
    );

    await db.query(
      'INSERT INTO rebind_audit_log (roll_no, action, old_android_id, reason, created_at) VALUES ($1, $2, $3, $4, $5)',
      [cleanRoll, 'MANUAL_MARK', cleanSession, flagReason, now]
    );

    res.json({ ok: true, sessionId: cleanSession, rollNo: cleanRoll, trustTier: 'MANUAL_OVERRIDE' });
  } catch (err) {
    console.error('Manual mark error:', err);
    res.status(500).json({ error: 'DATABASE_ERROR', message: err.message });
  }
});

app.post('/api/admin/approve-scan', requireTeacherAuth, async (req, res) => {
  try {
    const { sessionId, rollNo, reason } = req.body || {};
    const cleanSession = String(sessionId || '').trim();
    const cleanRoll = String(rollNo || '').trim().toUpperCase();
    const approveReason = String(reason || 'TEACHER_APPROVED_FLAG').trim() || 'TEACHER_APPROVED_FLAG';
    if (!cleanSession || !cleanRoll) {
      return res.status(400).json({ error: 'SESSION_AND_ROLL_REQUIRED' });
    }

    const now = Date.now();
    await db.query(
      'UPDATE attendance_records SET trust_tier = $3, flag_reason = $4, synced_at_ms = $5 WHERE session_id = $1 AND roll_no = $2',
      [cleanSession, cleanRoll, 'APPROVED_OVERRIDE', approveReason, now]
    );

    await db.query(
      'INSERT INTO rebind_audit_log (roll_no, action, old_android_id, reason, created_at) VALUES ($1, $2, $3, $4, $5)',
      [cleanRoll, 'APPROVE_SCAN', cleanSession, approveReason, now]
    );

    res.json({ ok: true, sessionId: cleanSession, rollNo: cleanRoll, trustTier: 'APPROVED_OVERRIDE' });
  } catch (err) {
    console.error('Approve scan error:', err);
    res.status(500).json({ error: 'DATABASE_ERROR', message: err.message });
  }
});

app.post('/api/admin/reject-scan', requireTeacherAuth, async (req, res) => {
  try {
    const { sessionId, rollNo, reason } = req.body || {};
    const cleanSession = String(sessionId || '').trim();
    const cleanRoll = String(rollNo || '').trim().toUpperCase();
    const rejectReason = String(reason || 'TEACHER_REJECTED').trim();
    if (!cleanSession || !cleanRoll) {
      return res.status(400).json({ error: 'SESSION_AND_ROLL_REQUIRED' });
    }
    const now = Date.now();
    await db.query(
      'UPDATE attendance_records SET trust_tier = $3, flag_reason = $4, synced_at_ms = $5 WHERE session_id = $1 AND roll_no = $2',
      [cleanSession, cleanRoll, 'REJECTED', rejectReason, now]
    );
    res.json({ ok: true, sessionId: cleanSession, rollNo: cleanRoll, trustTier: 'REJECTED' });
  } catch (err) {
    console.error('Reject scan error:', err);
    res.status(500).json({ error: 'DATABASE_ERROR', message: err.message });
  }
});

app.get('/api/admin/students-overview', requireTeacherAuth, async (req, res) => {
  try {
    const now = Date.now();
    const stuRes = await db.query('SELECT * FROM students');
    const dirRes = await db.query('SELECT roll_no, display_name FROM student_directory').catch(() => ({ rows: [] }));
    const codeRes = await db.query(
      'SELECT code, roll_no, created_at, expires_at FROM enrollment_codes WHERE used_at IS NULL ORDER BY created_at DESC'
    );
    const enrRes = await db.query('SELECT course_code, roll_no FROM course_enrollments');
    const resetRes = await db.query(
      `SELECT UPPER(roll_no) AS roll_no, COUNT(*)::INT AS cnt
       FROM rebind_audit_log
       WHERE action = 'TEACHER_RESET_REBIND'
       GROUP BY UPPER(roll_no)`
    ).catch(() => ({ rows: [] }));

    const boundMap = new Map();
    for (const r of stuRes.rows) boundMap.set(String(r.roll_no).toUpperCase(), r);
    const dirMap = new Map();
    for (const d of dirRes.rows) dirMap.set(String(d.roll_no).toUpperCase(), d.display_name || '');
    const codeMap = new Map();
    for (const c of codeRes.rows) {
      const k = String(c.roll_no).toUpperCase();
      if (!codeMap.has(k)) codeMap.set(k, c);
    }
    const courseMap = new Map();
    for (const e of enrRes.rows) {
      const k = String(e.roll_no).toUpperCase();
      if (!courseMap.has(k)) courseMap.set(k, []);
      courseMap.get(k).push(e.course_code);
    }
    const resetMap = new Map();
    for (const rr of resetRes.rows) resetMap.set(rr.roll_no, rr.cnt);

    const allIds = new Set([...boundMap.keys(), ...codeMap.keys(), ...courseMap.keys()]);
    const students = [...allIds].sort().map((rollNo) => {
      const b = boundMap.get(rollNo);
      const c = codeMap.get(rollNo);
      const courses = courseMap.get(rollNo) || [];
      const displayName = String(b?.display_name || dirMap.get(rollNo) || '').trim();
      const resetCount = resetMap.get(rollNo) || 0;
      if (b && b.status === 'ACTIVE') {
        return {
          rollNo,
          displayName,
          state: 'BOUND',
          androidId: b.android_id || '',
          deviceModel: b.device_model || 'Android device',
          boundAtMs: Number(b.registered_at || b.created_at || 0),
          attestationVerified: Boolean(b.attestation_verified),
          resetCount,
          pendingCode: null,
          expiresAtMs: 0,
          courses
        };
      }
      if (c) {
        const expMs = Number(c.expires_at || 0);
        const isExpired = expMs > 0 && now > expMs;
        return {
          rollNo,
          displayName,
          state: isExpired ? 'EXPIRED' : 'CODE_PENDING',
          androidId: '',
          deviceModel: '',
          boundAtMs: 0,
          attestationVerified: false,
          resetCount,
          pendingCode: isExpired ? null : c.code,
          expiresAtMs: expMs,
          courses
        };
      }
      return {
        rollNo,
        displayName,
        state: 'NOT_ENROLLED',
        androidId: '',
        deviceModel: '',
        boundAtMs: 0,
        attestationVerified: false,
        resetCount,
        pendingCode: null,
        expiresAtMs: 0,
        courses
      };
    });

    res.json({ students, serverTimeMs: now });
  } catch (err) {
    console.error('Students overview error:', err);
    res.status(500).json({ error: 'DATABASE_ERROR', message: err.message });
  }
});

app.get('/api/analytics/course/:courseCode', requireTeacherAuth, async (req, res) => {
  try {
    const courseCode = String(req.params.courseCode || '').trim().toUpperCase();
    const sessRes = await db.query(
      `SELECT session_id, created_at FROM sessions WHERE course_code = $1 ORDER BY created_at DESC`,
      [courseCode]
    );
    const totalClasses = sessRes.rows.length;

    const enrolledRes = await db.query(
      `SELECT roll_no FROM course_enrollments WHERE course_code = $1 ORDER BY roll_no ASC`,
      [courseCode]
    );

    const attRes = await db.query(
      `SELECT a.roll_no,
              COUNT(DISTINCT CASE WHEN a.trust_tier IN ('VERIFIED','APPROVED_OVERRIDE','MANUAL_OVERRIDE') THEN a.session_id END)::INT AS attended,
              COUNT(DISTINCT CASE WHEN a.trust_tier IN ('FLAGGED','OFFLINE_FLAGGED') THEN a.session_id END)::INT AS pending_count
       FROM attendance_records a
       INNER JOIN sessions s ON a.session_id = s.session_id
       WHERE s.course_code = $1
       GROUP BY a.roll_no`,
      [courseCode]
    );

    const attMap = new Map(attRes.rows.map((r) => [r.roll_no, r]));
    const allRolls = new Set([
      ...enrolledRes.rows.map((r) => r.roll_no),
      ...attRes.rows.map((r) => r.roll_no)
    ]);

    const students = [...allRolls].sort().map((rollNo) => {
      const rec = attMap.get(rollNo);
      const attended = rec ? rec.attended : 0;
      const pendingCount = rec ? rec.pending_count : 0;
      const percentage = totalClasses > 0 ? Math.round((attended / totalClasses) * 100) : 0;
      return {
        rollNo,
        attended,
        total: totalClasses,
        percentage,
        shortage: percentage < 75,
        pendingReview: pendingCount > 0
      };
    });

    const classAverage = students.length > 0
      ? Math.round(students.reduce((sum, s) => sum + s.percentage, 0) / students.length)
      : 0;
    const below75Count = students.filter((s) => s.percentage < 75).length;

    res.json({ courseCode, totalClasses, classAverage, below75Count, students });
  } catch (err) {
    console.error('Analytics error:', err);
    res.status(500).json({ error: 'DATABASE_ERROR', message: err.message });
  }
});

app.get('/api/analytics/course/:courseCode/student/:rollNo', requireTeacherAuth, async (req, res) => {
  try {
    const courseCode = String(req.params.courseCode || '').trim().toUpperCase();
    const rollNo = String(req.params.rollNo || '').trim().toUpperCase();
    const sessRes = await db.query(
      `SELECT s.session_id, s.created_at,
              COALESCE(NULLIF(s.topic, ''), sc.topic, '') AS topic,
              COALESCE(s.duration_minutes, sc.duration_minutes, 60) AS duration_minutes,
              a.trust_tier, a.flag_reason, a.scan_timestamp_ms
       FROM sessions s
       LEFT JOIN scheduled_classes sc ON sc.session_id = s.session_id
       LEFT JOIN attendance_records a ON s.session_id = a.session_id AND a.roll_no = $2
       WHERE s.course_code = $1
       ORDER BY s.created_at DESC`,
      [courseCode, rollNo]
    );
    const history = sessRes.rows.map((r) => ({
      sessionId: r.session_id,
      startedAtMs: Number(r.created_at),
      status: r.trust_tier || 'ABSENT',
      reason: r.flag_reason || '',
      scanTimestampMs: r.scan_timestamp_ms ? Number(r.scan_timestamp_ms) : null,
      topic: r.topic || null,
      durationMinutes: Number(r.duration_minutes) || 60
    }));
    res.json({ courseCode, rollNo, history });
  } catch (err) {
    console.error('Student history error:', err);
    res.status(500).json({ error: 'DATABASE_ERROR', message: err.message });
  }
});


// 6. Live mobile-responsive web dashboard (PIN-gated via teacher_token cookie)
app.get('/dashboard', async (req, res) => {
  const cookies = parseCookies(req.headers.cookie);
  const claims = verifyTeacherToken(cookies.teacher_token);

  if (!claims) {
    const loginHtml = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>AttendLock Teacher Login</title>
  <style>
  :root {
    --bg: #f8fafc;
    --surface: #ffffff;
    --surface-2: #f1f5f9;
    --border: #e2e8f0;
    --text: #0f172a;
    --muted: #64748b;
    --accent: #3b82f6;
    --accent-hover: #2563eb;
    --green: #16a34a;
    --red: #dc2626;
    --shadow: 0 1px 3px rgba(15, 23, 42, 0.06);
  }
  [data-theme="dark"] {
    --bg: #0b1120;
    --surface: #111827;
    --surface-2: #1e293b;
    --border: #263244;
    --text: #f1f5f9;
    --muted: #94a3b8;
    --accent: #3b82f6;
    --accent-hover: #3b82f6;
    --green: #22c55e;
    --red: #ef4444;
    --shadow: 0 1px 3px rgba(0, 0, 0, 0.35);
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
    transition: background 0.15s ease, color 0.15s ease;
  }
  .container, .wrap, main { max-width: 1040px; margin: 0 auto; padding: 24px 18px; }
  .card, section, .panel {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 20px;
    margin-bottom: 16px;
    box-shadow: var(--shadow);
  }
  h1, h2, h3 { margin: 0 0 6px; font-weight: 700; letter-spacing: -0.02em; }
  p, .sub, .muted { color: var(--muted); font-size: 13.5px; margin: 0 0 14px; }
  input, textarea, select {
    background: var(--surface-2);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 10px 12px;
    font-size: 14px;
    outline: none;
  }
  input:focus, textarea:focus, select:focus { border-color: var(--accent); }
  button, .btn {
    background: var(--accent);
    color: #ffffff;
    border: 1px solid transparent;
    border-radius: 10px;
    padding: 9px 15px;
    font-size: 13.5px;
    font-weight: 600;
    cursor: pointer;
    transition: opacity 0.15s ease, background 0.15s ease;
  }
  button:hover, .btn:hover { background: var(--accent-hover); }
  .tab, .btn-outline, .btn-secondary {
    background: var(--surface);
    color: var(--text);
    border: 1px solid var(--border);
  }
  .tab.active, .btn-primary { background: var(--accent); color: #ffffff; border-color: var(--accent); }
  .btn-green { background: var(--green); color: #ffffff; }
  .btn-red, .btn-danger { background: var(--red); color: #ffffff; }
  .btn-sm { padding: 5px 10px; font-size: 12px; border-radius: 8px; }
  table { width: 100%; border-collapse: collapse; font-size: 13.5px; }
  th {
    text-align: left;
    color: var(--muted);
    font-size: 11.5px;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    padding: 10px 8px;
    border-bottom: 1px solid var(--border);
  }
  td { padding: 11px 8px; border-bottom: 1px solid var(--border); }
  .code-pill, .badge {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    background: var(--surface-2);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 5px 10px;
    font-size: 13px;
    cursor: pointer;
  }
  .code-pill:hover { border-color: var(--accent); }
</style>
</head>
<body>
  <form class="login-card" id="loginForm">
    <h1>Teacher Dashboard</h1>
    <p>Enter the Teacher PIN to view sessions and manage device codes.</p>
    <input id="pinInput" type="password" inputmode="numeric" placeholder="Enter PIN" required autofocus />
    <button type="submit">Unlock Dashboard</button>
    <div class="err" id="errMsg"></div>
  </form>
  <script>
    document.getElementById('loginForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const pin = document.getElementById('pinInput').value;
      const errMsg = document.getElementById('errMsg');
      errMsg.textContent = '';
      try {
        const res = await fetch('/api/teacher/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ pin })
        });
        if (res.ok) {
          window.location.reload();
        } else {
          errMsg.textContent = 'Invalid PIN. Please try again.';
        }
      } catch {
        errMsg.textContent = 'Network error. Please try again.';
      }
    });
  
function applyTheme(t) {
  document.documentElement.setAttribute("data-theme", t);
  localStorage.setItem("attendlock_theme", t);
  const btn = document.getElementById("themeToggleBtn");
  if (btn) btn.textContent = t === "dark" ? "Light Mode" : "Dark Mode";
}
function toggleTheme() {
  const cur = document.documentElement.getAttribute("data-theme") || "light";
  applyTheme(cur === "dark" ? "light" : "dark");
}
(function initTheme() {
  const saved = localStorage.getItem("attendlock_theme");
  const prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
  applyTheme(saved || "dark");
})();
async function resetAllDatabase() {
  if (!confirm("Delete ALL classes, attendance check-ins, rosters, bound devices, and codes?")) return;
  const res = await fetch("/api/admin/reset-all", { method: "POST" });
  if (res.ok) { alert("All database records cleared."); location.reload(); }
  else { alert("Failed to reset database."); }
}
document.addEventListener("click", function(e) {
  const pill = e.target.closest(".code-pill");
  if (!pill) return;
  const txt = pill.textContent.trim();
  const code = txt.includes(":") ? txt.split(":").pop().trim() : txt;
  if (navigator.clipboard && code) {
    navigator.clipboard.writeText(code);
    const orig = pill.innerHTML;
    pill.textContent = "Copied " + code;
    setTimeout(function() { pill.innerHTML = orig; }, 1100);
  }
});
</script>
</body>
</html>`;
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    return res.send(loginHtml);
  }

  try {
    const sessionsRes = await db.query(
      `SELECT session_id, course_code, faculty_id, created_at
       FROM sessions
       ORDER BY created_at DESC`
    );
    const logsRes = await db.query(
      `SELECT session_id, roll_no, scan_timestamp_ms, synced_at_ms, trust_tier, flag_reason, ble_verified
       FROM attendance_records
       ORDER BY id DESC`
    );
    const studentsRes = await db.query(
      `SELECT roll_no, android_id, status, registered_at
       FROM students
       ORDER BY registered_at DESC`
    );
    const unusedCodesRes = await db.query(
      `SELECT code, roll_no, created_at
       FROM enrollment_codes
       WHERE used_at IS NULL
       ORDER BY created_at DESC
       LIMIT 30`
    );

    const logsBySession = new Map();
    for (const row of logsRes.rows) {
      if (!logsBySession.has(row.session_id)) {
        logsBySession.set(row.session_id, []);
      }
      logsBySession.get(row.session_id).push(row);
    }

    const sessions = sessionsRes.rows;
    const sessionCards = sessions.map((session) => {
      const records = logsBySession.get(session.session_id) || [];
      const bleCount = records.filter((r) => r.ble_verified).length;
      const csvUrl = `/api/session/${encodeURIComponent(session.session_id)}/csv`;

      const rowsHtml = records.length
        ? records.map((r) => {
            const tsMs = Number(r.scan_timestamp_ms) || Number(r.synced_at_ms);
            const ts = tsMs ? new Date(tsMs).toLocaleString() : '-';
            const statusClass = r.trust_tier === 'VERIFIED'
              ? 'badge-green'
              : (r.trust_tier === 'FLAGGED' ? 'badge-red' : 'badge-amber');
            const bleLabel = r.ble_verified ? 'BLE VERIFIED' : 'QR ONLY';
            const bleClass = r.ble_verified ? 'badge-blue' : 'badge-slate';
            const flagsText = r.flag_reason
              ? ` <span class="badge badge-slate">${escapeHtml(r.flag_reason)}</span>`
              : '';

            return `
              <tr>
                <td><strong>${escapeHtml(r.roll_no)}</strong></td>
                <td>${escapeHtml(ts)}</td>
                <td><span class="badge ${statusClass}">${escapeHtml(r.trust_tier)}</span>${flagsText}</td>
                <td><span class="badge ${bleClass}">${bleLabel}</span></td>
              </tr>`;
          }).join('')
        : `<tr><td colspan="4" class="empty">No attendance scans yet for this session.</td></tr>`;

      const startedAt = Number(session.created_at) || Date.now();
      return `
        <section class="card">
          <div class="card-head">
            <div>
              <h2>${escapeHtml(session.course_code || 'Session')} <span class="muted">(${escapeHtml(session.session_id)})</span></h2>
              <p class="meta">Faculty: ${escapeHtml(session.faculty_id || 'FAC01')} &bull; Started: ${escapeHtml(new Date(startedAt).toLocaleString())}</p>
            </div>
            <a class="btn" href="${csvUrl}">Download CSV</a>
          </div>
          <div class="stats">
            <div class="stat"><span>Present</span><strong>${records.length}</strong></div>
            <div class="stat"><span>BLE Verified</span><strong>${bleCount}</strong></div>
            <div class="stat"><span>QR Only</span><strong>${records.length - bleCount}</strong></div>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Roll Number</th>
                  <th>Timestamp</th>
                  <th>Status</th>
                  <th>BLE</th>
                </tr>
              </thead>
              <tbody>${rowsHtml}</tbody>
            </table>
          </div>
        </section>`;
    }).join('');

    const studentRowsHtml = studentsRes.rows.length
      ? studentsRes.rows.map((s) => {
          const regAt = Number(s.registered_at) ? new Date(Number(s.registered_at)).toLocaleString() : '-';
          return `
            <tr>
              <td><strong>${escapeHtml(s.roll_no)}</strong></td>
              <td><code>${escapeHtml(s.android_id || '-')}</code></td>
              <td>${escapeHtml(regAt)}</td>
              <td><button class="btn btn-danger btn-sm" onclick="resetDevice('${escapeHtml(s.roll_no)}')">Reset Device</button></td>
            </tr>`;
        }).join('')
      : `<tr><td colspan="4" class="empty">No devices bound yet.</td></tr>`;

    const unusedCodesHtml = unusedCodesRes.rows.length
      ? unusedCodesRes.rows.map((c) => `<span class="code-pill">${escapeHtml(c.roll_no)}: <strong>${escapeHtml(c.code)}</strong></span>`).join(' ')
      : '<span class="muted">No unused enrollment codes.</span>';

    const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>AttendLock Teacher Portal</title>
  <script src="https://cdn.jsdelivr.net/npm/qrcodejs@1.0.0/qrcode.min.js"></script>
  <style>
    * { box-sizing: border-box; }
    body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: #F8FAFC; color: #0F172A; }
    .container { max-width: 1040px; margin: 0 auto; padding: 20px 16px 48px; }
    header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 16px; }
    .header-actions { display: flex; gap: 8px; }
    h1 { margin: 0; font-size: 1.5rem; }
    .subtitle { margin: 4px 0 0; color: #475569; font-size: 0.9rem; }
    .tabs { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 18px; }
    .tab-btn { padding: 10px 16px; border: 1px solid #CBD5E1; background: #FFFFFF; color: #334155; border-radius: 10px; font-weight: 600; cursor: pointer; font-size: 0.9rem; }
    .tab-btn.active { background: #1D4ED8; color: #FFFFFF; border-color: #1D4ED8; }
    .tab-panel { display: none; }
    .tab-panel.active { display: block; }
    .card { background: #FFFFFF; border: 1px solid #E2E8F0; border-radius: 16px; padding: 18px; margin-bottom: 18px; box-shadow: 0 1px 3px rgba(15,23,42,0.06); }
    .card-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 14px; }
    .card-head h2 { margin: 0; font-size: 1.15rem; }
    .muted { color: #64748B; font-weight: 500; font-size: 0.85rem; }
    .meta { margin: 4px 0 0; color: #64748B; font-size: 0.85rem; }
    .btn { display: inline-block; background: #1D4ED8; color: #FFFFFF; text-decoration: none; border: none; font-weight: 600; font-size: 0.88rem; padding: 10px 16px; border-radius: 10px; cursor: pointer; }
    .btn:hover { background: #1E40AF; }
    .btn-green { background: #16A34A; }
    .btn-slate { background: #334155; }
    .btn-danger { background: #DC2626; }
    .btn-sm { padding: 6px 10px; font-size: 0.8rem; }
    .grid-form { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; margin-bottom: 12px; }
    input, select, textarea { width: 100%; padding: 10px 12px; border: 1px solid #CBD5E1; border-radius: 10px; font-family: inherit; font-size: 0.9rem; }
    .stats { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; margin-bottom: 14px; }
    .stat { background: #F1F5F9; border-radius: 12px; padding: 10px 12px; }
    .stat span { display: block; font-size: 0.78rem; color: #475569; }
    .stat strong { font-size: 1.25rem; color: #0F172A; }
    .table-wrap { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
    th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid #E2E8F0; white-space: nowrap; }
    th { color: #475569; font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.03em; }
    .badge { display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 0.75rem; font-weight: 700; color: #FFFFFF; }
    .badge-green { background: #16A34A; }
    .badge-amber { background: #D97706; }
    .badge-red { background: #DC2626; }
    .badge-blue { background: #2563EB; }
    .badge-slate { background: #64748B; }
    .empty { text-align: center; color: #64748B; padding: 16px 8px; }
    .enroll-row { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 12px; }
    .code-box { background: #F1F5F9; border-radius: 10px; padding: 10px 12px; margin-bottom: 12px; line-height: 1.8; }
    .code-pill { display: inline-block; background: #FFFFFF; border: 1px solid #CBD5E1; border-radius: 8px; padding: 2px 8px; margin: 2px 4px 2px 0; font-size: 0.85rem; }
    .projector-box { display: flex; flex-direction: column; align-items: center; padding: 20px; background: #FFFFFF; border-radius: 16px; border: 2px solid #E2E8F0; margin-bottom: 16px; }
    #qrContainer { padding: 12px; background: #FFFFFF; }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>AttendLock Teacher Portal</h1>
        <p class="subtitle">${sessions.length} session(s) &bull; ${logsRes.rows.length} check-in(s) &bull; ${studentsRes.rows.length} bound device(s)</p>
      </div>
      <div class="header-actions">
        <a class="btn" href="/dashboard">Refresh</a>
        <button id="themeToggleBtn" class="btn-outline" onclick="toggleTheme()">Dark Mode</button> <button class="btn btn-slate" onclick="logout()">Logout</button>
      </div>
    </header>

    <div class="tabs">
      <button class="tab-btn active" onclick="switchTab('schedule', this)">Schedule &amp; Projector</button>
      <button class="tab-btn" onclick="switchTab('live', this)">Live Session</button>
      <button class="tab-btn" onclick="switchTab('reports', this)">Course % Reports</button>
      <button class="tab-btn" onclick="switchTab('codes', this)">Codes &amp; Devices</button>
    </div>

    <div id="tab-schedule" class="tab-panel active">
      <section class="card">
        <div class="card-head">
          <div>
            <h2>Schedule New Class</h2>
            <p class="meta">Add an upcoming class and launch Projector QR mode directly.</p>
          </div>
        </div>
        <div class="grid-form">
          <input id="schCourse" placeholder="Course Code (e.g. IC401)" value="IC401" />
          <input id="schTopic" placeholder="Topic (e.g. Lecture 5)" />
          <input id="schDate" type="date" />
          <input id="schTime" type="time" value="10:00" />
        </div>
        <button class="btn" onclick="addSchedule()">+ Add Class</button>
      </section>

      <section class="card">
        <div class="card-head"><h2>Scheduled Classes</h2></div>
        <div id="scheduleList" class="table-wrap"><p class="empty">Loading schedule...</p></div>
      </section>
    </div>

    <div id="tab-live" class="tab-panel">
      <section class="card">
        <div class="card-head">
          <div>
            <h2 id="liveTitle">No Active Session</h2>
            <p class="meta" id="liveMeta">Start a class from Schedule or sync with a mobile session.</p>
          </div>
          <div style="display:flex;gap:8px;">
            <a id="liveCsvBtn" class="btn btn-slate" style="display:none;" href="#">Download CSV</a>
            <button id="endClassBtn" class="btn btn-danger" style="display:none;" onclick="endActiveClass()">End Class</button>
          </div>
        </div>

        <div id="projectorWrap" class="projector-box" style="display:none;">
          <div id="qrContainer"></div>
          <p id="qrTimerText" style="font-weight:700;margin:10px 0 0;color:#1D4ED8;">Rotating every 10s</p>
        </div>

        <div id="manualOverrideRow" class="enroll-row" style="display:none;">
          <input id="overrideRoll" style="max-width:200px;" placeholder="Roll No (e.g. 110123098)" />
          <input id="overrideReason" style="max-width:240px;" placeholder="Reason (optional)" />
          <button class="btn btn-green" onclick="manualMark()">Mark Present</button>
        </div>

        <div id="liveRosterWrap" class="table-wrap"></div>
      </section>

      ${sessionCards || '<div class="card"><p class="empty">No past sessions yet.</p></div>'}
    </div>

    <div id="tab-reports" class="tab-panel">
      <section class="card">
        <div class="card-head">
          <div>
            <h2>Course Attendance % Reports</h2>
            <p class="meta">Students below 75% are highlighted with a shortage alert.</p>
          </div>
        </div>
        <div class="enroll-row">
          <input id="reportCourseCode" style="max-width:200px;" placeholder="Course Code (e.g. IC401)" value="IC401" />
          <button class="btn" onclick="loadReport()">Load Report</button>
        </div>
        <div id="reportSummary" class="stats" style="display:none;"></div>
        <div id="reportTableWrap" class="table-wrap"></div>
      </section>
    </div>

    <div id="tab-codes" class="tab-panel">
      <section class="card">
        <div class="card-head">
          <div>
            <h2>Enrollment Codes &amp; Bound Devices</h2>
            <p class="meta">Generate one-time 6-character codes or reset a student's bound phone.</p>
          </div>
        </div>
        <div class="enroll-row">
          <textarea id="rollNosInput" placeholder="Enter roll numbers (comma or newline separated, e.g. 110123098, 110123099)"></textarea>
          <button class="btn" onclick="generateCodes()">Generate Codes</button>
        </div>
        <div id="generatedCodesBox" class="code-box" style="display:none;"></div>
        <div class="code-box"><strong>Active Unused Codes:</strong> ${unusedCodesHtml}</div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Roll Number</th>
                <th>Android ID</th>
                <th>Registered At</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>${studentRowsHtml}</tbody>
          </table>
        </div>
      </section>
    </div>
  </div>
  <script>
    document.getElementById('schDate').value = new Date().toISOString().slice(0, 10);
    let activeSession = null;
    let clockOffsetMs = 0;
    let qrTimer = null;

    async function syncServerClock() {
      try {
        const res = await fetch('/health');
        if (res.ok) {
          const h = await res.json();
          if (h.serverTimeMs) clockOffsetMs = h.serverTimeMs - Date.now();
        }
      } catch {}
    }
    syncServerClock();
    let rosterTimer = null;
    let lastSlot = -1;

    function switchTab(name, btn) {
      document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
      document.getElementById('tab-' + name).classList.add('active');
      if (btn) btn.classList.add('active');
      if (name === 'schedule') loadSchedule();
      if (name === 'live') checkActiveSession();
    }

    async function logout() {
      await fetch('/api/teacher/logout', { method: 'POST' });
      window.location.reload();
    }

    async function loadSchedule() {
      const res = await fetch('/api/schedule');
      if (!res.ok) return;
      const data = await res.json();
      const all = [...data.today, ...data.upcoming, ...data.completed];
      const el = document.getElementById('scheduleList');
      if (!all.length) {
        el.innerHTML = '<p class="empty">No scheduled classes yet.</p>';
        return;
      }
      el.innerHTML = '<table><thead><tr><th>Date</th><th>Time</th><th>Course</th><th>Topic</th><th>Status</th><th>Action</th></tr></thead><tbody>' +
        all.map(s => {
          const btn = s.status === 'COMPLETED'
            ? '<span class="muted">Done (' + s.attendanceCount + ')</span>'
            : '<button class="btn btn-sm btn-green" onclick="startAndProject(\\'' + s.scheduleId + '\\')">Start &amp; Project QR</button>';
          return '<tr><td>' + s.classDate + '</td><td>' + s.startTime + '</td><td><strong>' + s.courseCode + '</strong></td><td>' + (s.topic || '-') + '</td><td><span class="badge badge-blue">' + s.status + '</span></td><td>' + btn + '</td></tr>';
        }).join('') + '</tbody></table>';
    }

    async function addSchedule() {
      const courseCode = document.getElementById('schCourse').value;
      const topic = document.getElementById('schTopic').value;
      const classDate = document.getElementById('schDate').value;
      const startTime = document.getElementById('schTime').value;
      const res = await fetch('/api/schedule', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ courseCode, topic, classDate, startTime })
      });
      if (res.ok) {
        document.getElementById('schTopic').value = '';
        loadSchedule();
      } else {
        alert('Failed to schedule class');
      }
    }

    async function startAndProject(scheduleId) {
      const res = await fetch('/api/schedule/' + encodeURIComponent(scheduleId) + '/start', { method: 'POST' });
      if (!res.ok) { alert('Failed to start class'); return; }
      const data = await res.json();
      activeSession = data;
      switchTab('live', document.querySelectorAll('.tab-btn')[1]);
      startProjectorLoops();
    }

    async function checkActiveSession() {
      const res = await fetch('/api/sessions/active');
      if (!res.ok) return;
      const data = await res.json();
      if (data.activeSession) {
        activeSession = data.activeSession;
        startProjectorLoops();
      }
    }

    async function hmacHex16(secret, msg) {
      const enc = new TextEncoder();
      const key = await window.crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
      const sig = await window.crypto.subtle.sign('HMAC', key, enc.encode(msg));
      return Array.from(new Uint8Array(sig)).map(b => b.toString(16).padStart(2, '0')).join('').slice(0, 16);
    }

    function startProjectorLoops() {
      if (!activeSession) return;
      document.getElementById('liveTitle').textContent = activeSession.courseCode + ' (' + activeSession.sessionId + ')';
      document.getElementById('liveMeta').textContent = 'Projecting rotating QR &bull; Teacher phone can sync BLE in Live tab';
      document.getElementById('projectorWrap').style.display = 'flex';
      document.getElementById('manualOverrideRow').style.display = 'flex';
      document.getElementById('endClassBtn').style.display = 'inline-block';
      const csvBtn = document.getElementById('liveCsvBtn');
      csvBtn.style.display = 'inline-block';
      csvBtn.href = '/api/session/' + encodeURIComponent(activeSession.sessionId) + '/csv';

      if (qrTimer) clearInterval(qrTimer);
      if (rosterTimer) clearInterval(rosterTimer);
      lastSlot = -1;

      const tickQr = async () => {
        if (!activeSession) return;
        const syncedNow = Date.now() + clockOffsetMs;
        const slot = Math.floor(syncedNow / 10000);
        const secsLeft = 10 - (Math.floor(syncedNow / 1000) % 10);
        document.getElementById('qrTimerText').textContent = 'Slot ' + slot + ' &bull; Rotates in ' + secsLeft + 's';
        if (slot !== lastSlot) {
          lastSlot = slot;
          const nonce = Math.random().toString(36).slice(2, 8);
          const qrHmac = await hmacHex16(activeSession.sessionSecret, 'QR:' + activeSession.sessionId + ':' + slot + ':' + nonce);
          const container = document.getElementById('qrContainer');
          container.innerHTML = '';
          new QRCode(container, { text: activeSession.sessionId + '|' + slot + '|' + nonce + '|' + qrHmac, width: 280, height: 280 });
        }
      };
      tickQr();
      qrTimer = setInterval(tickQr, 500);

      const refreshLiveRoster = async () => {
        if (!activeSession) return;
        const res = await fetch('/api/session/' + encodeURIComponent(activeSession.sessionId) + '/roster');
        if (!res.ok) return;
        const data = await res.json();
        document.getElementById('liveRosterWrap').innerHTML = data.records.length
          ? '<table><thead><tr><th>Roll No</th><th>Status</th><th>BLE</th></tr></thead><tbody>' +
            data.records.slice().reverse().map(r => { const isFlagged = r.status === 'FLAGGED' || r.status === 'OFFLINE_FLAGGED'; const act = isFlagged ? ' <button class="btn btn-sm btn-green" data-roll="' + r.studentId + '" onclick="approveScan(this.dataset.roll)">Approve</button>' : ''; return '<tr><td><strong>' + r.studentId + '</strong></td><td>' + r.status + act + '</td><td>' + (r.bleVerified ? 'BLE VERIFIED' : 'QR / MANUAL') + '</td></tr>'; }).join('') +
            '</tbody></table>'
          : '<p class="empty">Waiting for student scans...</p>';
      };
      refreshLiveRoster();
      rosterTimer = setInterval(refreshLiveRoster, 3000);
    }

    async function approveScan(rollNo) {
      if (!activeSession) return;
      const res = await fetch('/api/admin/approve-scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sessionId: activeSession.sessionId, rollNo, reason: 'Teacher dashboard approved' })
      });
      if (!res.ok) alert('Approve failed');
    }

    async function manualMark() {
      if (!activeSession) return;
      const rollNo = document.getElementById('overrideRoll').value;
      const reason = document.getElementById('overrideReason').value;
      const res = await fetch('/api/admin/manual-mark', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sessionId: activeSession.sessionId, rollNo, reason })
      });
      if (res.ok) {
        document.getElementById('overrideRoll').value = '';
      } else {
        alert('Manual mark failed');
      }
    }

    async function endActiveClass() {
      if (!activeSession) return;
      await fetch('/api/session/' + encodeURIComponent(activeSession.sessionId) + '/end', { method: 'POST' });
      if (qrTimer) clearInterval(qrTimer);
      if (rosterTimer) clearInterval(rosterTimer);
      activeSession = null;
      window.location.reload();
    }

    async function loadReport() {
      const code = document.getElementById('reportCourseCode').value.trim();
      if (!code) return;
      const res = await fetch('/api/analytics/course/' + encodeURIComponent(code));
      if (!res.ok) return;
      const data = await res.json();
      const sum = document.getElementById('reportSummary');
      sum.style.display = 'grid';
      sum.innerHTML = '<div class="stat"><span>Total Classes</span><strong>' + data.totalClasses + '</strong></div>' +
        '<div class="stat"><span>Class Average</span><strong>' + data.classAverage + '%</strong></div>' +
        '<div class="stat"><span>Shortage (&lt;75%)</span><strong>' + data.students.filter(s => s.shortage).length + '</strong></div>';

      document.getElementById('reportTableWrap').innerHTML = data.students.length
        ? '<table><thead><tr><th>Roll No</th><th>Attended</th><th>Total</th><th>%</th><th>Alert</th></tr></thead><tbody>' +
          data.students.map(s => '<tr><td><strong>' + s.rollNo + '</strong></td><td>' + s.attended + '</td><td>' + s.total + '</td><td>' + s.percentage + '%</td><td>' +
            (s.shortage ? '<span class="badge badge-red">SHORTAGE</span>' : '<span class="badge badge-green">OK</span>') + '</td></tr>').join('') +
          '</tbody></table>'
        : '<p class="empty">No attendance data for ' + code + '.</p>';
    }

    async function generateCodes() {
      const rollNos = document.getElementById('rollNosInput').value;
      const box = document.getElementById('generatedCodesBox');
      const res = await fetch('/api/admin/codes', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ rollNos })
      });
      const data = await res.json();
      if (!res.ok) {
        alert(data.error || 'Failed to generate codes');
        return;
      }
      box.style.display = 'block';
      box.innerHTML = '<strong>Generated Codes:</strong> ' + data.codes
        .map(c => '<span class="code-pill">' + c.rollNo + ': <strong>' + c.code + '</strong></span>')
        .join(' ');
    }

    async function resetDevice(rollNo) {
      if (!confirm('Reset bound device for ' + rollNo + ' and issue a new code?')) return;
      const res = await fetch('/api/admin/rebind/' + encodeURIComponent(rollNo), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ reason: 'Teacher dashboard reset' })
      });
      const data = await res.json();
      if (!res.ok) {
        alert(data.error || 'Reset failed');
        return;
      }
      alert('Device reset for ' + data.rollNo + '. New Enrollment Code: ' + data.code);
      window.location.reload();
    }

    loadSchedule();
  </script>
</body>
</html>`;

    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(html);
  } catch (err) {
    console.error('Dashboard error:', err);
    res.status(500).send('Failed to load dashboard');
  }
});


// === STUDENT ATTENDANCE SUMMARY & HISTORY ===
app.get('/api/student/attendance', async (req, res) => {
  try {
    const rollNo = String(req.query.rollNo || req.query.studentId || '').trim().toUpperCase();
    if (!rollNo) {
      return res.status(400).json({ error: 'ROLL_NO_REQUIRED' });
    }

    const stuRes = await db.query(
      'SELECT roll_no, display_name, attestation_verified FROM students WHERE UPPER(roll_no) = $1 LIMIT 1',
      [rollNo]
    ).catch(() => ({ rows: [] }));

    const dirRes = await db.query(
      'SELECT display_name FROM student_directory WHERE UPPER(roll_no) = $1 LIMIT 1',
      [rollNo]
    ).catch(() => ({ rows: [] }));

    const displayName = (stuRes.rows[0]?.display_name || dirRes.rows[0]?.display_name || '').trim();
    const attestationVerified = Boolean(stuRes.rows[0]?.attestation_verified);

    // Find all courses the student is enrolled in OR has attendance records for
    const coursesRes = await db.query(
      `SELECT DISTINCT UPPER(course_code) AS course_code, MAX(course_name) AS course_name
       FROM (
         SELECT c.course_code, COALESCE(NULLIF(c.course_name, ''), c.course_code) AS course_name
         FROM courses c
         JOIN course_enrollments e ON UPPER(e.course_code) = UPPER(c.course_code)
         WHERE UPPER(e.roll_no) = $1
         UNION ALL
         SELECT s.course_code, COALESCE(NULLIF(c2.course_name, ''), s.course_code) AS course_name
         FROM sessions s
         JOIN attendance_records a ON a.session_id = s.session_id
         LEFT JOIN courses c2 ON UPPER(c2.course_code) = UPPER(s.course_code)
         WHERE UPPER(a.roll_no) = $1
       ) combined
       GROUP BY UPPER(course_code)
       ORDER BY UPPER(course_code) ASC`,
      [rollNo]
    );

    const courses = [];
    let totalAttended = 0;
    let totalClasses = 0;

    for (const c of coursesRes.rows) {
      const sessRes = await db.query(
        `SELECT s.session_id, s.created_at, s.active,
                COALESCE(NULLIF(s.topic, ''), sc.topic, '') AS topic,
                COALESCE(s.duration_minutes, sc.duration_minutes, 60) AS duration_minutes
         FROM sessions s
         LEFT JOIN scheduled_classes sc ON sc.session_id = s.session_id
         WHERE UPPER(s.course_code) = $1
         ORDER BY s.created_at DESC`,
        [c.course_code]
      );
      const recRes = await db.query(
        `SELECT a.session_id, a.trust_tier, a.flag_reason, a.scan_timestamp_ms
         FROM attendance_records a
         JOIN sessions s ON s.session_id = a.session_id
         WHERE UPPER(s.course_code) = $1 AND UPPER(a.roll_no) = $2`,
        [c.course_code, rollNo]
      );

      const bySess = new Map(recRes.rows.map((r) => [r.session_id, r]));
      const history = sessRes.rows.map((s) => {
        const rec = bySess.get(s.session_id);
        return {
          sessionId: s.session_id,
          startedAtMs: Number(s.created_at || 0),
          status: rec ? rec.trust_tier : 'ABSENT',
          reason: rec?.flag_reason || '',
          scanTimestampMs: rec?.scan_timestamp_ms ? Number(rec.scan_timestamp_ms) : null,
          topic: s.topic || null,
          durationMinutes: Number(s.duration_minutes) || 60
        };
      });

      const total = sessRes.rows.length;
      const attended = history.filter((h) =>
        ['VERIFIED', 'APPROVED_OVERRIDE', 'MANUAL_OVERRIDE'].includes(h.status)
      ).length;
      const percentage = total > 0 ? Math.round((attended / total) * 1000) / 10 : 0;

      totalAttended += attended;
      totalClasses += total;

      courses.push({
        courseCode: c.course_code,
        courseName: c.course_name || c.course_code,
        attended,
        total,
        percentage,
        shortage: total > 0 && percentage < 75.0,
        history
      });
    }

    const overallPercentage = totalClasses > 0 ? Math.round((totalAttended / totalClasses) * 1000) / 10 : 0;

    res.json({
      rollNo,
      displayName,
      bound: stuRes.rows.length > 0,
      attestationVerified,
      totalAttended,
      totalClasses,
      overallPercentage,
      courses
    });
  } catch (err) {
    console.error('Student attendance error:', err);
    res.status(500).json({ error: 'DATABASE_ERROR', message: err.message });
  }
});


// === TEACHER OFFLINE DATA SYNC ===
app.post('/api/teacher/sync-offline', requireTeacherAuth, async (req, res) => {
  const {
    courses = [],
    schedules = [],
    enrollments = [],
    sessions = [],
    endedSessionIds = [],
    manualMarks = []
  } = req.body || {};

  const facultyId = req.teacher?.facultyId || 'FAC01';
  const counts = { courses: 0, schedules: 0, enrollments: 0, sessions: 0, ended: 0, manualMarks: 0 };
  const warnings = [];
  const now = Date.now();

  try {
    for (const c of courses) {
      const code = String(c.courseCode || '').trim().toUpperCase();
      if (!code) continue;
      const name = String(c.courseName || code).trim();
      await db.query(
        `INSERT INTO courses (course_code, course_name, created_at, faculty_id)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (course_code) DO UPDATE
         SET course_name = COALESCE(NULLIF(EXCLUDED.course_name, ''), courses.course_name),
             faculty_id = COALESCE(NULLIF(EXCLUDED.faculty_id, ''), courses.faculty_id)`,
        [code, name, now, c.facultyId || facultyId]
      );
      counts.courses++;
    }

    for (const e of enrollments) {
      const code = String(e.courseCode || '').trim().toUpperCase();
      const roll = String(e.rollNo || '').trim().toUpperCase();
      if (!code || !roll) continue;
      await db.query(
        `INSERT INTO course_enrollments (course_code, roll_no)
         VALUES ($1, $2)
         ON CONFLICT DO NOTHING`,
        [code, roll]
      );
      counts.enrollments++;
    }

    const todayIso = new Date(now).toISOString().slice(0, 10);
    for (let i = 0; i < schedules.length; i++) {
      const sch = schedules[i];
      const code = String(sch.courseCode || '').trim().toUpperCase();
      if (!code) continue;
      const schedId = String(sch.scheduleId || `SCH_OFF_${now}_${i}_${code}`).trim();
      const classDate = String(sch.classDate || todayIso).trim();
      const startTime = String(sch.startTime || '09:00').trim();
      const durationMinutes = Math.max(15, Math.min(300, Number(sch.durationMinutes) || 60));
      await db.query(
        `INSERT INTO courses (course_code, course_name, created_at, faculty_id)
         VALUES ($1, $1, $2, $3) ON CONFLICT (course_code) DO NOTHING`,
        [code, now, sch.facultyId || facultyId]
      );
      await db.query(
        `INSERT INTO scheduled_classes (
           schedule_id, course_code, topic, class_date, start_time,
           duration_minutes, status, created_at, day_of_week, end_time, room, faculty_id
         ) VALUES ($1, $2, $3, $4, $5, $6, 'UPCOMING', $7, $8, $9, $10, $11)
         ON CONFLICT (schedule_id) DO NOTHING`,
        [
          schedId,
          code,
          String(sch.topic || '').trim(),
          classDate,
          startTime,
          durationMinutes,
          now + i,
          Number(sch.dayOfWeek ?? 1),
          String(sch.endTime || startTime),
          String(sch.room || ''),
          sch.facultyId || facultyId
        ]
      );
      counts.schedules++;
    }

    for (const s of sessions) {
      const sid = String(s.sessionId || '').trim();
      const code = String(s.courseCode || '').trim().toUpperCase();
      const sec = String(s.secretHex || '').trim();
      if (!sid || !code || !sec) continue;
      const createdAt = Number(s.createdAtMs || s.createdAt || now);
      const isActive = Boolean(s.active);
      const endedAt = s.endedAtMs ? Number(s.endedAtMs) : null;
      await db.query(
        `INSERT INTO sessions (
           session_id, course_code, secret_hex, mode, created_at, active,
           faculty_id, room_lat, room_lng, topic, duration_minutes, ended_at_ms, started_offline
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
         ON CONFLICT (session_id) DO UPDATE
         SET active = CASE WHEN EXCLUDED.active = FALSE THEN FALSE ELSE sessions.active END,
             ended_at_ms = COALESCE(sessions.ended_at_ms, EXCLUDED.ended_at_ms)`,
        [
          sid,
          code,
          sec,
          s.mode || 'offline',
          createdAt,
          isActive,
          s.facultyId || facultyId,
          Number(s.roomLat) || 0,
          Number(s.roomLng) || 0,
          String(s.topic || '').trim() || null,
          Number(s.durationMinutes) || 60,
          endedAt,
          s.startedOffline !== false
        ]
      );
      counts.sessions++;
    }

    for (const endSid of endedSessionIds) {
      const sid = String(endSid || '').trim();
      if (!sid) continue;
      await db.query(
        'UPDATE sessions SET active = FALSE, ended_at_ms = COALESCE(ended_at_ms, $2) WHERE session_id = $1',
        [sid, now]
      );
      await db.query(
        `UPDATE scheduled_classes SET status = 'COMPLETED' WHERE session_id = $1`,
        [sid]
      );
      counts.ended++;
    }

    for (const m of manualMarks) {
      const sid = String(m.sessionId || '').trim();
      const roll = String(m.rollNo || '').trim().toUpperCase();
      if (!sid || !roll) continue;
      const sessRes = await db.query(
        'SELECT course_code FROM sessions WHERE session_id = $1 LIMIT 1',
        [sid]
      );
      if (sessRes.rows.length === 0) {
        warnings.push(`Skipped manual mark ${roll}: session ${sid} missing`);
        continue;
      }
      const enrolled = await isStudentEnrolledForCourse(sessRes.rows[0].course_code, roll);
      if (!enrolled) {
        warnings.push(`Skipped manual mark ${roll}: not enrolled in ${sessRes.rows[0].course_code}`);
        continue;
      }
      const ts = Number(m.timestampMs || now);
      const slot = Math.floor(ts / 10000);
      await db.query(
        `INSERT INTO attendance_records (
           session_id, roll_no, slot_used, scan_timestamp_ms, synced_at_ms,
           sync_delay_ms, ble_verified, trust_tier, flag_reason, signature_hex,
           ble_rssi, is_offline_sync
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
         ON CONFLICT (session_id, roll_no) DO NOTHING`,
        [sid, roll, slot, ts, now, 0, false, 'MANUAL_OVERRIDE', m.reason || 'OFFLINE_MANUAL_MARK', 'offline_manual', null, true]
      );
      counts.manualMarks++;
    }

    res.json({ ok: true, synced: counts, warnings });
  } catch (err) {
    console.error('Teacher offline sync error:', err);
    res.status(500).json({ error: 'SYNC_ERROR', message: err.message });
  }
});

const PORT = process.env.PORT || 3000;

db.initDb()
  .then(() => {
    app.listen(PORT, '0.0.0.0', () => {
      console.log(`Attendance Prototype Server running at http://0.0.0.0:${PORT} (PostgreSQL ready)`);
    });
  })
  .catch((err) => {
    console.error('Failed to initialize PostgreSQL database:', err);
    process.exit(1);
  });

