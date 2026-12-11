const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();
app.use(cors());
app.use(express.json());

const DB_FILE = path.join(__dirname, 'db.json');

function loadDb() {
  if (!fs.existsSync(DB_FILE)) {
    return { devices: {}, sessions: {}, logs: [] };
  }
  return JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
}

function saveDb(db) {
  fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
}

function computeHmac(secret, message) {
  return crypto.createHmac('sha256', secret).update(message).digest('hex').slice(0, 16);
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

app.get('/health', (req, res) => res.json({ status: 'OK', serverTimeMs: Date.now() }));

// 1. One-time hardware public key binding per student roll number
app.post('/api/device/register', (req, res) => {
  const { studentId, publicKeyBase64 } = req.body;
  if (!studentId || !publicKeyBase64) {
    return res.status(400).json({ error: 'studentId and publicKeyBase64 required' });
  }

  const db = loadDb();
  const normalizedId = studentId.trim().toUpperCase();

  if (db.devices[normalizedId] && db.devices[normalizedId].publicKeyBase64 !== publicKeyBase64) {
    return res.status(409).json({
      error: 'DEVICE_ALREADY_BOUND',
      message: 'This roll number is already locked to another physical phone.'
    });
  }

  db.devices[normalizedId] = {
    publicKeyBase64,
    boundAt: new Date().toISOString()
  };
  saveDb(db);
  res.json({ status: 'BOUND', studentId: normalizedId });
});

// 2. Teacher starts a class session (returns secret so teacher phone can run 100% offline)
app.post('/api/session/start', (req, res) => {
  const { courseCode, facultyId, roomLat, roomLng } = req.body;
  const db = loadDb();

  const sessionId = `${(courseCode || 'CS101').trim().toUpperCase()}_${Date.now()}`;
  const sessionSecret = crypto.randomBytes(24).toString('hex');

  db.sessions[sessionId] = {
    sessionId,
    courseCode: courseCode || 'CS101',
    facultyId: facultyId || 'FAC01',
    sessionSecret,
    roomLat: Number(roomLat) || 0,
    roomLng: Number(roomLng) || 0,
    startedAtMs: Date.now(),
    active: true
  };
  saveDb(db);

  res.json(db.sessions[sessionId]);
});

// 3. Batch sync endpoint for both live scans and delayed offline scans
app.post('/api/attendance/sync', (req, res) => {
  const { scans } = req.body;
  if (!Array.isArray(scans)) {
    return res.status(400).json({ error: 'scans array required' });
  }

  const db = loadDb();
  const results = [];

  for (const scan of scans) {
    const {
      localId,
      studentId,
      sessionId,
      timeSlot,
      nonce,
      qrHmac,
      bleToken,
      bleRssi,
      scanTimestampMs,
      latitude,
      longitude,
      signatureBase64,
      isOfflineSync
    } = scan;

    const normalizedStudent = (studentId || '').trim().toUpperCase();
    const device = db.devices[normalizedStudent];
    const session = db.sessions[sessionId];

    if (!device) {
      results.push({ localId, status: 'REJECTED', reason: 'UNREGISTERED_DEVICE' });
      continue;
    }
    if (!session) {
      results.push({ localId, status: 'REJECTED', reason: 'INVALID_SESSION' });
      continue;
    }

    const alreadyMarked = db.logs.some(
      (l) => l.sessionId === sessionId && l.studentId === normalizedStudent
    );
    if (alreadyMarked) {
      results.push({ localId, status: 'VERIFIED', reason: 'ALREADY_RECORDED' });
      continue;
    }

    const expectedQrHmac = computeHmac(session.sessionSecret, `QR:${sessionId}:${timeSlot}:${nonce}`);
    if (qrHmac !== expectedQrHmac) {
      results.push({ localId, status: 'REJECTED', reason: 'FORGED_QR_TOKEN' });
      continue;
    }

    const serverSlot = Math.floor(Date.now() / 10000);
    const maxDriftSlots = isOfflineSync ? 3 : 1;
    if (!isOfflineSync && Math.abs(serverSlot - Number(timeSlot)) > maxDriftSlots) {
      results.push({ localId, status: 'REJECTED', reason: 'EXPIRED_QR_SCREENSHOT' });
      continue;
    }

    const canonical = [
      normalizedStudent,
      sessionId,
      timeSlot,
      nonce,
      qrHmac,
      bleToken || 'NONE',
      bleRssi ?? -999,
      scanTimestampMs,
      latitude,
      longitude
    ].join('|');

    let isSigValid = false;
    try {
      const pubKeyObj = crypto.createPublicKey({
        key: Buffer.from(device.publicKeyBase64, 'base64'),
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

    const flags = [];
    const expectedBleToken = computeHmac(session.sessionSecret, `BLE:${sessionId}:${timeSlot}`);
    const prevBleToken = computeHmac(session.sessionSecret, `BLE:${sessionId}:${Number(timeSlot) - 1}`);
    const bleVerified = Boolean(
      bleToken && (bleToken === expectedBleToken || bleToken === prevBleToken)
    );

    if (!bleVerified) {
      flags.push('NO_BLE_BEACON');
    }

    if (session.roomLat !== 0 && Number(latitude) !== 0) {
      const dist = haversineMeters(
        session.roomLat,
        session.roomLng,
        Number(latitude),
        Number(longitude)
      );
      if (dist > 120) {
        flags.push(`OUTSIDE_GEOFENCE_${Math.round(dist)}M`);
      }
    }

    const status = flags.length === 0 ? 'VERIFIED' : 'FLAGGED';
    db.logs.push({
      sessionId,
      studentId: normalizedStudent,
      scanTimestampMs,
      bleVerified,
      bleRssi: bleRssi ?? null,
      isOfflineSync: Boolean(isOfflineSync),
      status,
      flags,
      syncedAt: new Date().toISOString()
    });

    results.push({
      localId,
      status,
      reason: flags.length ? flags.join(', ') : 'ALL_CHECKS_PASSED'
    });
  }

  saveDb(db);
  res.json({ results });
});

// 4. Teacher live & post-sync attendance roster
app.get('/api/session/:sessionId/roster', (req, res) => {
  const db = loadDb();
  const records = db.logs.filter((l) => l.sessionId === req.params.sessionId);
  res.json({ sessionId: req.params.sessionId, count: records.length, records });
});

const PORT = process.env.PORT || 3000; app.listen(PORT, '0.0.0.0', () => {
  console.log('Attendance Prototype Server running at http://0.0.0.0:3000');
});
