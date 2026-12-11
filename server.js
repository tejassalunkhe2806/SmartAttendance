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

app.get("/", (req, res) => res.redirect("/dashboard"));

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

// 5. CSV export for any session
app.get('/api/session/:id/csv', (req, res) => {
  const db = loadDb();
  const sessionId = req.params.id;
  const records = db.logs.filter((l) => l.sessionId === sessionId);

  const lines = ['rollNumber,timestamp,status,bleVerified'];
  for (const r of records) {
    const ts = r.scanTimestampMs
      ? new Date(Number(r.scanTimestampMs)).toISOString()
      : (r.syncedAt || '');
    lines.push([
      csvCell(r.studentId),
      csvCell(ts),
      csvCell(r.status),
      csvCell(Boolean(r.bleVerified))
    ].join(','));
  }

  const safeFilename = sessionId.replace(/[^a-zA-Z0-9_-]/g, '_');
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="attendance_${safeFilename}.csv"`);
  res.send(lines.join('\n') + '\n');
});

// 6. Live mobile-responsive web dashboard
app.get('/dashboard', (req, res) => {
  const db = loadDb();
  const sessions = Object.values(db.sessions || {}).sort(
    (a, b) => (b.startedAtMs || 0) - (a.startedAtMs || 0)
  );

  const sessionCards = sessions.map((session) => {
    const records = db.logs
      .filter((l) => l.sessionId === session.sessionId)
      .slice()
      .reverse();
    const bleCount = records.filter((r) => r.bleVerified).length;
    const csvUrl = `/api/session/${encodeURIComponent(session.sessionId)}/csv`;

    const rowsHtml = records.length
      ? records.map((r) => {
          const ts = r.scanTimestampMs
            ? new Date(Number(r.scanTimestampMs)).toLocaleString()
            : (r.syncedAt || '-');
          const statusClass = r.status === 'VERIFIED' ? 'badge-green' : 'badge-amber';
          const bleLabel = r.bleVerified ? 'BLE VERIFIED' : 'QR ONLY';
          const bleClass = r.bleVerified ? 'badge-blue' : 'badge-slate';
          const flagsText = Array.isArray(r.flags) && r.flags.length
            ? ` (${escapeHtml(r.flags.join(', '))})`
            : '';

          return `
            <tr>
              <td><strong>${escapeHtml(r.studentId)}</strong></td>
              <td>${escapeHtml(ts)}</td>
              <td><span class="badge ${statusClass}">${escapeHtml(r.status)}</span>${flagsText}</td>
              <td><span class="badge ${bleClass}">${bleLabel}</span></td>
            </tr>`;
        }).join('')
      : `<tr><td colspan="4" class="empty">No attendance scans yet for this session.</td></tr>`;

    return `
      <section class="card">
        <div class="card-head">
          <div>
            <h2>${escapeHtml(session.courseCode || 'Session')} <span class="muted">(${escapeHtml(session.sessionId)})</span></h2>
            <p class="meta">Faculty: ${escapeHtml(session.facultyId || 'FAC01')} • Started: ${escapeHtml(new Date(session.startedAtMs || Date.now()).toLocaleString())}</p>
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

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta http-equiv="refresh" content="5" />
  <title>AttendLock Live Dashboard</title>
  <style>
    * { box-sizing: border-box; }
    body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: #F8FAFC; color: #0F172A; }
    .container { max-width: 980px; margin: 0 auto; padding: 20px 16px 40px; }
    header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 20px; }
    h1 { margin: 0; font-size: 1.5rem; }
    .subtitle { margin: 4px 0 0; color: #475569; font-size: 0.9rem; }
    .card { background: #FFFFFF; border: 1px solid #E2E8F0; border-radius: 16px; padding: 18px; margin-bottom: 18px; box-shadow: 0 1px 3px rgba(15,23,42,0.06); }
    .card-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 14px; }
    .card-head h2 { margin: 0; font-size: 1.15rem; }
    .muted { color: #64748B; font-weight: 500; font-size: 0.85rem; }
    .meta { margin: 4px 0 0; color: #64748B; font-size: 0.85rem; }
    .btn { display: inline-block; background: #1D4ED8; color: #FFFFFF; text-decoration: none; font-weight: 600; font-size: 0.88rem; padding: 10px 16px; border-radius: 10px; }
    .btn:hover { background: #1E40AF; }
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
    .badge-blue { background: #2563EB; }
    .badge-slate { background: #64748B; }
    .empty { text-align: center; color: #64748B; padding: 16px 8px; }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>AttendLock Live Attendance</h1>
        <p class="subtitle">Auto-refreshes every 5s • ${sessions.length} session(s) • ${db.logs.length} total check-in(s)</p>
      </div>
      <a class="btn" href="/dashboard">Refresh Now</a>
    </header>
    ${sessionCards || '<div class="card"><p class="empty">No class sessions started yet.</p></div>'}
  </div>
</body>
</html>`;

  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(html);
});

const PORT = process.env.PORT || 3000; app.listen(PORT, '0.0.0.0', () => {
  console.log('Attendance Prototype Server running at http://0.0.0.0:3000');
});
