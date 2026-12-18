const { Pool } = require('pg');

const isProductionOrRailway =
  process.env.NODE_ENV === 'production' ||
  Boolean(
    process.env.RAILWAY_ENVIRONMENT ||
    process.env.RAILWAY_PROJECT_ID ||
    process.env.RAILWAY_SERVICE_ID ||
    process.env.RAILWAY_STATIC_URL
  );

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: isProductionOrRailway ? { rejectUnauthorized: false } : false
});

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS students (
      roll_no TEXT PRIMARY KEY,
      public_key_pem TEXT NOT NULL,
      device_model TEXT,
      android_id TEXT,
      status TEXT DEFAULT 'ACTIVE',
      registered_at BIGINT NOT NULL
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS student_directory (
      roll_no TEXT PRIMARY KEY,
      display_name TEXT,
      updated_at BIGINT
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS sessions (
      session_id TEXT PRIMARY KEY,
      course_code TEXT NOT NULL,
      secret_hex TEXT NOT NULL,
      mode TEXT DEFAULT 'mobile',
      created_at BIGINT NOT NULL,
      active BOOLEAN DEFAULT TRUE
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS attendance_records (
      id SERIAL PRIMARY KEY,
      session_id TEXT REFERENCES sessions(session_id),
      roll_no TEXT REFERENCES students(roll_no),
      slot_used BIGINT NOT NULL,
      scan_timestamp_ms BIGINT NOT NULL,
      synced_at_ms BIGINT NOT NULL,
      sync_delay_ms BIGINT DEFAULT 0,
      ble_verified BOOLEAN DEFAULT FALSE,
      trust_tier TEXT DEFAULT 'VERIFIED',
      flag_reason TEXT,
      signature_hex TEXT NOT NULL,
      UNIQUE (session_id, roll_no)
    )
  `);

  await pool.query(`
    ALTER TABLE sessions
      ADD COLUMN IF NOT EXISTS faculty_id TEXT DEFAULT 'FAC01',
      ADD COLUMN IF NOT EXISTS room_lat DOUBLE PRECISION DEFAULT 0,
      ADD COLUMN IF NOT EXISTS room_lng DOUBLE PRECISION DEFAULT 0,
      ADD COLUMN IF NOT EXISTS topic TEXT,
      ADD COLUMN IF NOT EXISTS duration_minutes INT DEFAULT 60,
      ADD COLUMN IF NOT EXISTS ended_at_ms BIGINT,
      ADD COLUMN IF NOT EXISTS started_offline BOOLEAN DEFAULT FALSE
  `);

  await pool.query(`
    ALTER TABLE attendance_records
      ADD COLUMN IF NOT EXISTS ble_rssi INTEGER,
      ADD COLUMN IF NOT EXISTS is_offline_sync BOOLEAN DEFAULT FALSE
  `);

  await pool.query(`
    ALTER TABLE attendance_records
      DROP CONSTRAINT IF EXISTS attendance_records_roll_no_fkey
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS enrollment_codes (
      code TEXT PRIMARY KEY,
      roll_no TEXT NOT NULL,
      created_at BIGINT NOT NULL,
      used_at BIGINT,
      used_by_android_id TEXT
    )
  `);

  await pool.query(
    'ALTER TABLE enrollment_codes ADD COLUMN IF NOT EXISTS expires_at BIGINT, ADD COLUMN IF NOT EXISTS attempts INTEGER DEFAULT 0'
  );

  await pool.query(
    'ALTER TABLE students ADD COLUMN IF NOT EXISTS attestation_cert_chain TEXT, ADD COLUMN IF NOT EXISTS attestation_verified BOOLEAN DEFAULT FALSE, ADD COLUMN IF NOT EXISTS display_name TEXT'
  );

  await pool.query(`
    CREATE TABLE IF NOT EXISTS rebind_audit_log (
      id SERIAL PRIMARY KEY,
      roll_no TEXT NOT NULL,
      action TEXT NOT NULL,
      old_android_id TEXT,
      reason TEXT,
      created_at BIGINT NOT NULL
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS courses (
      course_code TEXT PRIMARY KEY,
      course_name TEXT NOT NULL,
      created_at BIGINT NOT NULL
    )
  `);

  await pool.query(
    "ALTER TABLE courses ADD COLUMN IF NOT EXISTS faculty_id TEXT DEFAULT 'FAC01'"
  );

  await pool.query(`
    CREATE TABLE IF NOT EXISTS course_enrollments (
      course_code TEXT NOT NULL,
      roll_no TEXT NOT NULL,
      PRIMARY KEY (course_code, roll_no)
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS scheduled_classes (
      schedule_id TEXT PRIMARY KEY,
      course_code TEXT NOT NULL,
      topic TEXT,
      class_date TEXT NOT NULL,
      start_time TEXT NOT NULL,
      status TEXT DEFAULT 'UPCOMING',
      session_id TEXT,
      created_at BIGINT NOT NULL
    )
  `);

  await pool.query(`
    ALTER TABLE scheduled_classes
      ADD COLUMN IF NOT EXISTS duration_minutes INT DEFAULT 60,
      ADD COLUMN IF NOT EXISTS day_of_week INT,
      ADD COLUMN IF NOT EXISTS end_time TEXT,
      ADD COLUMN IF NOT EXISTS room TEXT,
      ADD COLUMN IF NOT EXISTS faculty_id TEXT DEFAULT 'FAC01'
  `);
}

module.exports = {
  pool,
  query: (text, params) => pool.query(text, params),
  initDb
};