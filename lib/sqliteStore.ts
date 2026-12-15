import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { validateAndNormalizeUrl, type FeatureDetail, type SuspiciousIndicator } from './urlAnalyzer.ts';

export interface StoredScanRow {
  id: number;
  submitted_url: string;
  domain: string;
  hostname: string;
  prediction: 'Potentially Phishing' | 'Lower Risk';
  risk_score: number;
  model_probability: number | null;
  extracted_features: FeatureDetail[];
  suspicious_indicators: SuspiciousIndicator[];
  model_name: string;
  model_version: string;
  protocol: string;
  scan_timestamp: string;
  scan_date: string;
  scan_time: string;
}

function formatLocalTimestamp(date = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(
    date.getHours()
  )}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

function getTodayDateString(date = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
}

function resolveWritableDbPath(dbPath: string): string {
  try {
    const parentDir = path.dirname(dbPath);
    if (parentDir) {
      fs.mkdirSync(parentDir, { recursive: true });
      fs.accessSync(parentDir, fs.constants.W_OK);
    }
    if (fs.existsSync(dbPath)) {
      fs.accessSync(dbPath, fs.constants.R_OK | fs.constants.W_OK);
    }
    return dbPath;
  } catch {
    return path.join('/tmp', 'phishing_detector.db');
  }
}

function openDb(dbPath: string): DatabaseSync {
  const effectivePath = resolveWritableDbPath(dbPath);
  const db = new DatabaseSync(effectivePath);
  db.exec(`
    CREATE TABLE IF NOT EXISTS scan_history (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      submitted_url TEXT NOT NULL,
      domain TEXT,
      hostname TEXT,
      prediction TEXT NOT NULL,
      risk_score REAL,
      model_probability REAL,
      extracted_features TEXT,
      suspicious_indicators TEXT,
      model_name TEXT,
      scan_timestamp TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_scan_timestamp ON scan_history (scan_timestamp);
    CREATE INDEX IF NOT EXISTS idx_prediction ON scan_history (prediction);
  `);
  return db;
}

function deserializeRow(row: Record<string, unknown>): StoredScanRow {
  let features: FeatureDetail[] = [];
  let indicators: SuspiciousIndicator[] = [];

  try {
    const rawFeat = row.extracted_features;
    features = typeof rawFeat === 'string' && rawFeat ? (JSON.parse(rawFeat) as FeatureDetail[]) : [];
  } catch {
    features = [];
  }

  try {
    const rawInd = row.suspicious_indicators;
    indicators =
      typeof rawInd === 'string' && rawInd ? (JSON.parse(rawInd) as SuspiciousIndicator[]) : [];
  } catch {
    indicators = [];
  }

  const ts = typeof row.scan_timestamp === 'string' ? row.scan_timestamp : '';
  let scan_date = ts.slice(0, 10);
  let scan_time = '';
  if (ts.includes('T')) {
    const [d, t] = ts.split('T', 2);
    scan_date = d;
    scan_time = t.slice(0, 8);
  } else if (ts.includes(' ')) {
    const [d, t] = ts.split(' ', 2);
    scan_date = d;
    scan_time = t.slice(0, 8);
  }

  const submittedUrl = String(row.submitted_url ?? '');
  const { parsed } = validateAndNormalizeUrl(submittedUrl);

  return {
    id: Number(row.id),
    submitted_url: submittedUrl,
    domain: String(row.domain ?? ''),
    hostname: String(row.hostname ?? ''),
    prediction:
      row.prediction === 'Potentially Phishing' ? 'Potentially Phishing' : 'Lower Risk',
    risk_score: Number(row.risk_score ?? 0),
    model_probability:
      row.model_probability === null || row.model_probability === undefined
        ? null
        : Number(row.model_probability),
    extracted_features: features,
    suspicious_indicators: indicators,
    model_name: String(row.model_name ?? ''),
    model_version: '1.0.0',
    protocol: parsed?.protocol || 'HTTP/HTTPS',
    scan_timestamp: ts,
    scan_date,
    scan_time,
  };
}

export function initDatabase(dbPath: string): void {
  const db = openDb(dbPath);
  db.close();
}

export function insertScan(
  dbPath: string,
  input: {
    submitted_url: string;
    domain: string;
    hostname: string;
    prediction: 'Potentially Phishing' | 'Lower Risk';
    risk_score: number;
    model_probability: number | null;
    extracted_features: FeatureDetail[];
    suspicious_indicators: SuspiciousIndicator[];
    model_name: string;
    scan_timestamp?: string;
  }
): number {
  const db = openDb(dbPath);
  try {
    const timestamp = input.scan_timestamp || formatLocalTimestamp();
    const stmt = db.prepare(`
      INSERT INTO scan_history (
        submitted_url,
        domain,
        hostname,
        prediction,
        risk_score,
        model_probability,
        extracted_features,
        suspicious_indicators,
        model_name,
        scan_timestamp
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    const info = stmt.run(
      input.submitted_url,
      input.domain,
      input.hostname,
      input.prediction,
      input.risk_score,
      input.model_probability,
      JSON.stringify(input.extracted_features),
      JSON.stringify(input.suspicious_indicators),
      input.model_name,
      timestamp
    );
    return Number(info.lastInsertRowid);
  } finally {
    db.close();
  }
}

export function getScanHistory(
  dbPath: string,
  options: {
    search?: string;
    predictionFilter?: string;
    sortOrder?: string;
    limit?: number | null;
    offset?: number;
  } = {}
): StoredScanRow[] {
  const db = openDb(dbPath);
  try {
    let query = 'SELECT * FROM scan_history WHERE 1=1';
    const params: (string | number)[] = [];

    const cleanedSearch = (options.search || '').trim();
    if (cleanedSearch) {
      const likeTerm = `%${cleanedSearch}%`;
      query += ' AND (submitted_url LIKE ? OR domain LIKE ? OR hostname LIKE ?)';
      params.push(likeTerm, likeTerm, likeTerm);
    }

    const cleanedFilter = (options.predictionFilter || '').trim();
    if (cleanedFilter && cleanedFilter.toLowerCase() !== 'all') {
      query += ' AND prediction = ?';
      params.push(cleanedFilter);
    }

    const orderSql = String(options.sortOrder || '').toLowerCase() === 'asc' ? 'ASC' : 'DESC';
    query += ` ORDER BY scan_timestamp ${orderSql}, id ${orderSql}`;

    if (options.limit && options.limit > 0) {
      query += ' LIMIT ? OFFSET ?';
      params.push(Math.trunc(options.limit), Math.max(0, Math.trunc(options.offset || 0)));
    }

    const rows = db.prepare(query).all(...params) as Record<string, unknown>[];
    return rows.map(deserializeRow);
  } finally {
    db.close();
  }
}

export function getScanById(dbPath: string, scanId: number): StoredScanRow | null {
  const db = openDb(dbPath);
  try {
    const row = db
      .prepare('SELECT * FROM scan_history WHERE id = ?')
      .get(Math.trunc(scanId)) as Record<string, unknown> | undefined;
    return row ? deserializeRow(row) : null;
  } finally {
    db.close();
  }
}

export function deleteScan(dbPath: string, scanId: number): boolean {
  const db = openDb(dbPath);
  try {
    const result = db.prepare('DELETE FROM scan_history WHERE id = ?').run(Math.trunc(scanId));
    return Number(result.changes) > 0;
  } finally {
    db.close();
  }
}

export function getDashboardStats(dbPath: string): {
  total_scans: number;
  phishing_count: number;
  lower_risk_count: number;
  today_scans: number;
  date: string;
} {
  const db = openDb(dbPath);
  try {
    const todayStr = getTodayDateString();
    const row = db
      .prepare(
        `
        SELECT
          COUNT(*) AS total_scans,
          COALESCE(SUM(CASE WHEN prediction = 'Potentially Phishing' THEN 1 ELSE 0 END), 0) AS phishing_count,
          COALESCE(SUM(CASE WHEN prediction = 'Lower Risk' THEN 1 ELSE 0 END), 0) AS lower_risk_count,
          COALESCE(SUM(CASE WHEN substr(scan_timestamp, 1, 10) = ? THEN 1 ELSE 0 END), 0) AS today_scans
        FROM scan_history
        `
      )
      .get(todayStr) as Record<string, unknown> | undefined;

    return {
      total_scans: Number(row?.total_scans ?? 0),
      phishing_count: Number(row?.phishing_count ?? 0),
      lower_risk_count: Number(row?.lower_risk_count ?? 0),
      today_scans: Number(row?.today_scans ?? 0),
      date: todayStr,
    };
  } finally {
    db.close();
  }
}

export function getAnalyticsData(dbPath: string) {
  const stats = getDashboardStats(dbPath);
  const db = openDb(dbPath);
  try {
    const dailyRows = db
      .prepare(
        `
        SELECT
          substr(scan_timestamp, 1, 10) AS scan_date,
          COUNT(*) AS total,
          COALESCE(SUM(CASE WHEN prediction = 'Potentially Phishing' THEN 1 ELSE 0 END), 0) AS phishing,
          COALESCE(SUM(CASE WHEN prediction = 'Lower Risk' THEN 1 ELSE 0 END), 0) AS lower_risk
        FROM scan_history
        GROUP BY substr(scan_timestamp, 1, 10)
        ORDER BY scan_date ASC
        `
      )
      .all() as Record<string, unknown>[];

    const avgRow = db.prepare('SELECT AVG(risk_score) AS avg_risk FROM scan_history').get() as
      | Record<string, unknown>
      | undefined;

    const daily_activity: {
      date: string;
      total: number;
      phishing: number;
      lower_risk: number;
    }[] = [];
    const cumulative_scans: { date: string; cumulative_total: number }[] = [];
    let runningTotal = 0;

    for (const r of dailyRows) {
      const total = Number(r.total ?? 0);
      runningTotal += total;
      const dateStr = String(r.scan_date ?? '');
      daily_activity.push({
        date: dateStr,
        total,
        phishing: Number(r.phishing ?? 0),
        lower_risk: Number(r.lower_risk ?? 0),
      });
      cumulative_scans.push({
        date: dateStr,
        cumulative_total: runningTotal,
      });
    }

    const avgRisk =
      avgRow && avgRow.avg_risk !== null && avgRow.avg_risk !== undefined
        ? Number(Number(avgRow.avg_risk).toFixed(1))
        : 0;

    return {
      ...stats,
      average_risk_score: avgRisk,
      prediction_distribution: {
        'Potentially Phishing': stats.phishing_count,
        'Lower Risk': stats.lower_risk_count,
      },
      daily_activity,
      cumulative_scans,
    };
  } finally {
    db.close();
  }
}

export function getModelMetadata(modelDir: string): unknown | null {
  const metaPath = path.join(modelDir, 'model_metadata.json');
  if (!fs.existsSync(metaPath)) return null;
  try {
    return JSON.parse(fs.readFileSync(metaPath, 'utf-8'));
  } catch {
    return null;
  }
}
