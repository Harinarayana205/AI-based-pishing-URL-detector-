import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import type { Request, Response } from 'express';
import {
  deleteScan,
  getAnalyticsData,
  getDashboardStats,
  getModelMetadata,
  getScanById,
  getScanHistory,
  initDatabase,
  insertScan,
} from './lib/sqliteStore.ts';
import { analyzeUrl, validateAndNormalizeUrl } from './lib/urlAnalyzer.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PYTHON_PROJECT_DIR = path.resolve(__dirname, 'AI_Phishing_Detector');
const DB_PATH =
  process.env.PHISHING_DB_PATH ||
  path.join(PYTHON_PROJECT_DIR, 'database', 'phishing_detector.db');
const MODEL_DIR = path.join(PYTHON_PROJECT_DIR, 'model');

function verifyMutationHeader(req: Request, res: Response): boolean {
  const xRequestedWith = req.get('X-Requested-With');
  if (xRequestedWith !== 'XMLHttpRequest') {
    res.status(403).json({ ok: false, error: 'Missing required X-Requested-With header.' });
    return false;
  }
  return true;
}

async function startServer(): Promise<void> {
  initDatabase(DB_PATH);

  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '32kb' }));

  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  app.get('/api/dashboard-stats', (_req: Request, res: Response) => {
    try {
      res.json(getDashboardStats(DB_PATH));
    } catch {
      res.status(500).json({ ok: false, error: 'Unable to load dashboard statistics.' });
    }
  });

  app.get('/api/analytics', (_req: Request, res: Response) => {
    try {
      res.json(getAnalyticsData(DB_PATH));
    } catch {
      res.status(500).json({ ok: false, error: 'Unable to load analytics data.' });
    }
  });

  app.get('/api/history', (req: Request, res: Response) => {
    try {
      const search = typeof req.query.search === 'string' ? req.query.search : '';
      const predictionFilter =
        typeof req.query.prediction === 'string' ? req.query.prediction : 'all';
      const sortOrder = typeof req.query.sort === 'string' ? req.query.sort : 'desc';
      const limitRaw =
        typeof req.query.limit === 'string' ? Number.parseInt(req.query.limit, 10) : null;
      const limit = limitRaw && Number.isFinite(limitRaw) && limitRaw > 0 ? limitRaw : null;

      const scans = getScanHistory(DB_PATH, {
        search,
        predictionFilter,
        sortOrder,
        limit,
      });
      res.json({ count: scans.length, scans });
    } catch {
      res.status(500).json({ ok: false, error: 'Unable to load scan history.' });
    }
  });

  app.get('/api/scan/:id', (req: Request, res: Response) => {
    const scanId = Number.parseInt(req.params.id, 10);
    if (!Number.isFinite(scanId) || scanId <= 0) {
      res.status(400).json({ ok: false, error: 'Invalid scan ID.' });
      return;
    }
    try {
      const record = getScanById(DB_PATH, scanId);
      if (!record) {
        res.status(404).json({ ok: false, error: 'Scan record not found.' });
        return;
      }
      res.json({ ok: true, scan: record });
    } catch {
      res.status(500).json({ ok: false, error: 'Unable to retrieve scan details.' });
    }
  });

  app.post('/api/scan', (req: Request, res: Response) => {
    if (!verifyMutationHeader(req, res)) return;
    const rawUrl = typeof req.body?.url === 'string' ? req.body.url : '';

    const validation = validateAndNormalizeUrl(rawUrl);
    if (!validation.valid || !validation.parsed) {
      res.status(400).json({
        ok: false,
        prediction: 'Invalid URL',
        error: validation.error || 'Malformed URL submitted.',
      });
      return;
    }

    try {
      const analysis = analyzeUrl(validation.parsed, MODEL_DIR);
      const scanId = insertScan(DB_PATH, {
        submitted_url: analysis.parsed_info.normalized_url,
        domain: analysis.parsed_info.domain,
        hostname: analysis.parsed_info.hostname,
        prediction: analysis.prediction,
        risk_score: analysis.risk_score,
        model_probability: analysis.model_probability,
        extracted_features: analysis.feature_details,
        suspicious_indicators: analysis.suspicious_indicators,
        model_name: analysis.model_name,
      });

      const savedRecord = getScanById(DB_PATH, scanId);
      if (!savedRecord) {
        res.status(500).json({ ok: false, error: 'Scan saved but could not be retrieved.' });
        return;
      }

      res.status(201).json({
        ok: true,
        scan: {
          ...savedRecord,
          model_version: analysis.model_version,
          analysis_method: analysis.analysis_method,
        },
      });
    } catch {
      res.status(500).json({ ok: false, error: 'Unable to complete URL analysis.' });
    }
  });

  app.post('/api/delete/:id', (req: Request, res: Response) => {
    if (!verifyMutationHeader(req, res)) return;
    const scanId = Number.parseInt(req.params.id, 10);
    if (!Number.isFinite(scanId) || scanId <= 0) {
      res.status(400).json({ ok: false, error: 'Invalid scan ID.' });
      return;
    }
    try {
      const deleted = deleteScan(DB_PATH, scanId);
      if (!deleted) {
        res.status(404).json({ ok: false, error: 'Scan record not found.' });
        return;
      }
      res.json({ ok: true, deleted_id: scanId });
    } catch {
      res.status(500).json({ ok: false, error: 'Unable to delete scan record.' });
    }
  });

  app.get('/api/model-info', (_req: Request, res: Response) => {
    try {
      res.json({ ok: true, metadata: getModelMetadata(MODEL_DIR) });
    } catch {
      res.status(500).json({ ok: false, error: 'Unable to read model metadata.' });
    }
  });

  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({ ok: true, service: 'phishing-url-analyzer' });
  });

  const distDir = path.resolve(__dirname, 'dist');
  const distIndex = path.join(distDir, 'index.html');
  const hasBuiltDist = fs.existsSync(distIndex);
  const useProdStatic =
    hasBuiltDist &&
    (process.env.NODE_ENV === 'production' || !process.argv.some((a) => a.startsWith('--port')));

  if (!useProdStatic) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(distIndex);
    });
  }

  function resolveServerPort(): number {
    for (let i = 0; i < process.argv.length; i += 1) {
      const arg = process.argv[i];
      if (arg.startsWith('--port=')) {
        const parsed = Number.parseInt(arg.slice('--port='.length), 10);
        if (Number.isFinite(parsed) && parsed > 0) return parsed;
      } else if (arg === '--port' && process.argv[i + 1]) {
        const parsed = Number.parseInt(process.argv[i + 1], 10);
        if (Number.isFinite(parsed) && parsed > 0) return parsed;
      }
    }
    const envPort = Number.parseInt(process.env.PORT || '', 10);
    if (Number.isFinite(envPort) && envPort > 0) return envPort;
    return 3000;
  }

  const port = resolveServerPort();
  app.listen(port, '0.0.0.0', () => {
    console.log(`Server listening on http://0.0.0.0:${port}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
