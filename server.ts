import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import { createServer as createViteServer } from 'vite';
import { db, hashPassword, hashSessionToken, initDatabase, verifyPassword } from './server/db.ts';

interface AuthUser {
  id: string;
  name: string;
  email: string;
  favoriteLeague: string;
}

interface AuthedRequest extends Request {
  user?: AuthUser;
  tokenHash?: string;
}

initDatabase();

const app = express();
app.use(express.json({ limit: '64kb' }));

const SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 7; // 7 days

function extractBearerToken(req: Request): string | null {
  const header = req.headers.authorization;
  if (!header || typeof header !== 'string') return null;
  if (!header.startsWith('Bearer ')) return null;
  const token = header.slice(7).trim();
  if (!token || token.length > 256) return null;
  return token;
}

function getAuthenticatedUser(req: Request): { user: AuthUser; tokenHash: string } | null {
  const token = extractBearerToken(req);
  if (!token) return null;
  const tokenHash = hashSessionToken(token);
  const now = Date.now();
  const row = db
    .prepare(
      `SELECT u.id, u.name, u.email, u.favorite_league, s.expires_at
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ?`
    )
    .get(tokenHash) as
    | { id: string; name: string; email: string; favorite_league: string; expires_at: number }
    | undefined;

  if (!row) return null;
  if (row.expires_at < now) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
    return null;
  }

  return {
    tokenHash,
    user: {
      id: row.id,
      name: row.name,
      email: row.email,
      favoriteLeague: row.favorite_league,
    },
  };
}

function requireAuth(req: AuthedRequest, res: Response, next: NextFunction) {
  const auth = getAuthenticatedUser(req);
  if (!auth) {
    res.status(401).json({ error: 'يرجى تسجيل الدخول أولاً لإتمام هذا الإجراء.' });
    return;
  }
  req.user = auth.user;
  req.tokenHash = auth.tokenHash;
  next();
}

function parseMatchRow(row: Record<string, unknown>) {
  return {
    id: String(row.id),
    league_id: String(row.league_id),
    home_team: String(row.home_team),
    away_team: String(row.away_team),
    home_score: Number(row.home_score),
    away_score: Number(row.away_score),
    status: String(row.status) as 'live' | 'upcoming' | 'finished',
    minute: row.minute === null || row.minute === undefined ? null : Number(row.minute),
    kickoff_iso: String(row.kickoff_iso),
    kickoff_display: String(row.kickoff_display),
    stadium: String(row.stadium),
    broadcaster: String(row.broadcaster),
    commentator: String(row.commentator),
    round_label: String(row.round_label),
    goals: JSON.parse(String(row.goals_json || '[]')),
    lineups: JSON.parse(String(row.lineups_json || '{}')),
  };
}

// Health check
app.get('/api/health', (_req, res) => {
  res.json({ ok: true });
});

// Auth routes
app.post('/api/auth/register', (req, res) => {
  const rawName = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
  const rawEmail = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  const rawPassword = typeof req.body?.password === 'string' ? req.body.password : '';
  const favoriteLeague = typeof req.body?.favoriteLeague === 'string' ? req.body.favoriteLeague.trim() : 'egypt';

  if (rawName.length < 2 || rawName.length > 60) {
    res.status(400).json({ error: 'يجب أن يتراوح الاسم بين حرفين و60 حرفاً.' });
    return;
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(rawEmail) || rawEmail.length > 120) {
    res.status(400).json({ error: 'يرجى إدخال بريد إلكتروني صحيح.' });
    return;
  }
  if (rawPassword.length < 6 || rawPassword.length > 128) {
    res.status(400).json({ error: 'كلمة المرور يجب أن لا تقل عن 6 أحرف.' });
    return;
  }

  const leagueExists = db.prepare('SELECT id FROM leagues WHERE id = ?').get(favoriteLeague);
  const safeLeague = leagueExists ? favoriteLeague : 'egypt';

  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(rawEmail);
  if (existing) {
    res.status(409).json({ error: 'هذا البريد الإلكتروني مسجل بالفعل.' });
    return;
  }

  const userId = `usr_${crypto.randomUUID()}`;
  const passwordHash = hashPassword(rawPassword);
  const createdAt = new Date().toISOString();

  db.prepare(
    'INSERT INTO users (id, name, email, password_hash, favorite_league, created_at) VALUES (?, ?, ?, ?, ?, ?)'
  ).run(userId, rawName, rawEmail, passwordHash, safeLeague, createdAt);

  const token = crypto.randomBytes(32).toString('hex');
  const tokenHash = hashSessionToken(token);
  db.prepare(
    'INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)'
  ).run(tokenHash, userId, Date.now() + SESSION_TTL_MS, createdAt);

  res.status(201).json({
    token,
    user: {
      id: userId,
      name: rawName,
      email: rawEmail,
      favoriteLeague: safeLeague,
    },
  });
});

app.post('/api/auth/login', (req, res) => {
  const rawEmail = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  const rawPassword = typeof req.body?.password === 'string' ? req.body.password : '';

  if (!rawEmail || !rawPassword) {
    res.status(400).json({ error: 'يرجى إدخال البريد الإلكتروني وكلمة المرور.' });
    return;
  }

  const user = db
    .prepare('SELECT id, name, email, password_hash, favorite_league FROM users WHERE email = ?')
    .get(rawEmail) as
    | { id: string; name: string; email: string; password_hash: string; favorite_league: string }
    | undefined;

  if (!user || !verifyPassword(rawPassword, user.password_hash)) {
    res.status(401).json({ error: 'البريد الإلكتروني أو كلمة المرور غير صحيحة.' });
    return;
  }

  const token = crypto.randomBytes(32).toString('hex');
  const tokenHash = hashSessionToken(token);
  db.prepare(
    'INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)'
  ).run(tokenHash, user.id, Date.now() + SESSION_TTL_MS, new Date().toISOString());

  res.json({
    token,
    user: {
      id: user.id,
      name: user.name,
      email: user.email,
      favoriteLeague: user.favorite_league,
    },
  });
});

app.post('/api/auth/logout', requireAuth, (req: AuthedRequest, res) => {
  if (req.tokenHash) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(req.tokenHash);
  }
  res.json({ ok: true });
});

app.get('/api/auth/me', requireAuth, (req: AuthedRequest, res) => {
  res.json({ user: req.user });
});

// Football data endpoints
app.get('/api/overview', (_req, res) => {
  const leagues = db.prepare('SELECT * FROM leagues ORDER BY sort_order ASC').all();
  const matchRows = db.prepare('SELECT * FROM matches ORDER BY kickoff_iso ASC').all() as Record<string, unknown>[];
  const matches = matchRows.map(parseMatchRow);
  const standings = db.prepare('SELECT * FROM standings ORDER BY league_id ASC, position ASC').all();
  const scorers = db.prepare('SELECT * FROM top_scorers ORDER BY goals DESC, assists DESC').all();
  const news = db.prepare('SELECT * FROM news').all();
  const transfers = db.prepare('SELECT * FROM transfers').all();

  res.json({
    leagues,
    matches,
    standings,
    scorers,
    news,
    transfers,
  });
});

app.get('/api/leagues', (_req, res) => {
  const leagues = db.prepare('SELECT * FROM leagues ORDER BY sort_order ASC').all();
  res.json({ leagues });
});

app.get('/api/leagues/:leagueId', (req, res) => {
  const leagueId = req.params.leagueId;
  if (!/^[a-z0-9_-]{2,32}$/.test(leagueId)) {
    res.status(400).json({ error: 'معرف الدوري غير صالح.' });
    return;
  }

  const league = db.prepare('SELECT * FROM leagues WHERE id = ?').get(leagueId);
  if (!league) {
    res.status(404).json({ error: 'الدوري غير موجود.' });
    return;
  }

  const standings = db
    .prepare('SELECT * FROM standings WHERE league_id = ? ORDER BY position ASC')
    .all(leagueId);
  const matchRows = db
    .prepare('SELECT * FROM matches WHERE league_id = ? ORDER BY kickoff_iso ASC')
    .all(leagueId) as Record<string, unknown>[];
  const scorers = db
    .prepare('SELECT * FROM top_scorers WHERE league_id = ? ORDER BY goals DESC, assists DESC')
    .all(leagueId);
  const news = db.prepare('SELECT * FROM news WHERE league_id = ?').all(leagueId);
  const transfers = db.prepare('SELECT * FROM transfers WHERE league_id = ?').all(leagueId);

  res.json({
    league,
    standings,
    matches: matchRows.map(parseMatchRow),
    scorers,
    news,
    transfers,
  });
});

app.get('/api/matches', (req, res) => {
  const leagueId = typeof req.query.leagueId === 'string' ? req.query.leagueId.trim() : '';
  const status = typeof req.query.status === 'string' ? req.query.status.trim() : '';

  let rows: Record<string, unknown>[];
  if (leagueId && status) {
    rows = db
      .prepare('SELECT * FROM matches WHERE league_id = ? AND status = ? ORDER BY kickoff_iso ASC')
      .all(leagueId, status) as Record<string, unknown>[];
  } else if (leagueId) {
    rows = db
      .prepare('SELECT * FROM matches WHERE league_id = ? ORDER BY kickoff_iso ASC')
      .all(leagueId) as Record<string, unknown>[];
  } else if (status) {
    rows = db
      .prepare('SELECT * FROM matches WHERE status = ? ORDER BY kickoff_iso ASC')
      .all(status) as Record<string, unknown>[];
  } else {
    rows = db.prepare('SELECT * FROM matches ORDER BY kickoff_iso ASC').all() as Record<string, unknown>[];
  }

  res.json({ matches: rows.map(parseMatchRow) });
});

app.get('/api/matches/:matchId', (req, res) => {
  const matchId = req.params.matchId;
  if (!/^[a-zA-Z0-9_-]{2,40}$/.test(matchId)) {
    res.status(400).json({ error: 'معرف المباراة غير صالح.' });
    return;
  }
  const row = db.prepare('SELECT * FROM matches WHERE id = ?').get(matchId) as Record<string, unknown> | undefined;
  if (!row) {
    res.status(404).json({ error: 'المباراة غير موجودة.' });
    return;
  }
  res.json({ match: parseMatchRow(row) });
});

// Comments routes (persistent SQLite storage)
app.get('/api/comments', (req, res) => {
  const targetType = typeof req.query.targetType === 'string' ? req.query.targetType.trim() : '';
  const targetId = typeof req.query.targetId === 'string' ? req.query.targetId.trim() : '';

  if (!['match', 'news', 'transfer'].includes(targetType) || !/^[a-zA-Z0-9_-]{2,50}$/.test(targetId)) {
    res.status(400).json({ error: 'بيانات استعلام التعليقات غير صالحة.' });
    return;
  }

  const comments = db
    .prepare(
      `SELECT id, target_type, target_id, user_id, author_name, body, created_at
       FROM comments
       WHERE target_type = ? AND target_id = ?
       ORDER BY created_at DESC
       LIMIT 100`
    )
    .all(targetType, targetId);

  res.json({ comments });
});

app.post('/api/comments', requireAuth, (req: AuthedRequest, res) => {
  const targetType = typeof req.body?.targetType === 'string' ? req.body.targetType.trim() : '';
  const targetId = typeof req.body?.targetId === 'string' ? req.body.targetId.trim() : '';
  const body = typeof req.body?.body === 'string' ? req.body.body.trim() : '';

  if (!['match', 'news', 'transfer'].includes(targetType) || !/^[a-zA-Z0-9_-]{2,50}$/.test(targetId)) {
    res.status(400).json({ error: 'المحتوى المستهدف غير صالح.' });
    return;
  }
  if (body.length < 2 || body.length > 500) {
    res.status(400).json({ error: 'يجب أن يتراوح التعليق بين حرفين و500 حرف.' });
    return;
  }

  // Verify target exists
  const tableMap: Record<string, string> = {
    match: 'matches',
    news: 'news',
    transfer: 'transfers',
  };
  const targetTable = tableMap[targetType];
  const targetExists = db.prepare(`SELECT id FROM ${targetTable} WHERE id = ?`).get(targetId);
  if (!targetExists) {
    res.status(404).json({ error: 'المحتوى المطلوب غير موجود.' });
    return;
  }

  const commentId = `cmt_${crypto.randomUUID()}`;
  const createdAt = new Date().toISOString();

  db.prepare(
    `INSERT INTO comments (id, target_type, target_id, user_id, author_name, body, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).run(commentId, targetType, targetId, req.user!.id, req.user!.name, body, createdAt);

  res.status(201).json({
    comment: {
      id: commentId,
      target_type: targetType,
      target_id: targetId,
      user_id: req.user!.id,
      author_name: req.user!.name,
      body,
      created_at: createdAt,
    },
  });
});

app.delete('/api/comments/:commentId', requireAuth, (req: AuthedRequest, res) => {
  const commentId = req.params.commentId;
  if (!/^cmt_[a-zA-Z0-9-]+$/.test(commentId)) {
    res.status(400).json({ error: 'معرف التعليق غير صالح.' });
    return;
  }

  const existing = db.prepare('SELECT id, user_id FROM comments WHERE id = ?').get(commentId) as
    | { id: string; user_id: string }
    | undefined;

  if (!existing) {
    res.status(404).json({ error: 'التعليق غير موجود.' });
    return;
  }
  if (existing.user_id !== req.user!.id) {
    res.status(403).json({ error: 'لا يمكنك حذف تعليق لا يخص حسابك.' });
    return;
  }

  db.prepare('DELETE FROM comments WHERE id = ?').run(commentId);
  res.json({ ok: true });
});

async function startServer() {
  const port = Number(process.env.PORT || 3000);
  const isProd = process.env.NODE_ENV === 'production';

  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(port, '0.0.0.0', () => {
    console.log(`Love Football server running on http://0.0.0.0:${port}`);
  });
}

startServer();
