// SQLite storage. One file, write-ahead logging, no external database needed.
import { DatabaseSync } from 'node:sqlite';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';

export const DATA = process.env.DATA_DIR || './data';
export const BLOBS = join(DATA, 'blobs');
mkdirSync(BLOBS, { recursive: true });
export const db = new DatabaseSync(join(DATA, 'flimmer.db'));
db.exec(`
PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000; PRAGMA secure_delete=ON;
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL, nick TEXT NOT NULL, pic TEXT NOT NULL DEFAULT '', mood TEXT NOT NULL DEFAULT '', lang TEXT NOT NULL DEFAULT 'en',
  pub TEXT NOT NULL, salt TEXT NOT NULL, auth TEXT NOT NULL, wrapped TEXT NOT NULL, rauth TEXT NOT NULL, rwrapped TEXT NOT NULL, prefs TEXT, created INTEGER NOT NULL, suspended TEXT);
CREATE TABLE IF NOT EXISTS sessions(hash TEXT PRIMARY KEY, uid TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, created INTEGER NOT NULL, seen INTEGER NOT NULL, ua TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS pairs(a TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, b TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, fa INTEGER DEFAULT 0, fb INTEGER DEFAULT 0, ba INTEGER DEFAULT 0, bb INTEGER DEFAULT 0,
  eby TEXT, ek TEXT, ets INTEGER, est INTEGER DEFAULT 0, da TEXT, db TEXT, c TEXT, n INTEGER DEFAULT 0, PRIMARY KEY(a,b));
CREATE INDEX IF NOT EXISTS pairs_b ON pairs(b);
CREATE TABLE IF NOT EXISTS blobs(id TEXT PRIMARY KEY, a TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, size INTEGER NOT NULL, ts INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS messages(id TEXT PRIMARY KEY, a TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, b TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, k TEXT NOT NULL, ts INTEGER NOT NULL, st INTEGER DEFAULT 0, ots INTEGER, saved INTEGER DEFAULT 0, iv TEXT NOT NULL, ct TEXT NOT NULL, blob TEXT);
CREATE INDEX IF NOT EXISTS messages_a ON messages(a); CREATE INDEX IF NOT EXISTS messages_b ON messages(b); CREATE INDEX IF NOT EXISTS messages_blob ON messages(blob);
CREATE TABLE IF NOT EXISTS stories(id TEXT PRIMARY KEY, a TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, ts INTEGER NOT NULL, k TEXT NOT NULL, blob TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS story_keys(story TEXT NOT NULL REFERENCES stories(id) ON DELETE CASCADE, uid TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, iv TEXT NOT NULL, ct TEXT NOT NULL, PRIMARY KEY(story,uid));
CREATE INDEX IF NOT EXISTS story_keys_u ON story_keys(uid);
CREATE TABLE IF NOT EXISTS views(story TEXT NOT NULL REFERENCES stories(id) ON DELETE CASCADE, v TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, ts INTEGER NOT NULL, PRIMARY KEY(story,v));
CREATE TABLE IF NOT EXISTS memories(id TEXT PRIMARY KEY, a TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, ts INTEGER NOT NULL, iv TEXT NOT NULL, ct TEXT NOT NULL, blob TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS memories_a ON memories(a);
CREATE TABLE IF NOT EXISTS push(endpoint TEXT PRIMARY KEY, uid TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, sub TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS reports(id TEXT PRIMARY KEY, reporter TEXT, about TEXT, reason TEXT NOT NULL, note TEXT NOT NULL, evidence TEXT, ts INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'open', decision TEXT, decided INTEGER);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);
`);
for (const [t, c] of [['users', 'email TEXT'], ['users', 'keyed INTEGER'], ['stories', 'circle TEXT'], ['stories', 'till INTEGER'], ['messages', 'till INTEGER']]) try { db.exec(`ALTER TABLE ${t} ADD COLUMN ${c}`); } catch (e) { if (!/duplicate column/.test(e.message)) throw e; }
db.exec('CREATE TABLE IF NOT EXISTS codes(uid TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, kind TEXT NOT NULL, hash TEXT NOT NULL, email TEXT NOT NULL, exp INTEGER NOT NULL, tries INTEGER DEFAULT 0, PRIMARY KEY(uid,kind))');
// a circle is 2 to 12 people who share one evening sky; st 0 = invited, 1 = member
db.exec(`CREATE TABLE IF NOT EXISTS circles(id TEXT PRIMARY KEY, name TEXT NOT NULL, mark TEXT NOT NULL, owner TEXT NOT NULL, tz TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS members(circle TEXT NOT NULL REFERENCES circles(id) ON DELETE CASCADE, uid TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, st INTEGER NOT NULL, ts INTEGER NOT NULL, PRIMARY KEY(circle,uid)); CREATE INDEX IF NOT EXISTS members_u ON members(uid); CREATE INDEX IF NOT EXISTS stories_c ON stories(circle);`);
db.exec('CREATE TABLE IF NOT EXISTS passkeys(id TEXT PRIMARY KEY, uid TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, pub TEXT NOT NULL, counter INTEGER NOT NULL, wrapped TEXT NOT NULL, name TEXT NOT NULL, created INTEGER NOT NULL)');
const cache = new Map();
const st = s => cache.get(s) || (cache.set(s, db.prepare(s)), cache.get(s));
export const get = (s, ...p) => st(s).get(...p);
export const all = (s, ...p) => st(s).all(...p);
export const run = (s, ...p) => st(s).run(...p);
export const tx = f => { db.exec('BEGIN IMMEDIATE'); try { const r = f(); db.exec('COMMIT'); return r; } catch (e) { db.exec('ROLLBACK'); throw e; } };
