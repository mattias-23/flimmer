// Flimmer server: accounts, friends, encrypted messages, media, stories, push and live updates.
// The server never receives a password, a private key or readable content (except what a user attaches to a report).
import http from 'node:http';
import { createHash, randomBytes, randomInt, scryptSync, timingSafeEqual } from 'node:crypto';
import { createReadStream, createWriteStream, existsSync, readFileSync, readdirSync, rmSync, statSync } from 'node:fs';
import { extname, join, normalize } from 'node:path';
import { pipeline } from 'node:stream/promises';
import { Transform } from 'node:stream';
import { WebSocketServer } from 'ws';
import * as webpush from 'web-push';
import { generateAuthenticationOptions, generateRegistrationOptions, verifyAuthenticationResponse, verifyRegistrationResponse } from '@simplewebauthn/server';
import { all, BLOBS, get, run, tx } from './db.js';
import { mailOn, sendMail } from './mail.js';

const PORT = +process.env.PORT || 8080, ORIGIN = process.env.ORIGIN || '', SECURE = ORIGIN.startsWith('https:'), PROXY = process.env.TRUST_PROXY === '1';
const MIN_AGE = Math.max(13, +process.env.MIN_AGE || 16), MAX_BLOB = (+process.env.MAX_MEDIA_MB || 25) * 1048576, QUOTA = (+process.env.USER_QUOTA_MB || 1000) * 1048576;
const INVITE = (process.env.INVITE_CODE || '').trim().toLowerCase(), CONTACT = process.env.CONTACT_EMAIL || '', DAY = 864e5, HOUR = 36e5, PUB = join(import.meta.dirname, 'public');
const id = () => randomBytes(12).toString('hex'), sha = s => createHash('sha256').update(s).digest('hex'), now = () => Date.now();
class Err extends Error { constructor(code, status = 400) { super(code); this.status = status; } }
const need = (ok, code = 'bad_request', status = 400) => { if (!ok) throw new Err(code, status); };
const str = (v, max, min = 0) => { need(typeof v === 'string' && v.length <= max && v.length >= min); return v; };
const b64 = (v, max, min = 1) => { str(v, max, min); need(/^[A-Za-z0-9+/]*={0,2}$/.test(v)); return v; };
const box = (o, max) => { need(o && typeof o === 'object'); return { iv: b64(o.iv, 24, 16), ct: b64(o.ct, max) }; };
const meta = (k, make) => { const r = get('SELECT v FROM meta WHERE k=?', k); if (r) return JSON.parse(r.v); const v = make(); run('INSERT INTO meta VALUES(?,?)', k, JSON.stringify(v)); return v; };
const VAPID = meta('vapid', () => webpush.generateVAPIDKeys()), PEPPER = meta('pepper', () => randomBytes(32).toString('hex'));
if (CONTACT) webpush.setVapidDetails('mailto:' + CONTACT, VAPID.publicKey, VAPID.privateKey);

const hash = v => { const s = randomBytes(16); return s.toString('hex') + ':' + scryptSync(v, s, 32).toString('hex'); };
const same = (v, h) => { const [s, k] = h.split(':'); return timingSafeEqual(scryptSync(v, Buffer.from(s, 'hex'), 32), Buffer.from(k, 'hex')); };
const NOHASH = hash('x');

/* rate limits, in memory */
const buckets = new Map();
const limit = (key, n, ms) => { const t = now(); let b = buckets.get(key); if (!b || b.t < t) buckets.set(key, b = { n: 0, t: t + ms }); need(++b.n <= n, 'slow_down', 429); };
setInterval(() => { const t = now(); for (const [k, b] of buckets) if (b.t < t) buckets.delete(k); }, 6e4).unref();
const ipOf = q => PROXY ? String(q.headers['x-forwarded-for'] || '').split(',').pop().trim() || q.socket.remoteAddress : q.socket.remoteAddress;

/* sessions */
const CK = SECURE ? '__Host-flimmer' : 'flimmer';
const cookie = (v, age) => `${CK}=${v}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${age}${SECURE ? '; Secure' : ''}`;
const sessionOf = q => { const m = (q.headers.cookie || '').match(new RegExp('(?:^|; )' + CK + '=([a-f0-9]{64})')); if (!m) return null; const h = sha(m[1]), s = get('SELECT s.hash,s.uid,s.seen,u.suspended FROM sessions s JOIN users u ON u.id=s.uid WHERE s.hash=?', h); if (!s || s.suspended || now() - s.seen > 90 * DAY) return null; if (now() - s.seen > HOUR) run('UPDATE sessions SET seen=? WHERE hash=?', now(), h); return s; };
const login = (q, r, uid) => { const t = randomBytes(32).toString('hex'); run('INSERT INTO sessions VALUES(?,?,?,?,?)', sha(t), uid, now(), now(), String(q.headers['user-agent'] || '').slice(0, 200)); r.setHeader('Set-Cookie', cookie(t, 90 * 86400)); };
const originOk = q => { const o = q.headers.origin; if (!o) return false; try { return ORIGIN ? o === ORIGIN : new URL(o).host === q.headers.host; } catch { return false; } };

/* pairs */
const ord = (x, y) => x < y ? [x, y] : [y, x];
const pair = (x, y) => get('SELECT * FROM pairs WHERE a=? AND b=?', ...ord(x, y));
const mkPair = (x, y) => { run('INSERT OR IGNORE INTO pairs(a,b) VALUES(?,?)', ...ord(x, y)); return pair(x, y); };
const friends = (x, y) => { if (x === y) return true; const p = pair(x, y); return !!(p && p.fa && p.fb && !p.ba && !p.bb); };
const friendIds = u => all('SELECT a,b FROM pairs WHERE (a=? OR b=?) AND fa=1 AND fb=1 AND ba=0 AND bb=0', u, u).map(p => p.a === u ? p.b : p.a);

/* blobs: encrypted files on disk, removed when nothing refers to them */
const file = b => join(BLOBS, b);
const drop = b => { if (!b) return; if (get('SELECT 1 x FROM messages WHERE blob=? UNION SELECT 1 FROM stories WHERE blob=? UNION SELECT 1 FROM memories WHERE blob=?', b, b, b)) return; run('DELETE FROM blobs WHERE id=?', b); rmSync(file(b), { force: true }); };
const ownBlob = (b, u) => { str(b, 24, 24); need(get('SELECT 1 x FROM blobs WHERE id=? AND a=?', b, u), 'gone', 404); return b; };
const dropMsg = m => { run('DELETE FROM messages WHERE id=?', m.id); drop(m.blob); };
const dropStory = s => { run('DELETE FROM stories WHERE id=?', s.id); drop(s.blob); };

/* circles and evenings: a light glows until the next 6 in the morning that is at least 4 hours away */
const zone = v => { try { new Intl.DateTimeFormat('en', { timeZone: str(v, 60, 1) }); return v; } catch { return 'Europe/Rome'; } };
const morning = tz => { const f = new Intl.DateTimeFormat('en-GB', { timeZone: tz, hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }); let t = Math.ceil((now() + 4 * HOUR) / 9e5) * 9e5; for (let i = 0; i < 100 && f.format(t) !== '06:00'; i++) t += 9e5; return t; };
const member = (c, u) => !!get('SELECT 1 x FROM members WHERE circle=? AND uid=? AND st=1', c, u);
const crew = c => all('SELECT uid FROM members WHERE circle=? AND st=1', c).map(m => m.uid);
const apart = (x, y) => { const p = x !== y && pair(x, y); return !!(p && (p.ba || p.bb)); };
const canSee = (s, me) => !!(s && s.circle && s.till > now() && member(s.circle, me) && member(s.circle, s.a) && !apart(me, s.a));
const quit = (c, u) => { for (const s of all('SELECT * FROM stories WHERE circle=? AND a=?', c, u)) dropStory(s); run('DELETE FROM story_keys WHERE uid=? AND story IN (SELECT id FROM stories WHERE circle=?)', u, c); run('DELETE FROM members WHERE circle=? AND uid=?', c, u); const next = get('SELECT uid FROM members WHERE circle=? AND st=1 ORDER BY ts LIMIT 1', c); if (!next) { for (const s of all('SELECT * FROM stories WHERE circle=?', c)) dropStory(s); run('DELETE FROM circles WHERE id=?', c); } else run('UPDATE circles SET owner=? WHERE id=? AND owner=?', next.uid, c, u); };
const mark = v => { const s = str(v, 16, 1); need(/^\p{Emoji}[\p{Emoji}\p{M}\u200d\ufe0f]*$/u.test(s)); return s; };

/* live connections and push */
const socks = new Map();
const tell = (u, m) => { const s = socks.get(u); if (s) { const d = JSON.stringify(m); for (const w of s) if (w.readyState === 1) w.send(d); } };
const nudge = (...us) => { for (const u of new Set(us)) tell(u, { t: 'sync' }); };
const TXT = { en: ['sent you a glim', 'sent a chat', 'sent a voice note', 'added you', 'sent a video', "invited you to a circle", "Your evening sky is lighting up: "], de: ['hat dir einen Glim geschickt', 'hat dir geschrieben', 'hat eine Sprachnachricht geschickt', 'hat dich hinzugefügt', 'hat ein Video geschickt', "hat dich in einen Kreis eingeladen", "Euer Abendhimmel beginnt zu leuchten: "], it: ['ti ha inviato un glim', 'ti ha scritto', 'ha inviato un messaggio vocale', 'ti ha aggiunto', 'ha inviato un video', "ti ha invitato in un cerchio", "Il vostro cielo della sera si accende: "], fr: ["t'a envoyé un glim", "t'a écrit", 'a envoyé un message vocal', "t'a ajouté", 'a envoyé une vidéo', "t'a invité dans un cercle", "Votre ciel du soir s'illumine : "], es: ['te ha enviado un glim', 'te ha escrito', 'ha enviado una nota de voz', 'te ha añadido', 'ha enviado un vídeo', "te ha invitado a un círculo", "Vuestro cielo de la noche se enciende: "], pl: ['wysyła ci glim', 'pisze do ciebie', 'wysyła wiadomość głosową', 'dodaje cię do znajomych', 'wysyła film', "zaprasza cię do kręgu", "Wasze wieczorne niebo zaczyna świecić: "] };
const notify = (to, from, k, name = '') => { tell(to, { t: 'new', from, k, name }); if (!CONTACT || [...socks.get(to) || []].some(w => w.vis)) return; const u = get('SELECT lang FROM users WHERE id=?', to), f = get('SELECT nick FROM users WHERE id=?', from), i = ['glim', 'chat', 'voice', 'add', 'video', 'circle', 'light'].indexOf(k); const body = JSON.stringify({ title: 'Flimmer', body: k === 'light' ? (TXT[u.lang] || TXT.en)[6] + name : f.nick + ' ' + (TXT[u.lang] || TXT.en)[i], tag: k === 'light' ? 'sky' : from }); for (const p of all('SELECT * FROM push WHERE uid=?', to)) webpush.sendNotification(JSON.parse(p.sub), body, { TTL: 86400 }).catch(e => { if (e.statusCode === 404 || e.statusCode === 410) run('DELETE FROM push WHERE endpoint=?', p.endpoint); }); };

const delUser = u => { for (const m of all('SELECT circle FROM members WHERE uid=?', u)) { const c = crew(m.circle); quit(m.circle, u); nudge(...c); } const bs = all('SELECT id FROM blobs WHERE a=?', u), ps = all('SELECT a,b FROM pairs WHERE a=? OR b=?', u, u); run('DELETE FROM reports WHERE reporter=? AND status!=?', u, 'open'); run('UPDATE reports SET reporter=NULL WHERE reporter=?', u); run('DELETE FROM users WHERE id=?', u); for (const b of bs) rmSync(file(b.id), { force: true }); for (const w of socks.get(u) || []) w.close(); nudge(...ps.map(p => p.a === u ? p.b : p.a)); };
const lang = v => ['en', 'de', 'it', 'fr', 'es', 'pl'].includes(v) ? v : 'en';
const uname = v => { const s = str(v, 20, 3).toLowerCase(); need(/^[a-z0-9][a-z0-9._]{1,18}[a-z0-9]$/.test(s), 'bad_username'); return s; };
const nickOf = v => { const s = str(v, 40).replace(/[\p{Cc}\p{Cf}]/gu, c => c === '\u200d' ? c : '').trim(); need(s.length > 0 && s.length <= 24, 'bad_name'); return s; };
const wrapOk = o => JSON.stringify(box(o, 1000));
const pubOk = p => { need(p?.kty === 'EC' && p.crv === 'P-256' && /^[\w-]{43}$/.test(p.x) && /^[\w-]{43}$/.test(p.y)); return JSON.stringify({ kty: 'EC', crv: 'P-256', x: p.x, y: p.y }); };
const age = d => { need(/^\d{4}-\d\d-\d\d$/.test(d) && !isNaN(new Date(d)), 'bad_birthday'); const [y, m, dd] = d.split('-').map(Number), t = new Date(); let a = t.getUTCFullYear() - y; if (t.getUTCMonth() + 1 < m || (t.getUTCMonth() + 1 === m && t.getUTCDate() < dd)) a--; return a; };
const person = u => ({ id: u.id, username: u.username, nick: u.nick, pic: u.pic, mood: u.mood, pub: JSON.parse(u.pub), keyed: u.keyed || 0 });

/* passkeys: the phone proves who it is, and its PRF secret (never sent here) unlocks the private key */
const RP = q => { const o = ORIGIN || q.headers.origin; return { origin: o, id: new URL(o).hostname }; };
const chal = new Map(), putChal = (k, v) => { if (chal.size > 20000) chal.clear(); chal.set(k, { v, exp: now() + 3e5 }); }, takeChal = k => { const c = chal.get(k); chal.delete(k); return c && c.exp > now() ? c.v : null; };
setInterval(() => { const t = now(); for (const [k, c] of chal) if (c.exp < t) chal.delete(k); }, 6e4).unref();
const device = q => { const u = String(q.headers['user-agent'] || ''); return /iPhone/.test(u) ? 'iPhone' : /iPad/.test(u) ? 'iPad' : /Android/.test(u) ? 'Android' : /Mac/.test(u) ? 'Mac' : /Windows/.test(u) ? 'Windows' : 'Passkey'; };

/* one-time email codes: 8 digits, 15 minutes, 5 tries */
const newCode = (uid, kind, email) => { const c = String(randomInt(1e8)).padStart(8, '0'); run('INSERT OR REPLACE INTO codes VALUES(?,?,?,?,?,0)', uid, kind, hash(c), email, now() + 9e5); return c; };
const useCode = (uid, kind, code) => { const c = get('SELECT * FROM codes WHERE uid=? AND kind=?', uid, kind), v = String(code || '').replace(/\D/g, '').slice(0, 8); if (!c || c.exp < now() || c.tries >= 5) { same(v, NOHASH); return null; } run('UPDATE codes SET tries=tries+1 WHERE uid=? AND kind=?', uid, kind); if (!same(v, c.hash)) return null; run('DELETE FROM codes WHERE uid=? AND kind=?', uid, kind); return c.email; };
const mail = (...a) => sendMail(...a).catch(e => console.error(new Date().toISOString(), 'mail failed:', e.code || e.message));

/* ---------- open routes ---------- */
const open = {
  'GET /api/config': () => ({ minAge: MIN_AGE, push: CONTACT ? VAPID.publicKey : null, maxMedia: MAX_BLOB, contact: CONTACT, invite: !!INVITE, mail: mailOn }),
  'POST /api/pre': (d, q) => { limit('pre' + ipOf(q), 40, 6e5); const n = uname(d.username), u = get('SELECT salt FROM users WHERE username=?', n); return { salt: u ? u.salt : createHash('sha256').update(PEPPER + n).digest().subarray(0, 16).toString('base64') }; },
  'POST /api/signup': (d, q, r) => {
    limit('su' + ipOf(q), 20, HOUR); if (INVITE) need(typeof d.invite === 'string' && sha(d.invite.trim().toLowerCase()) === sha(INVITE), 'bad_invite', 403); const n = uname(d.username), nick = nickOf(d.nick); need(d.terms === true, 'terms'); need(age(str(d.birthday, 10)) >= MIN_AGE, 'too_young', 403); // the date is checked here and not stored
    need(!get('SELECT 1 x FROM users WHERE username=?', n), 'taken', 409); const u = id();
    run('INSERT INTO users(id,username,nick,lang,pub,salt,auth,wrapped,rauth,rwrapped,created) VALUES(?,?,?,?,?,?,?,?,?,?,?)', u, n, nick, lang(d.lang), pubOk(d.pub), b64(d.salt, 24, 24), hash(b64(d.auth, 44, 44)), wrapOk(d.wrapped), hash(b64(d.rauth, 44, 44)), wrapOk(d.rwrapped), now()); login(q, r, u); return { ok: 1 };
  },
  'POST /api/login': (d, q, r) => { const n = uname(d.username); limit('li' + ipOf(q), 30, 6e5); limit('ln' + n, 10, 6e5); const u = get('SELECT * FROM users WHERE username=?', n), ok = same(b64(d.auth, 44, 44), u ? u.auth : NOHASH); need(u && ok, 'wrong_login', 401); if (u.suspended) throw new Err('suspended', 403); login(q, r, u.id); return { wrapped: JSON.parse(u.wrapped) }; },
  'POST /api/reset': (d, q) => { need(mailOn, 'not_found', 404); const n = uname(d.username); limit('rs' + ipOf(q), 10, HOUR); const u = get('SELECT id,email,lang,suspended FROM users WHERE username=?', n); let sent = false; try { if (u?.email && !u.suspended) { limit('rm' + u.id, 4, HOUR); sent = true; } } catch { } if (sent) mail(u.email, 'reset', u.lang, newCode(u.id, 'reset', u.email)); else hash('x'); return { ok: 1 }; }, // the same answer whether or not the account or its email exists
  'POST /api/reset/finish': (d, q, r) => { // new keys: whatever was encrypted with the old ones cannot be opened again, so it is deleted
    need(mailOn, 'not_found', 404); const n = uname(d.username); limit('rf' + ipOf(q), 20, HOUR); const pub = pubOk(d.pub), salt = b64(d.salt, 24, 24), auth = b64(d.auth, 44, 44), w = wrapOk(d.wrapped), ra = b64(d.rauth, 44, 44), rw = wrapOk(d.rwrapped), u = get('SELECT * FROM users WHERE username=?', n), to = u && !u.suspended && useCode(u.id, 'reset', d.code); need(to, 'wrong_mail_code', 401);
    const old = new Set([...all('SELECT id FROM blobs WHERE a=?', u.id).map(x => x.id), ...all('SELECT blob FROM messages WHERE b=? AND blob IS NOT NULL', u.id).map(x => x.blob)]);
    tx(() => { run('UPDATE users SET salt=?,auth=?,wrapped=?,rauth=?,rwrapped=?,pub=?,prefs=NULL,keyed=? WHERE id=?', salt, hash(auth), w, hash(ra), rw, pub, now(), u.id); run('DELETE FROM sessions WHERE uid=?', u.id); run('DELETE FROM push WHERE uid=?', u.id); run('DELETE FROM passkeys WHERE uid=?', u.id); run('DELETE FROM messages WHERE a=? OR b=?', u.id, u.id); run('UPDATE pairs SET eby=NULL WHERE a=? OR b=?', u.id, u.id); run('DELETE FROM stories WHERE a=?', u.id); run('DELETE FROM story_keys WHERE uid=?', u.id); run('DELETE FROM memories WHERE a=?', u.id); });
    for (const b of old) drop(b); for (const s of socks.get(u.id) || []) s.close(); login(q, r, u.id); nudge(...friendIds(u.id)); mail(to, 'done', u.lang, u.username); return { ok: 1 }; },
  'POST /api/passkey/start': async (d, q) => { limit('ps' + ipOf(q), 60, 6e5); const o = await generateAuthenticationOptions({ rpID: RP(q).id, userVerification: 'required' }), key = id(); putChal('l' + key, o.challenge); return { key, options: o }; },
  'POST /api/passkey/login': async (d, q, r) => {
    limit('pl' + ipOf(q), 30, 6e5); const c = takeChal('l' + str(d.key, 24, 24)), p = get('SELECT * FROM passkeys WHERE id=?', str(d.resp?.id, 1400)); need(c && p, 'wrong_passkey', 401); const rp = RP(q); let v;
    try { v = await verifyAuthenticationResponse({ response: d.resp, expectedChallenge: c, expectedOrigin: rp.origin, expectedRPID: rp.id, requireUserVerification: true, credential: { id: p.id, publicKey: new Uint8Array(Buffer.from(p.pub, 'base64')), counter: p.counter } }); } catch { } need(v?.verified, 'wrong_passkey', 401);
    if (get('SELECT suspended FROM users WHERE id=?', p.uid).suspended) throw new Err('suspended', 403); run('UPDATE passkeys SET counter=? WHERE id=?', v.authenticationInfo.newCounter, p.id); login(q, r, p.uid); return { wrapped: JSON.parse(p.wrapped) }; },
  'POST /api/recover': (d, q, r) => { const n = uname(d.username); limit('rc' + ipOf(q), 10, HOUR); limit('rn' + n, 10, HOUR); const u = get('SELECT * FROM users WHERE username=?', n), ok = same(b64(d.rauth, 44, 44), u ? u.rauth : NOHASH); need(u && ok, 'wrong_code', 401); if (!d.auth) return { rwrapped: JSON.parse(u.rwrapped) }; if (u.suspended) throw new Err('suspended', 403); run('UPDATE users SET salt=?,auth=?,wrapped=? WHERE id=?', b64(d.salt, 24, 24), hash(b64(d.auth, 44, 44)), wrapOk(d.wrapped), u.id); run('DELETE FROM sessions WHERE uid=?', u.id); for (const w of socks.get(u.id) || []) w.close(); login(q, r, u.id); return { ok: 1 }; },
};

/* ---------- signed-in routes ---------- */
const routes = {
  'POST /api/logout': (d, me, q, r, s) => { run('DELETE FROM sessions WHERE hash=?', s.hash); r.setHeader('Set-Cookie', cookie('', 0)); return { ok: 1 }; },
  'GET /api/sync': (d, me) => {
    const u = get('SELECT * FROM users WHERE id=?', me), ps = all('SELECT * FROM pairs WHERE a=? OR b=?', me, me);
    const seen = ps.filter(p => { const o = p.a === me ? 'b' : 'a', m = o === 'b' ? 'a' : 'b'; return p.a === p.b || (!p['b' + o] && !p['b' + m] && (p.fa || p.fb)); });
    const circles = all('SELECT c.*,m.st FROM members m JOIN circles c ON c.id=m.circle WHERE m.uid=? ORDER BY c.created', me).map(({ tz, created, ...c }) => ({ ...c, members: all('SELECT uid u,st FROM members WHERE circle=? ORDER BY ts', c.id).filter(m => !apart(me, m.u)) }));
    const people = [...new Set([...seen.map(p => p.a === me ? p.b : p.a), ...circles.flatMap(c => c.st ? c.members.map(m => m.u) : apart(me, c.owner) ? [] : [c.owner])])].filter(x => x !== me).map(x => get('SELECT * FROM users WHERE id=?', x)).map(person);
    const blocked = ps.filter(p => p.a === me ? p.ba : p.bb).map(p => get('SELECT id,username,nick FROM users WHERE id=?', p.a === me ? p.b : p.a));
    return { me: { ...person(u), lang: u.lang, email: u.email || '', passkeys: all('SELECT id,name,created FROM passkeys WHERE uid=? ORDER BY created', me), prefs: u.prefs ? JSON.parse(u.prefs) : null }, people, blocked,
      pairs: seen.map(p => ({ m: p.a === p.b ? [p.a] : [p.a, p.b], f: { [p.a]: !!p.fa, [p.b]: !!p.fb }, e: p.eby ? { by: p.eby, k: p.ek, ts: p.ets, st: p.est } : null })),
      messages: all('SELECT id,a,b,k,ts,st,saved,till,iv,ct FROM messages WHERE a=? OR b=? ORDER BY ts DESC LIMIT 1500', me, me),
      circles, lights: all('SELECT s.*,y.iv,y.ct FROM story_keys y JOIN stories s ON s.id=y.story WHERE y.uid=? AND s.till>?', me, now()).filter(s => canSee(s, me)).map(({ iv, ct, blob, ...s }) => ({ ...s, key: { iv, ct } })),
      seen: all('SELECT story FROM views WHERE v=?', me).map(v => v.story), views: all('SELECT v.story s,v.v FROM views v JOIN stories s ON s.id=v.story WHERE s.a=?', me),
      memories: all('SELECT id,ts,iv,ct FROM memories WHERE a=? ORDER BY ts DESC LIMIT 1000', me), used: get('SELECT COALESCE(SUM(size),0) n FROM blobs WHERE a=?', me).n };
  },
  'PATCH /api/me': (d, me) => { if ('nick' in d) run('UPDATE users SET nick=? WHERE id=?', nickOf(d.nick), me); if ('pic' in d) { str(d.pic, 60000); need(d.pic === '' || /^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(d.pic)); run('UPDATE users SET pic=? WHERE id=?', d.pic, me); } if ('mood' in d) run('UPDATE users SET mood=? WHERE id=?', str(d.mood, 40), me); if ('lang' in d) run('UPDATE users SET lang=? WHERE id=?', lang(d.lang), me); if ('prefs' in d) run('UPDATE users SET prefs=? WHERE id=?', JSON.stringify(box(d.prefs, 100000)), me); if ('nick' in d || 'pic' in d || 'mood' in d) nudge(...friendIds(me)); nudge(me); return { ok: 1 }; },
  'POST /api/passkey/new': async (d, me, q) => { limit('pn' + me, 20, HOUR); const u = get('SELECT auth,username,nick FROM users WHERE id=?', me); need(same(b64(d.auth, 44, 44), u.auth), 'wrong_login', 403); const ks = all('SELECT id FROM passkeys WHERE uid=?', me); need(ks.length < 10, 'slow_down', 429); const o = await generateRegistrationOptions({ rpName: 'Flimmer', rpID: RP(q).id, userID: new Uint8Array(Buffer.from(me, 'hex')), userName: u.username, userDisplayName: u.nick, attestationType: 'none', excludeCredentials: ks, authenticatorSelection: { residentKey: 'required', userVerification: 'required' } }); putChal('n' + me, o.challenge); return { options: o }; },
  'POST /api/passkey': async (d, me, q) => { const c = takeChal('n' + me), rp = RP(q), w = wrapOk(d.wrapped); need(c, 'wrong_passkey', 401); let v; try { v = await verifyRegistrationResponse({ response: d.resp, expectedChallenge: c, expectedOrigin: rp.origin, expectedRPID: rp.id, requireUserVerification: true }); } catch { } need(v?.verified, 'wrong_passkey', 401); const k = v.registrationInfo.credential; run('INSERT INTO passkeys VALUES(?,?,?,?,?,?,?)', k.id, me, Buffer.from(k.publicKey).toString('base64'), k.counter, w, device(q), now()); nudge(me); return { ok: 1 }; },
  'DELETE /api/passkey': (d, me) => { run('DELETE FROM passkeys WHERE id=? AND uid=?', str(d.id, 1400), me); nudge(me); return { ok: 1 }; },
  'POST /api/email': (d, me) => { need(mailOn, 'not_found', 404); limit('em' + me, 6, HOUR); const u = get('SELECT auth,lang FROM users WHERE id=?', me); need(same(b64(d.auth, 44, 44), u.auth), 'wrong_login', 403); if (d.email === '') { run('UPDATE users SET email=NULL WHERE id=?', me); run('DELETE FROM codes WHERE uid=?', me); return { ok: 1 }; } const e = str(d.email, 200).trim(); need(/^[^\s@<>"',;:]+@[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(e), 'bad_email'); mail(e, 'verify', u.lang, newCode(me, 'verify', e)); return { ok: 1 }; },
  'POST /api/email/confirm': (d, me) => { limit('ec' + me, 20, HOUR); const e = useCode(me, 'verify', d.code); need(e, 'wrong_mail_code', 401); run('UPDATE users SET email=? WHERE id=?', e, me); return { ok: 1 }; },
  'POST /api/password': (d, me, q, r, s) => { limit('pw' + me, 10, HOUR); const u = get('SELECT auth FROM users WHERE id=?', me); need(same(b64(d.old, 44, 44), u.auth), 'wrong_login', 403); run('UPDATE users SET salt=?,auth=?,wrapped=? WHERE id=?', b64(d.salt, 24, 24), hash(b64(d.auth, 44, 44)), wrapOk(d.wrapped), me); run('DELETE FROM sessions WHERE uid=? AND hash!=?', me, s.hash); return { ok: 1 }; },
  'POST /api/find': (d, me) => { limit('fi' + me, 60, HOUR); const u = get('SELECT * FROM users WHERE username=? AND suspended IS NULL', uname(d.username)); if (!u || u.id === me) return { user: null }; const p = pair(me, u.id); if (p && (p.ba || p.bb)) return { user: null }; return { user: { id: u.id, username: u.username, nick: u.nick } }; }, // exact usernames only: nobody can browse or be suggested
  'POST /api/friend': (d, me) => {
    const o = str(d.id, 24, 24), v = d.do; need(o !== me && get('SELECT 1 x FROM users WHERE id=?', o), 'gone', 404); limit('fr' + me, 100, DAY); const p = mkPair(me, o), mine = p.a === me ? 'a' : 'b', their = mine === 'a' ? 'b' : 'a';
    if (v === 'add') { need(!p['b' + their] && !p['b' + mine], 'gone', 404); run(`UPDATE pairs SET f${mine}=1 WHERE a=? AND b=?`, p.a, p.b); if (!p['f' + mine]) notify(o, me, 'add'); }
    else if (v === 'remove' || v === 'block') { run(`UPDATE pairs SET fa=0,fb=0,n=0,eby=NULL${v === 'block' ? `,b${mine}=1` : ''} WHERE a=? AND b=?`, p.a, p.b); for (const m of all('SELECT id,blob FROM messages WHERE (a=? AND b=?) OR (a=? AND b=?)', me, o, o, me)) dropMsg(m); }
    else if (v === 'unblock') run(`UPDATE pairs SET b${mine}=0 WHERE a=? AND b=?`, p.a, p.b); else need(false);
    nudge(me, o); return { ok: 1 };
  },
  'POST /api/messages': (d, me) => {
    limit('ms' + me, 120, 6e4); need(Array.isArray(d.to) && d.to.length > 0 && d.to.length <= 50 && ['glim', 'chat', 'voice', 'video'].includes(d.k)); const blob = d.k === 'chat' ? null : ownBlob(d.blob, me), t = now(), sent = [], till = d.night === true && (d.k === 'glim' || d.k === 'video') ? morning(zone(d.tz)) : null;
    tx(() => { for (const x of d.to) { const o = str(x.id, 24, 24), c = box(x, 12000); if (!friends(me, o)) continue; run('INSERT INTO messages(id,a,b,k,ts,iv,ct,blob,till) VALUES(?,?,?,?,?,?,?,?,?)', id(), me, o, d.k, t, c.iv, c.ct, blob, till); const p = mkPair(me, o); run('UPDATE pairs SET eby=?,ek=?,ets=?,est=0 WHERE a=? AND b=?', me, d.k, t, p.a, p.b);
      sent.push(o); } });
    if (!sent.length) { drop(blob); need(false, 'not_friends', 403); } nudge(me, ...sent); for (const o of sent) if (o !== me) notify(o, me, d.k); return { sent: sent.length };
  },
  'POST /api/message': (d, me) => { const m = get('SELECT * FROM messages WHERE id=? AND (a=? OR b=?)', str(d.id, 24, 24), me, me); if (!m) return { ok: 1 };
    if (d.do === 'open' && m.b === me && !m.st) { run('UPDATE messages SET st=1,ots=? WHERE id=?', now(), m.id); const [a, b] = ord(m.a, m.b); run('UPDATE pairs SET est=1 WHERE a=? AND b=? AND eby=? AND ets<=?', a, b, m.a, m.ts); if ((m.k === 'glim' || m.k === 'video') && !(m.till > now())) { run('UPDATE messages SET blob=NULL WHERE id=?', m.id); drop(m.blob); } }
    else if (d.do === 'save') run('UPDATE messages SET saved=? WHERE id=?', d.saved ? 1 : 0, m.id); else if (d.do === 'drop') dropMsg(m); nudge(m.a, m.b); return { ok: 1 }; },
  'POST /api/circle': (d, me) => {
    limit('ci' + me, 60, HOUR); const v = d.do, ids = Array.isArray(d.ids) ? [...new Set(d.ids)].slice(0, 12).map(x => str(x, 24, 24)) : [];
    const invite = (c, name) => { need(ids.length > 0); need(get('SELECT COUNT(*) n FROM members WHERE circle=?', c).n + ids.length <= 12, 'circle_full'); for (const u of ids) { need(u !== me && friends(me, u), 'not_friends', 403); if (run('INSERT OR IGNORE INTO members VALUES(?,?,0,?)', c, u, now()).changes) notify(u, me, 'circle', name); } nudge(...ids); };
    if (v === 'new') { need(get('SELECT COUNT(*) n FROM members WHERE uid=? AND st=1', me).n < 20, 'circle_full'); const c = id(), name = nickOf(d.name); tx(() => { run('INSERT INTO circles VALUES(?,?,?,?,?,?)', c, name, mark(d.mark), me, zone(d.tz), now()); run('INSERT INTO members VALUES(?,?,1,?)', c, me, now()); invite(c, name); }); nudge(me); return { id: c }; }
    const c = get('SELECT * FROM circles WHERE id=?', str(d.id, 24, 24)), m = c && get('SELECT * FROM members WHERE circle=? AND uid=?', c.id, me); need(m, 'gone', 404); const all_ = all('SELECT uid FROM members WHERE circle=?', c.id).map(x => x.uid);
    if (v === 'join') run('UPDATE members SET st=1,ts=? WHERE circle=? AND uid=?', m.st ? m.ts : now(), c.id, me); else if (v === 'leave') quit(c.id, me);
    else { need(c.owner === me && m.st, 'not_found', 404); if (v === 'invite') invite(c.id, c.name); else if (v === 'kick') { const u = str(d.uid, 24, 24); need(u !== me); quit(c.id, u); } else if (v === 'name') run('UPDATE circles SET name=?,mark=? WHERE id=?', nickOf(d.name), mark(d.mark), c.id); else need(false); }
    nudge(...all_); return { ok: 1 };
  },
  'POST /api/lights': (d, me) => { // one light per person and evening in each circle: a new one replaces the old
    limit('st' + me, 60, HOUR); const b = ownBlob(d.blob, me), T = now(), tell_ = new Set([me]), first = []; need(['glim', 'video', 'voice', 'chat'].includes(d.k) && Array.isArray(d.to) && d.to.length > 0 && d.to.length <= 20);
    tx(() => { for (const x of d.to) { const c = get('SELECT * FROM circles WHERE id=?', str(x.id, 24, 24)); need(c && member(c.id, me), 'gone', 404); need(x.keys && typeof x.keys === 'object'); const us = crew(c.id), s = id(); if (!get('SELECT 1 x FROM stories WHERE circle=? AND till>?', c.id, T)) first.push([c.name, us]); for (const o of all('SELECT * FROM stories WHERE circle=? AND a=?', c.id, me)) if (o.blob !== b) dropStory(o); run('INSERT INTO stories(id,a,ts,k,blob,circle,till) VALUES(?,?,?,?,?,?,?)', s, me, T, d.k, b, c.id, morning(c.tz)); for (const u of us) if (!apart(me, u) && Object.hasOwn(x.keys, u)) { const k = box(x.keys[u], 200); run('INSERT INTO story_keys VALUES(?,?,?,?)', s, u, k.iv, k.ct); } us.forEach(u => tell_.add(u)); } });
    nudge(...tell_); for (const [name, us] of first) for (const u of us) if (u !== me && !apart(me, u)) notify(u, me, 'light', name); return { ok: 1 };
  },
  'POST /api/story': (d, me) => { const s = get('SELECT * FROM stories WHERE id=?', str(d.id, 24, 24)); if (!s) return { ok: 1 }; if (d.do === 'drop' && s.a === me) { const us = all('SELECT uid FROM story_keys WHERE story=?', s.id).map(x => x.uid); dropStory(s); nudge(...us); } else if (d.do === 'seen' && s.a !== me && canSee(s, me)) { run('INSERT OR IGNORE INTO views VALUES(?,?,?)', s.id, me, now()); nudge(s.a, me); } return { ok: 1 }; },
  'POST /api/memories': (d, me) => { const c = box(d, 500); run('INSERT INTO memories VALUES(?,?,?,?,?,?)', id(), me, now(), c.iv, c.ct, ownBlob(d.blob, me)); nudge(me); return { ok: 1 }; },
  'DELETE /api/memories': (d, me) => { const m = get('SELECT * FROM memories WHERE id=? AND a=?', str(d.id, 24, 24), me); if (m) { run('DELETE FROM memories WHERE id=?', m.id); drop(m.blob); } nudge(me); return { ok: 1 }; },
  'POST /api/push': (d, me) => { const e = str(d?.sub?.endpoint, 1000, 10), h = new URL(e); need(h.protocol === 'https:' && /(^|\.)(googleapis\.com|push\.apple\.com|mozilla\.com|windows\.com)$/.test(h.hostname)); if (d.off) run('DELETE FROM push WHERE endpoint=? AND uid=?', e, me); else run('INSERT OR REPLACE INTO push VALUES(?,?,?)', e, me, JSON.stringify({ endpoint: e, keys: { p256dh: str(d.sub.keys?.p256dh, 200), auth: str(d.sub.keys?.auth, 100) } })); return { ok: 1 }; },
  'POST /api/report': (d, me) => { limit('rp' + me, 20, DAY); const o = str(d.id, 24, 24); need(get('SELECT 1 x FROM users WHERE id=?', o), 'gone', 404); need(['minor', 'nudity', 'bullying', 'threat', 'hate', 'spam', 'illegal', 'other'].includes(d.reason)); const e = d.evidence ? str(d.evidence, 12e6) : null; if (e) need(/^data:(image\/jpeg|video\/(mp4|webm|quicktime));base64,[A-Za-z0-9+/=]+$/.test(e)); const r = id(); run('INSERT INTO reports(id,reporter,about,reason,note,evidence,ts) VALUES(?,?,?,?,?,?,?)', r, me, o, d.reason, str(d.note || '', 1000), e, now()); console.log(`report ${r} (${d.reason})`); return { ref: r }; },
  'GET /api/reports': (d, me) => ({ reports: all('SELECT id,reason,ts,status,decision,decided FROM reports WHERE reporter=? ORDER BY ts DESC LIMIT 50', me) }),
  'GET /api/export': (d, me, q, r) => { const u = get('SELECT id,username,nick,pic,mood,lang,email,created FROM users WHERE id=?', me); r.setHeader('Content-Disposition', 'attachment; filename="flimmer-data.json"'); return { exported: new Date().toISOString(), account: { ...u, created: new Date(u.created).toISOString() }, friends: friendIds(me).map(x => get('SELECT username,nick FROM users WHERE id=?', x)), messages: all('SELECT id,a,b,k,ts,st,saved FROM messages WHERE a=? OR b=?', me, me), circles: all('SELECT c.name FROM members m JOIN circles c ON c.id=m.circle WHERE m.uid=? AND m.st=1', me).map(c => c.name), lights: all('SELECT id,ts,k,till FROM stories WHERE a=?', me), memories: all('SELECT id,ts FROM memories WHERE a=?', me), sessions: all('SELECT created,seen,ua FROM sessions WHERE uid=?', me), reports: all('SELECT id,reason,note,ts,status,decision FROM reports WHERE reporter=?', me), note: 'Messages, stories and memories are end-to-end encrypted. Only your devices can read them, so this file lists them without their content.' }; },
  'DELETE /api/me': (d, me, q, r) => { limit('dl' + me, 10, HOUR); need(same(b64(d.auth, 44, 44), get('SELECT auth FROM users WHERE id=?', me).auth), 'wrong_login', 403); delUser(me); r.setHeader('Set-Cookie', cookie('', 0)); return { ok: 1 }; },
};
const canRead = (b, me) => !!(get('SELECT 1 x FROM messages WHERE blob=? AND ((b=? AND (st=0 OR k=? OR till>?)) OR (a=? AND k=?))', b, me, 'voice', now(), me, 'voice') || get('SELECT 1 x FROM memories WHERE blob=? AND a=?', b, me) || all('SELECT s.* FROM stories s JOIN story_keys y ON y.story=s.id WHERE s.blob=? AND y.uid=?', b, me).some(s => canSee(s, me)));
const blobFor = (kind, i, me) => { const r = kind === 'm' ? get('SELECT blob FROM messages WHERE id=? AND (a=? OR b=?)', i, me, me) : kind === 's' ? get('SELECT blob FROM stories WHERE id=?', i) : get('SELECT blob FROM memories WHERE id=? AND a=?', i, me); return r?.blob && canRead(r.blob, me) ? r.blob : null; };

/* ---------- http ---------- */
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css', '.json': 'application/json', '.webmanifest': 'application/manifest+json', '.png': 'image/png', '.svg': 'image/svg+xml' };
const HEAD = { 'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self' blob:" + (SECURE ? ' ' + ORIGIN.replace('https', 'wss') : '') + "; manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'", 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Permissions-Policy': 'camera=(self), microphone=(self), geolocation=()', 'Cross-Origin-Opener-Policy': 'same-origin', ...(SECURE && { 'Strict-Transport-Security': 'max-age=31536000' }) };
const readJson = async (q, max) => { let n = 0; const c = []; for await (const x of q) { n += x.length; need(n <= max, 'too_large', 413); c.push(x); } if (!n) return {}; try { const v = JSON.parse(Buffer.concat(c)); need(v && typeof v === 'object' && !Array.isArray(v)); return v; } catch (e) { throw e instanceof Err ? e : new Err('bad_request'); } };
const server = http.createServer(async (q, r) => {
  for (const k in HEAD) r.setHeader(k, HEAD[k]);
  try {
    const path = new URL(q.url, 'http://x').pathname, key = q.method + ' ' + path;
    if (path.startsWith('/api/')) {
      r.setHeader('Cache-Control', 'no-store'); limit('ip' + ipOf(q), 1200, 6e4); if (q.method !== 'GET') need(originOk(q), 'bad_origin', 403);
      let out; if (Object.hasOwn(open, key)) out = await open[key](q.method === 'GET' ? {} : await readJson(q, 1e5), q, r);
      else { const s = sessionOf(q); need(s, 'signed_out', 401); const me = s.uid;
        if (key === 'POST /api/blob') { limit('bl' + me, 200, HOUR); need(+q.headers['content-length'] > 0 && +q.headers['content-length'] <= MAX_BLOB + 64, 'too_large', 413); need(get('SELECT COALESCE(SUM(size),0) n FROM blobs WHERE a=?', me).n + +q.headers['content-length'] <= QUOTA, 'full', 507); const b = id(); let n = 0; try { await pipeline(q, new Transform({ transform(c, _, cb) { n += c.length; cb(n > MAX_BLOB + 64 ? new Err('too_large', 413) : null, c); } }), createWriteStream(file(b), { flags: 'wx' })); } catch (e) { rmSync(file(b), { force: true }); throw e; } run('INSERT INTO blobs VALUES(?,?,?,?)', b, me, n, now()); out = { blob: b }; }
        else if (q.method === 'GET' && /^\/api\/blob\/[msy]\/[a-f0-9]{24}$/.test(path)) { const [, , , k, i] = path.split('/'), b = blobFor(k, i, me); need(b && existsSync(file(b)), 'gone', 404); r.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': statSync(file(b)).size }); await pipeline(createReadStream(file(b)), r); return; }
        else { need(Object.hasOwn(routes, key), 'not_found', 404); out = await routes[key](q.method === 'GET' ? {} : await readJson(q, path === '/api/report' ? 13e6 : 9e5), me, q, r, s); } }
      r.writeHead(200, { 'Content-Type': 'application/json' }); r.end(JSON.stringify(out)); return;
    }
    if (path === '/healthz') { get('SELECT 1 x'); r.end('ok'); return; }
    need(q.method === 'GET' || q.method === 'HEAD', 'not_found', 404); let f = normalize(decodeURIComponent(path)).replace(/^(\.\.[/\\])+/, ''); if (f === '/') f = '/index.html'; f = join(PUB, f); if (!extname(f)) f += '.html'; need(f.startsWith(PUB) && existsSync(f) && statSync(f).isFile(), 'not_found', 404);
    const tag = '"' + statSync(f).mtimeMs.toString(36) + '"'; r.setHeader('ETag', tag); r.setHeader('Cache-Control', 'no-cache'); if (q.headers['if-none-match'] === tag) { r.writeHead(304); r.end(); return; } r.writeHead(200, { 'Content-Type': MIME[extname(f)] || 'application/octet-stream' }); if (q.method === 'HEAD') r.end(); else await pipeline(createReadStream(f), r);
  } catch (e) { if (r.headersSent) { r.destroy(); return; } const known = e instanceof Err || e instanceof URIError; if (!known && e.code !== 'ERR_STREAM_PREMATURE_CLOSE') console.error(new Date().toISOString(), e.message); r.writeHead(e.status || (known ? 400 : 500), { 'Content-Type': 'application/json', Connection: 'close' }); r.end(JSON.stringify({ error: e instanceof Err ? e.message : 'server' })); }
});

/* ---------- websocket: presence, typing, nudges ---------- */
const wss = new WebSocketServer({ noServer: true, maxPayload: 2048 });
server.on('upgrade', (q, s, h) => { const ses = q.url === '/ws' && originOk(q) ? sessionOf(q) : null; if (!ses) { s.end('HTTP/1.1 401 Unauthorized\r\n\r\n'); return; } wss.handleUpgrade(q, s, h, w => {
  const me = ses.uid; w.p = {}; w.vis = true; w.alive = true; if (!socks.has(me)) socks.set(me, new Set()); socks.get(me).add(w); const cast = p => { for (const f of friendIds(me)) tell(f, { t: 'here', id: me, p }); };
  cast(w.p); w.send(JSON.stringify({ t: 'all', here: Object.fromEntries(friendIds(me).filter(f => socks.has(f)).map(f => [f, [...socks.get(f)][0].p])) })); let n = 0, t = 0;
  w.on('message', d => { if (now() - t > 1000) { t = now(); n = 0; } if (++n > 15) return; try { const m = JSON.parse(d); if (m.t === 'at') { const o = typeof m.in === 'string' && friends(me, m.in) ? m.in : null; w.p = o ? { in: o, typing: !!m.typing } : {}; cast(w.p); } if (m.t === 'vis') w.vis = !!m.v; } catch { } });
  w.on('pong', () => { w.alive = true; }); w.on('error', () => { }); w.on('close', () => { const s = socks.get(me); s?.delete(w); if (!s?.size) { socks.delete(me); cast(null); } }); }); });
setInterval(() => { for (const w of wss.clients) { if (!w.alive) { w.terminate(); continue; } w.alive = false; w.ping(); } }, 30000).unref();

/* ---------- expiry: runs every 10 minutes ---------- */
export const sweep = () => { const t = now(); for (const s of all('SELECT * FROM stories WHERE COALESCE(till,ts+864e5)<?', t)) dropStory(s); for (const m of all('SELECT id,blob FROM messages WHERE st=1 AND blob IS NOT NULL AND till<?', t)) { run('UPDATE messages SET blob=NULL WHERE id=?', m.id); drop(m.blob); } for (const m of all("SELECT id,blob FROM messages WHERE (st=0 AND ts<?) OR (st=1 AND saved=0 AND ots<?)", t - 30 * DAY, t - DAY)) dropMsg(m);
  for (const b of all('SELECT id FROM blobs WHERE ts<?', t - HOUR)) drop(b.id); run('DELETE FROM sessions WHERE seen<?', t - 90 * DAY); run('DELETE FROM codes WHERE exp<?', t); run("UPDATE reports SET evidence=NULL WHERE status!='open' AND decided<?", t - 90 * DAY); run("DELETE FROM reports WHERE status!='open' AND decided<?", t - 365 * DAY); run('DELETE FROM pairs WHERE fa=0 AND fb=0 AND ba=0 AND bb=0');
  for (const f of readdirSync(BLOBS)) if (!get('SELECT 1 x FROM blobs WHERE id=?', f) && t - statSync(file(f)).mtimeMs > HOUR) rmSync(file(f), { force: true }); };
sweep(); setInterval(sweep, 6e5).unref();
server.requestTimeout = 12e4; server.listen(PORT, () => console.log(`Flimmer on http://localhost:${PORT}${CONTACT ? '' : ' (push off: set CONTACT_EMAIL)'}`));
for (const s of ['SIGTERM', 'SIGINT']) process.on(s, () => { server.close(); for (const w of wss.clients) w.close(); setTimeout(() => process.exit(0), 300); });
