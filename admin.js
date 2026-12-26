// Moderation from the command line: npm run admin -- <command>
import { writeFileSync } from 'node:fs';
import { all, get, run } from './db.js';
const [c, a, ...rest] = process.argv.slice(2), text = rest.join(' '), date = t => new Date(t).toISOString().slice(0, 16);
const user = n => { const u = get('SELECT id,username,nick,created,suspended FROM users WHERE username=? OR id=?', n, n); if (!u) { console.error('No such user'); process.exit(1); } return u; };
if (c === 'reports') for (const r of all("SELECT * FROM reports WHERE status='open' ORDER BY ts")) console.log(`${r.id}  ${date(r.ts)}  ${r.reason}  about @${get('SELECT username FROM users WHERE id=?', r.about)?.username || 'deleted'}  ${r.evidence ? '[media]' : ''} ${r.note}`);
else if (c === 'evidence') { const e = get('SELECT evidence FROM reports WHERE id=?', a)?.evidence; if (!e) console.log('No media'); else { const f = `/tmp/${a}.${e.match(/\/(\w+)/)[1]}`; writeFileSync(f, Buffer.from(e.split(',')[1], 'base64'), { mode: 0o600 }); console.log('Saved to', f, '(delete it when you are done)'); } }
else if (c === 'close' && a && text) { run("UPDATE reports SET status='closed',decision=?,decided=? WHERE id=?", text, Date.now(), a); console.log('Closed. The reporter can read this decision in the app.'); }
else if (c === 'suspend' && a && text) { const u = user(a); run('UPDATE users SET suspended=? WHERE id=?', text, u.id); run('DELETE FROM sessions WHERE uid=?', u.id); console.log('Suspended @' + u.username + '. Send them the reason and how to appeal.'); }
else if (c === 'restore' && a) { run('UPDATE users SET suspended=NULL WHERE id=?', user(a).id); console.log('Restored'); }
else if (c === 'stats') console.log({ users: get('SELECT COUNT(*) n FROM users').n, messages: get('SELECT COUNT(*) n FROM messages').n, mediaMB: Math.round(get('SELECT COALESCE(SUM(size),0) n FROM blobs').n / 1048576), openReports: get("SELECT COUNT(*) n FROM reports WHERE status='open'").n });
else console.log('reports | evidence <report> | close <report> <decision> | suspend <username> <reason> | restore <username> | stats');
