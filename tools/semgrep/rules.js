// Samples for rules.yml, read by `semgrep --test` and never run. A line after
// "ruleid" must be flagged by that rule; a line after "ok" must not be.

// ruleid: no-code-from-strings
import vm from 'node:vm';
// ruleid: no-child-processes
import { spawn } from 'node:child_process';
// ruleid: no-shell, no-child-processes
import { exec } from 'node:child_process';
// ruleid: no-other-network
import { request } from 'node:https';
// ruleid: no-other-network
import { connect } from 'node:net';
// ok: no-other-network
import { createServer } from 'node:http';

// ruleid: no-code-from-strings
eval(line);
// ruleid: no-code-from-strings
globalThis.eval(line);
// ruleid: no-code-from-strings
new Function('line', body);
// ruleid: no-code-from-strings
setTimeout('go()', 10);
// ok: no-code-from-strings
setTimeout(go, 10);

// ruleid: no-shell
spawn('journalctl', args, { shell: true });
// ruleid: no-shell
spawn('sh', ['-c', `grep ${user} auth.log`]);
// ok: no-shell
spawn('journalctl', ['--output=json'], { env });

// ruleid: no-values-in-sql
db.prepare(`SELECT * FROM events WHERE user = '${user}'`).all();
// ruleid: no-values-in-sql
db.prepare(`SELECT * FROM events WHERE ${where} AND ip = '${event.ip}'`).all();
// ruleid: no-values-in-sql
db.prepare('SELECT * FROM events WHERE user = ' + user).all();
// ruleid: no-values-in-sql
db.exec(`DELETE FROM runs WHERE id = ${id}`);
// ruleid: no-values-in-sql
where.push(`i.ip = '${ip}'`);
// ok: no-values-in-sql
db.prepare('SELECT * FROM events WHERE user = ?').all(user);
// ok: no-values-in-sql
db.prepare(`SELECT COUNT(*) FROM ${from} WHERE ${where} AND ${IS_OVER}`).get(...params);
// ok: no-values-in-sql
db.prepare(`DELETE FROM incidents WHERE run = ?${isOver ? '' : ' AND closed = 1'}`).run(id);
// ok: no-values-in-sql
db.prepare(`SELECT time FROM findings WHERE incident IN (${ids.map(() => '?').join(', ')})`).all(...ids);
// ruleid: no-values-in-sql
db.prepare(`SELECT * FROM events WHERE run = ?${isOver ? ` AND ip = '${ip}'` : ''}`).all(run);
// ok: no-values-in-sql
where.push('i.ip = ?');

// ruleid: no-raw-html
new Html(`<b>${user}</b>`);
// ruleid: no-raw-html
cell.innerHTML = user;
// ruleid: no-raw-html
cell.insertAdjacentHTML('beforeend', user);
// ok: no-raw-html
new Html(isOpen ? ' open' : '');
// ok: no-raw-html
cell.textContent = user;

// ruleid: no-regex-from-values
new RegExp(`^${user}$`);
// ok: no-regex-from-values
/^Failed (\S+)/.test(line);

// ruleid: no-other-network
fetch(`https://example.com/?ip=${ip}`);
// ruleid: no-other-network
new WebSocket(url);
