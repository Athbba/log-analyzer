// A labelled corpus for measuring detection quality. Each dataset is three
// days of a small server's auth.log, generated from a seed, with:
//
// - background: users logging in from their usual places, typos, cron, and
//   internet scanners making one or two guesses each;
// - attacks with randomized size, some deliberately below the default
//   thresholds, so recall is measured rather than assumed;
// - benign lookalikes: office NAT typos, roaming users, a misconfigured
//   internal service, travelling users, new SSH keys, everyday and refused sudo
//   commands, account administration, maintenance gaps, clock steps and, in the RFC 3339 datasets, the end of daylight saving time.
//
// Ground truth says what is malicious, not what a rule should fire on. Each
// malicious item names its primary rule (the one meant to catch it, for
// recall) and the other rules that are also right to fire on it (for
// precision). Anything else a rule reports is a false positive.
//
// External addresses use the RFC 5737 / 3849 documentation ranges.

import { createHash } from 'node:crypto';

/**
 * @typedef {object} Truth
 * @property {string} id
 * @property {string} kind  Scenario name.
 * @property {string} primary  The rule meant to catch it.
 * @property {string[]} accept  Rules that are also right to fire on it.
 * @property {string} key  What matching findings are about: an IP or /64, "user <name>", "<user> <ip>", or "log".
 * @property {string[]} [sources]  Every address that took part, if there were several.
 * @property {number} from  Wall-clock ms.
 * @property {number} to
 * @property {Record<string, number>} params  Scenario size, for sensitivity tables.
 */

/**
 * @typedef {object} Dataset
 * @property {string} name
 * @property {'syslog' | 'rfc3339'} format
 * @property {number} year
 * @property {string[]} lines
 * @property {Truth[]} truth
 * @property {Benign[]} benign  Lookalikes present, so false positives can be traced to them.
 */

/**
 * @typedef {object} Benign
 * @property {string} kind
 * @property {string} key  As in Truth.
 * @property {number} from
 * @property {number} to
 */

const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
const START = Date.UTC(2026, 9, 23); // Fri 23 Oct 2026; EU DST ends Sun 25 Oct, 01:00 UTC
const DST_END = Date.UTC(2026, 9, 25, 1);
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

const USERS = {
  alice: { home: '10.0.1.23', method: 'publickey' },
  bob: { home: '10.0.1.57', method: 'password' },
  carol: { home: '10.8.0.14', method: 'publickey' },
  dave: { home: '10.0.1.81', method: 'publickey' },
  deploy: { home: '10.0.5.10', method: 'publickey' },
  erin: { home: '10.0.1.90', method: 'password' },
};
/** Accounts that exist on the server besides the people (sshd says "Failed password for", not "invalid user"). */
const SYSTEM = ['root', 'backup', 'www-data', 'mail', 'news', 'proxy', 'list', 'irc', 'sync', 'games', 'nobody', 'sshd'];
/** Office staff who only ever log in through the office NAT. */
const STAFF = ['frank', 'grace', 'heidi', 'ivan'];
const VALID = new Set([...Object.keys(USERS), ...SYSTEM, ...STAFF]);
const PROBES = ['admin', 'test', 'user', 'ubuntu', 'oracle', 'postgres', 'git', 'ftpuser', 'pi', 'guest', 'support', 'jenkins'];

/** @param {number} seed */
function prng(seed) {
  let s = seed >>> 0;
  const next = () => {
    s = (s + 0x6d2b79f5) | 0;
    let t = Math.imul(s ^ (s >>> 15), 1 | s);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  return {
    next,
    /** @param {number} a @param {number} b */
    int: (a, b) => a + Math.floor(next() * (b - a + 1)),
    /** @template T @param {T[]} items @returns {T} */
    pick: (items) => items[Math.floor(next() * items.length)],
    /** @param {number} p */
    chance: (p) => next() < p,
    /** @template T @param {T[]} items @param {number} n @returns {T[]} */
    sample: (items, n) => {
      const copy = [...items];
      for (let i = copy.length - 1; i > 0; i--) {
        const j = Math.floor(next() * (i + 1));
        [copy[i], copy[j]] = [copy[j], copy[i]];
      }
      return copy.slice(0, n);
    },
  };
}

/** A made-up key fingerprint that is always the same for the same name. @param {string} name */
const fingerprint = (name) => `ED25519 SHA256:${createHash('sha256').update(name).digest('base64').slice(0, 43)}`;

/**
 * @param {number} seed
 * @returns {Dataset}
 */
export function generateDataset(seed) {
  const r = prng(seed * 7919 + 13);
  const format = seed % 2 === 0 ? 'rfc3339' : 'syslog';
  // RFC 3339 datasets run on a CEST/CET server clock; syslog ones on UTC.
  /** @param {number} instant */
  const offsetMin = (instant) => (format === 'rfc3339' ? (instant < DST_END ? 120 : 60) : 0);
  /** @param {number} instant */
  const wall = (instant) => instant + offsetMin(instant) * MIN;

  /** @type {{ at: number, proc: string, pid: number | null, msg: string }[]} */
  let entries = [];
  let nextPid = 1200;
  /** @param {number} at @param {string} proc @param {number | null} pid @param {string} msg */
  const emit = (at, proc, pid, msg) => entries.push({ at, proc, pid, msg });
  let portRandom = r;
  const port = () => portRandom.int(32768, 60999);
  /** @type {Truth[]} */
  const truth = [];
  /** @type {Benign[]} */
  const benign = [];
  /** @param {string} kind @param {string} key @param {number} from @param {number} to */
  const lookalike = (kind, key, from, to) => benign.push({ kind, key, from: wall(from), to: wall(to) });

  /** @param {string} ip @param {string} user @param {number} at */
  const failure = (ip, user, at) => {
    const pid = nextPid++;
    const p = port();
    if (!VALID.has(user)) emit(at, 'sshd', pid, `Invalid user ${user} from ${ip} port ${p}`);
    emit(at + 2000, 'sshd', pid, `Failed password for ${VALID.has(user) ? '' : 'invalid user '}${user} from ${ip} port ${p} ssh2`);
    emit(at + 2500, 'sshd', pid, `Connection closed by ${VALID.has(user) ? 'authenticating user' : 'invalid user'} ${user} ${ip} port ${p} [preauth]`);
  };
  /** @param {string} ip @param {string} user @param {number} at @param {string} method @param {number} minutes @param {string} [key]  Whose key, if not the user's usual one. */
  const session = (ip, user, at, method, minutes, key = user) => {
    const pid = nextPid++;
    emit(at, 'sshd', pid, `Accepted ${method} for ${user} from ${ip} port ${port()} ssh2${method === 'publickey' ? `: ${fingerprint(key)}` : ''}`);
    emit(at, 'sshd', pid, `pam_unix(sshd:session): session opened for user ${user}(uid=1000) by (uid=0)`);
    emit(at + minutes * MIN, 'sshd', pid, `pam_unix(sshd:session): session closed for user ${user}`);
  };

  // --- Background -----------------------------------------------------------

  // cron writes to auth.log every hour, so silence means something.
  let cronDown = /** @type {[number, number] | null} */ (null);
  if (r.chance(0.25)) {
    // A planned maintenance window: the box is off for 2.5–4 hours.
    const from = START + r.int(1, 2) * DAY + r.int(1, 5) * HOUR;
    cronDown = [from, from + r.int(150, 240) * MIN];
    lookalike('maintenance downtime', 'log', from - HOUR, cronDown[1] + HOUR);
  }
  for (let h = 0; h < 72; h++) {
    const at = START + h * HOUR + 17 * MIN;
    if (cronDown && at >= cronDown[0] && at <= cronDown[1]) continue;
    const pid = nextPid++;
    emit(at, 'CRON', pid, 'pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)');
    emit(at + 1000, 'CRON', pid, 'pam_unix(cron:session): session closed for user root');
  }
  /** @param {number} at */
  const down = (at) => cronDown !== null && at >= cronDown[0] && at <= cronDown[1];

  for (let day = 0; day < 3; day++) {
    for (const [user, { home, method }] of Object.entries(USERS)) {
      for (let n = r.int(1, 3); n > 0; n--) {
        const at = START + day * DAY + r.int(8 * 60, 18 * 60) * MIN;
        if (down(at)) continue;
        if (method === 'password' && r.chance(0.3)) failure(home, user, at - 8000);
        session(home, user, at, method, r.int(10, 120));
      }
    }
    // Internet scanners: one or two guesses each.
    for (let n = r.int(15, 30); n > 0; n--) {
      const ip = `203.0.113.${r.int(100, 254)}`;
      const at = START + day * DAY + r.int(0, DAY / MIN - 1) * MIN;
      if (down(at)) continue;
      for (let k = r.int(1, 2); k > 0; k--) failure(ip, r.chance(0.3) ? 'root' : r.pick(PROBES), at + k * 4000);
    }
  }

  // --- Benign lookalikes ----------------------------------------------------

  if (r.chance(0.6)) {
    // Office NAT: several people mistype once, each logs in seconds later.
    const people = r.sample([...Object.keys(USERS), ...STAFF], r.int(4, 9));
    const morning = START + r.int(0, 2) * DAY + 8 * HOUR + r.int(0, 40) * MIN;
    let at = morning;
    for (const u of people) {
      at += r.int(2, 6) * MIN;
      failure('10.0.2.1', u, at);
      session('10.0.2.1', u, at + 6000, 'password', r.int(20, 90));
    }
    lookalike('office NAT typos', '10.0.2.1', morning, at + HOUR);
  }
  if (r.chance(0.5)) {
    // A roaming user fails once from three places, then gets in.
    const user = r.pick(['bob', 'erin']);
    const at = START + r.int(1, 2) * DAY + r.int(9, 16) * HOUR;
    ['10.8.0.31', '198.51.100.201', '10.0.1.57'].forEach((ip, i) => failure(ip, user, at + i * 12 * MIN));
    session('10.0.1.57', user, at + 40 * MIN, 'password', 30);
    lookalike('roaming user', `user ${user}`, at, at + 2 * HOUR);
    lookalike('roaming user', `${user} 10.0.1.57`, at, at + 2 * HOUR);
  }
  if (r.chance(0.3)) {
    // A misconfigured internal service: deploy keys expired on several runners.
    const runners = r.int(4, 8);
    const rounds = r.int(2, 4);
    const at = START + r.int(0, 2) * DAY + r.int(9, 15) * HOUR;
    for (let k = 0; k < rounds; k++) {
      for (let i = 0; i < runners; i++) failure(`10.0.5.${30 + i}`, 'deploy', at + k * 10 * MIN + i * 7000);
    }
    lookalike('misconfigured service', 'user deploy', at, at + rounds * 10 * MIN + HOUR);
  }
  if (r.chance(0.5)) {
    // A user travelling: a key login from a hotel network on day 2 or 3.
    const user = r.pick(['alice', 'dave', 'carol']);
    const ip = `198.51.100.${r.int(150, 199)}`;
    const at = START + r.int(1, 2) * DAY + r.int(9, 20) * HOUR;
    session(ip, user, at, 'publickey', 40);
    lookalike('travelling user', `${user} ${ip}`, at, at);
  }
  if (r.chance(0.4)) {
    // NTP steps the clock back a few seconds: lines arrive slightly out of order.
    const at = START + r.int(0, 2) * DAY + r.int(1, 23) * HOUR;
    emit(at, 'CRON', nextPid++, 'pam_unix(cron:session): session closed for user root');
    emit(at - 3000, 'CRON', nextPid++, 'pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)');
    lookalike('NTP clock step', 'log', at - HOUR, at + HOUR);
  }
  if (format === 'rfc3339') lookalike('end of DST', 'log', DST_END - 2 * HOUR, DST_END + 2 * HOUR);

  // --- Attacks --------------------------------------------------------------

  /** @param {number} day */
  const attackStart = (day) => START + day * DAY + r.int(0, 22) * HOUR + r.int(0, 59) * MIN;
  let attackerNo = 0;
  const attacker = () => `198.51.100.${10 + attackerNo++ * 3 + r.int(0, 2)}`;

  for (let n = r.int(0, 2); n > 0; n--) {
    // Password spraying: a few tries at each of many real accounts.
    const ip = attacker();
    const accounts = r.sample([...SYSTEM, ...Object.keys(USERS)], r.int(3, 14));
    const tries = r.int(1, 2);
    const gap = r.int(1, 8) * MIN;
    const from = attackStart(r.int(1, 2));
    let at = from;
    for (let t = 0; t < tries; t++) for (const u of accounts) failure(ip, u, (at += gap));
    truth.push({ id: `spray-${ip}`, kind: 'password spray', primary: 'password-spray', accept: ['brute-force', 'slow-guessing'], key: ip, from: wall(from), to: wall(at), params: { accounts: accounts.length, tries, gapMinutes: gap / MIN } });
  }
  for (let n = r.int(0, 2); n > 0; n--) {
    // Distributed brute force: one account, a handful of sources.
    const user = r.pick(['deploy', 'bob', 'erin', 'backup']);
    const sources = r.int(2, 9);
    const perSource = r.int(1, 3);
    const from = attackStart(r.int(1, 2));
    const spread = r.int(15, 60) * MIN;
    let last = from;
    for (let s = 0; s < sources; s++) {
      for (let k = 0; k < perSource; k++) {
        const at = from + Math.floor(r.next() * spread);
        failure(`192.0.2.${20 + s * 7 + n}`, user, at);
        last = Math.max(last, at);
      }
    }
    truth.push({ id: `distributed-${user}-${n}`, kind: 'distributed brute force', primary: 'distributed-brute-force', accept: ['brute-force', 'slow-guessing'], key: `user ${user}`, from: wall(from), to: wall(last), params: { sources, attempts: sources * perSource } });
  }
  if (r.chance(0.7)) {
    // A dictionary attack from one source, from timid to loud. Some datasets
    // use an IPv6 /64, a new address for every guess.
    const v6 = r.chance(0.3);
    const ip = v6 ? '2001:db8:bad:1::' : attacker();
    const attempts = r.int(3, 40);
    const from = attackStart(r.int(0, 2));
    let at = from;
    for (let k = 0; k < attempts; k++) failure(v6 ? `${ip}${(k + 1).toString(16)}` : ip, r.chance(0.5) ? 'root' : r.pick(PROBES), (at += r.int(5, 40) * 1000));
    truth.push({ id: `bruteforce-${ip}`, kind: v6 ? 'brute force (IPv6 rotating)' : 'brute force', primary: 'brute-force', accept: ['password-spray', 'distributed-brute-force', 'slow-guessing'], key: v6 ? `${ip}/64` : ip, from: wall(from), to: wall(at), params: { attempts } });
  }
  if (r.chance(0.6)) {
    // Stolen credentials: a clean login, from the attacker's own network.
    const user = r.pick(['bob', 'erin', 'deploy']);
    const ip = `198.51.100.${r.int(60, 90)}`;
    const at = attackStart(r.int(1, 2));
    session(ip, user, at, USERS[/** @type {keyof typeof USERS} */ (user)].method === 'password' ? 'password' : 'publickey', 30);
    truth.push({ id: `stolen-${user}`, kind: 'stolen credentials', primary: 'new-source', accept: ['unusual-hour'], key: `${user} ${ip}`, from: wall(at), to: wall(at), params: {} });
  }

  // Added later, with its own random numbers so the scenarios above stay as they were.
  const r2 = portRandom = prng(seed * 104_729 + 7);
  /** @type {{ ip: string, user: string, to: number } | null} */
  let brokenInto = null;
  if (r2.chance(0.6)) {
    // A break-in: guesses at one to four accounts, then the right password for
    // one of them. Some are too slow for the brute-force rule.
    const ip = `203.0.113.${r2.int(10, 90)}`; // not the block the travelling users are in
    const accounts = r2.sample(['bob', 'erin', 'backup', 'root'], r2.int(1, 4));
    const attempts = r2.int(5, 20);
    const gap = r2.int(10, 240) * 1000;
    const from = START + r2.int(1, 2) * DAY + r2.int(0, 21) * HOUR + r2.int(0, 59) * MIN;
    for (let k = 0; k < attempts; k++) failure(ip, accounts[k % accounts.length], from + k * gap);
    const to = from + attempts * gap;
    const user = r2.pick(accounts);
    session(ip, user, to, 'password', 30);
    brokenInto = { ip, user, to };
    truth.push({ id: `breakin-${ip}`, kind: 'break-in after guessing', primary: 'possible-breach', accept: ['brute-force', 'password-spray', 'distributed-brute-force', 'slow-guessing', 'new-source', 'unusual-hour'], key: ip, from: wall(from), to: wall(to), params: { attempts, accounts: accounts.length, gapSeconds: gap / 1000 } });
  }

  // SSH keys, also with their own random numbers.
  const r3 = portRandom = prng(seed * 15_485_863 + 11);
  /** @param {number} day */
  const officeHours = (day) => START + day * DAY + r3.int(9 * 60, 17 * 60) * MIN;
  if (r3.chance(0.4)) {
    // A new laptop: another key, from the usual place.
    const user = /** @type {keyof typeof USERS} */ (r3.pick(['alice', 'carol', 'dave']));
    const at = officeHours(r3.int(1, 2));
    session(USERS[user].home, user, at, 'publickey', 30, `${user}'s new laptop`);
    lookalike('new laptop', `${user} ${USERS[user].home}`, at, at);
  }
  if (r3.chance(0.25)) {
    // Someone moves from a password to a key.
    const user = /** @type {keyof typeof USERS} */ (r3.pick(['bob', 'erin']));
    const at = officeHours(r3.int(1, 2));
    session(USERS[user].home, user, at, 'publickey', 30);
    lookalike('first key', `${user} ${USERS[user].home}`, at, at);
  }
  if (r3.chance(0.25)) {
    // An admin uses their own key for the deploy account too.
    const at = officeHours(r3.int(1, 2));
    session(USERS.dave.home, 'deploy', at, 'publickey', 10, 'dave');
    lookalike('admin key on another account', `deploy ${USERS.dave.home}`, at, at);
  }
  if (r3.chance(0.15)) {
    // The hard one: a new laptop, first used while travelling.
    const user = r3.pick(['alice', 'carol', 'dave']);
    const ip = `2001:db8:77:${r3.int(1, 9)}::5`; // a network nobody else is in
    const at = officeHours(r3.int(1, 2));
    session(ip, user, at, 'publickey', 30, `${user}'s travel laptop`);
    lookalike('new laptop while travelling', `${user} ${ip}`, at, at);
  }
  /** @param {string} kind @param {string} ip @param {string} user @param {number} at */
  const plantedKey = (kind, ip, user, at) => {
    session(ip, user, at, 'publickey', 30, 'attacker');
    truth.push({ id: `planted-${user}-${ip}`, kind, primary: 'new-key', accept: ['new-source', 'unusual-hour'], key: `${user} ${ip}`, from: wall(at), to: wall(at), params: {} });
  };
  if (brokenInto && r3.chance(0.6)) {
    // The attacker who guessed a password added a key, and comes back with it,
    // half the time from another address.
    const at = brokenInto.to + r3.int(2 * 60, 12 * 60) * MIN;
    if (at < START + 3 * DAY) plantedKey('planted key after a break-in', r3.chance(0.5) ? brokenInto.ip : `192.0.2.${r3.int(100, 200)}`, brokenInto.user, at);
  }
  if (r3.chance(0.3)) {
    // A key planted some other way (a hole in a web application), so the log
    // has nothing before it. Nobody ever logs in as backup.
    plantedKey('planted key, no break-in in the log', `192.0.2.${r3.int(201, 250)}`, r3.pick(['deploy', 'alice', 'erin', 'backup']), START + r3.int(1, 2) * DAY + r3.int(0, 23 * 60) * MIN);
  }

  // sudo, again with its own random numbers.
  const r4 = portRandom = prng(seed * 32_452_843 + 17);
  /** @param {number} day */
  const workTime = (day) => START + day * DAY + r4.int(9 * 60, 16 * 60) * MIN;
  /** One line from sudo, for a command it ran or refused. @param {number} at @param {string} user @param {string} command @param {string} [refusal] */
  const sudo = (at, user, command, refusal) =>
    emit(at, 'sudo', null, `${user.padStart(8)} : ${refusal ? `${refusal} ; ` : ''}TTY=pts/0 ; PWD=/home/${user} ; USER=root ; COMMAND=${command}`);
  const WRONG = '3 incorrect password attempts';
  const NOT_SUDOER = 'user NOT in sudoers';
  const HASHES = '/usr/bin/cat /etc/shadow';
  /** Someone at their usual desk. @param {'alice' | 'bob' | 'carol' | 'dave' | 'erin'} user */
  const atDesk = (user) => {
    const at = workTime(r4.int(0, 2));
    session(USERS[user].home, user, at - 5 * MIN, USERS[user].method, 60);
    return { at, key: `${user} ${USERS[user].home}` };
  };
  if (r4.chance(0.4)) {
    const { at, key } = atDesk('dave');
    sudo(at, 'dave', '/usr/bin/apt-get update', WRONG);
    sudo(at + 20_000, 'dave', '/usr/bin/apt-get update');
    lookalike('mistyped sudo password', key, at, at);
  }
  if (r4.chance(0.15)) {
    // A hard one: someone who can't remember it.
    const { at, key } = atDesk('dave');
    for (let k = r4.int(2, 4); k > 0; k--) sudo(at + k * 30_000, 'dave', '/usr/bin/apt-get update', WRONG);
    lookalike('forgotten sudo password', key, at, at + 2 * MIN);
  }
  if (r4.chance(0.25)) {
    const user = /** @type {'alice' | 'bob' | 'erin'} */ (r4.pick(['alice', 'bob', 'erin']));
    const { at, key } = atDesk(user);
    sudo(at, user, '/usr/bin/apt-get install htop', NOT_SUDOER);
    lookalike('user without sudo rights', key, at, at);
  }
  if (r4.chance(0.15)) {
    // A monitoring agent whose sudo rule was forgotten, every five minutes.
    const at = workTime(r4.int(0, 2));
    const checks = r4.int(6, 60);
    for (let k = 0; k < checks; k++) sudo(at + k * 5 * MIN, 'nagios', '/usr/lib/nagios/plugins/check_disk', NOT_SUDOER);
    lookalike('monitoring agent without its sudo rule', 'user nagios', at, at + checks * 5 * MIN);
  }
  if (r4.chance(0.2)) {
    const { at, key } = atDesk('dave');
    sudo(at, 'dave', r4.pick([HASHES, '/usr/bin/rm /var/log/syslog.7.gz', '/usr/bin/systemctl stop rsyslog']));
    lookalike('admin work that looks risky', key, at, at);
  }
  // Last, so that a finding is traced to one of the others first.
  for (let n = r4.int(1, 4); n > 0; n--) {
    const { at, key } = atDesk('dave');
    for (let k = r4.int(1, 5); k > 0; k--) {
      sudo(at + k * MIN, 'dave', r4.pick(['/usr/bin/apt-get upgrade', '/usr/bin/systemctl restart nginx', '/usr/bin/systemctl restart rsyslog', '/usr/bin/tail -f /var/log/auth.log', '/usr/bin/su -', '/usr/bin/ls -l /etc/shadow']));
    }
    lookalike('everyday sudo', key, at, at + 5 * MIN);
  }
  /** @param {string} kind @param {string} key @param {number} from @param {number} to @param {Record<string, number>} [params] */
  const sudoAttack = (kind, key, from, to, params = {}) =>
    truth.push({ id: `sudo-${key.replace(' ', '-')}`, kind, primary: 'sudo-abuse', accept: ['new-source', 'new-key', 'unusual-hour', 'possible-breach', 'brute-force'], key, from: wall(from), to: wall(to), params });
  if (brokenInto && brokenInto.user !== 'root' && r4.chance(0.7)) {
    // The attacker who guessed a password looks for root, in the same session.
    const { ip, user } = brokenInto;
    const at = brokenInto.to + r4.int(1, 25) * MIN;
    const step = r4.pick(['refused', 'wrong password', 'hashes']);
    if (step === 'hashes') sudo(at, user, HASHES);
    else sudo(at, user, '/usr/bin/su', step === 'refused' ? NOT_SUDOER : WRONG);
    sudoAttack('sudo after a break-in', `${user} ${ip}`, at, at);
  }
  if (r4.chance(0.3)) {
    // A hole in a web application: commands run as www-data, with no login at all.
    const at = START + r4.int(0, 2) * DAY + r4.int(0, 22 * 60) * MIN;
    const tries = r4.int(1, 3);
    for (let k = 0; k < tries; k++) sudo(at + k * 20_000, 'www-data', r4.pick(['list', '/usr/bin/id', '/usr/bin/su']), NOT_SUDOER);
    sudoAttack('sudo from a web shell', 'user www-data', at, at + tries * 20_000);
  }
  if (r4.chance(0.4)) {
    // A stolen SSH key opens the account, but sudo wants the password.
    const user = r4.pick(['dave', 'carol', 'deploy']);
    const ip = `192.0.2.${r4.int(80, 99)}`;
    const at = START + r4.int(1, 2) * DAY + r4.int(0, 22 * 60) * MIN;
    session(ip, user, at, 'publickey', 60);
    const rounds = r4.int(1, 5);
    const gap = r4.int(10, 240) * 1000;
    for (let k = 1; k <= rounds; k++) sudo(at + k * gap, user, '/usr/bin/su', WRONG);
    sudoAttack('guessing the sudo password', `${user} ${ip}`, at, at + rounds * gap, { guesses: rounds * 3 });
  }

  // Changes to accounts, once more with their own random numbers.
  const r5 = portRandom = prng(seed * 49_979_687 + 19);
  /** One run of an account tool, by a sudo user or (null) without sudo. @param {number} at @param {string | null} by @param {string} command @param {string} program @param {string[]} messages */
  const change = (at, by, command, program, ...messages) => {
    if (by !== null) sudo(at, by, command);
    const pid = nextPid++;
    for (const msg of messages) emit(at + 1000, program, pid, msg);
  };
  /** @param {number} at @param {string | null} by @param {string} user */
  const setPassword = (at, by, user) => change(at, by, `/usr/bin/passwd${user === 'root' ? '' : ` ${user}`}`, 'passwd', `pam_unix(passwd:chauthtok): password changed for ${user}`);
  /** @param {number} at @param {string | null} by @param {string} user */
  const openShell = (at, by, user) => change(at, by, `/usr/sbin/usermod -s /bin/bash ${user}`, 'usermod', `change user '${user}' shell from '/usr/sbin/nologin' to '/bin/bash'`);
  /** @param {number} at @param {string | null} by @param {string} user @param {number} from @param {number} to */
  const setUid = (at, by, user, from, to) => change(at, by, `/usr/sbin/usermod -o -u ${to} ${user}`, 'usermod', `change user '${user}' UID from '${from}' to '${to}'`);
  /** @param {number} at @param {string | null} by @param {string} user */
  const deleteUser = (at, by, user) => change(at, by, `/usr/sbin/userdel -r ${user}`, 'userdel', `delete user '${user}'`, `removed group '${user}' owned by '${user}'`);
  /** An admin at their desk, or someone else. @param {'dave' | 'bob' | 'erin'} user */
  const working = (user) => {
    const at = START + r5.int(0, 2) * DAY + r5.int(9 * 60, 16 * 60) * MIN;
    session(USERS[user].home, user, at - 5 * MIN, USERS[user].method, 60);
    return at;
  };
  if (r5.chance(0.5)) {
    const user = /** @type {'bob' | 'erin'} */ (r5.pick(['bob', 'erin']));
    const at = working(user);
    setPassword(at, null, user);
    lookalike('people changing their own password', `user ${user}`, at, at);
  }
  if (r5.chance(0.3)) {
    const at = working('dave');
    change(at, 'dave', '/usr/sbin/useradd -m judy', 'useradd', 'new user: name=judy, UID=1101, GID=1101, home=/home/judy, shell=/bin/bash, from=/dev/pts/0');
    setPassword(at + 30_000, 'dave', 'judy');
    lookalike('a new colleague', 'user judy', at, at + 30_000);
  }
  if (r5.chance(0.4)) {
    const user = r5.pick(STAFF);
    const at = working('dave');
    setPassword(at, 'dave', user);
    lookalike('an admin resetting a password', `user ${user}`, at, at);
  }
  if (r5.chance(0.25)) {
    const at = working('dave');
    change(at, 'dave', '/usr/sbin/usermod -L mallory', 'usermod', "lock user 'mallory' password");
    deleteUser(at + MIN, 'dave', 'mallory');
    lookalike('a colleague leaving', 'user mallory', at, at + MIN);
  }
  if (r5.chance(0.1)) {
    const at = working('dave');
    setUid(at, 'dave', 'ivan', 1009, 2009);
    lookalike('renumbered user', 'user ivan', at, at);
  }
  // Two hard ones: what an attacker would do, done by an admin.
  if (r5.chance(0.1)) {
    const at = working('dave');
    setPassword(at, 'dave', 'root');
    lookalike('an admin setting root\'s password', 'user root', at, at);
  }
  if (r5.chance(0.1)) {
    const at = working('dave');
    openShell(at, 'dave', 'proxy');
    lookalike('an admin giving a service account a shell', 'user proxy', at, at);
  }
  /** @param {string} kind @param {string} user @param {number} at @param {string[]} [accept] */
  const accountAttack = (kind, user, at, accept = []) =>
    truth.push({ id: `account-${user}`, kind, primary: 'account-change', accept, key: `user ${user}`, from: wall(at), to: wall(at), params: {} });
  if (brokenInto && r5.chance(0.7)) {
    // The attacker who guessed a password locks the owner out, or makes a way back.
    const { user } = brokenInto;
    const at = brokenInto.to + r5.int(1, 25) * MIN;
    const by = user === 'root' ? null : user;
    const step = r5.pick(['own password', 'own password', 'shell', 'uid', 'delete']);
    if (step === 'own password') setPassword(at, null, user);
    else if (step === 'shell') openShell(at, by, 'irc');
    else if (step === 'uid') setUid(at, by, 'news', 9, 0);
    else deleteUser(at, by, 'heidi');
    accountAttack('account change after a break-in', { 'own password': user, shell: 'irc', uid: 'news', delete: 'heidi' }[step] ?? user, at);
  }
  if (r5.chance(0.6)) {
    // A stolen key of an admin whose sudo asks for no password.
    const ip = `2001:db8:bad:${r5.int(1, 9999)}::7`; // a network no other scenario uses
    const at = START + r5.int(1, 2) * DAY + r5.int(0, 22 * 60) * MIN;
    session(ip, 'dave', at, 'publickey', 30);
    truth.push({ id: `stolen-dave-${ip}`, kind: 'stolen credentials', primary: 'new-source', accept: ['unusual-hour'], key: `dave ${ip}`, from: wall(at), to: wall(at), params: {} });
    const step = r5.pick(['root', 'games', 'sync', 'grace']);
    const when = at + r5.int(1, 20) * MIN;
    if (step === 'games') setUid(when, 'dave', step, 5, 0);
    else if (step === 'sync') openShell(when, 'dave', step);
    else setPassword(when, 'dave', step);
    accountAttack('account change with a stolen key', step, when);
  }

  // Slow guessing, with its own random numbers and networks (100.64.0.0/10).
  const r6 = portRandom = prng(seed * 67_867_967 + 23);
  /** Tries at the accounts in turn, `gap` minutes apart give or take a third. @param {string[]} ips @param {string[]} users @param {number} tries @param {number} gap @param {number} from */
  const slowly = (ips, users, tries, gap, from) => {
    let at = from;
    for (let k = 0; k < tries; k++) {
      if (k > 0) at += Math.round(gap * (0.67 + r6.next() * 0.66) * MIN);
      const ip = r6.pick(ips);
      if (!down(at)) failure(ip, users[k % users.length], at);
    }
    return at;
  };
  const anyTime = () => START + r6.int(0, 1) * DAY + r6.int(0, 20 * 60) * MIN;
  if (r6.chance(0.3)) {
    // A nightly job on an internal host still uses last month's password.
    const ip = `10.0.9.${r6.int(10, 99)}`;
    const from = anyTime();
    lookalike('old password in a script', ip, from, slowly([ip], ['backup'], r6.int(6, 40), r6.int(15, 60), from));
  }
  if (r6.chance(0.3)) {
    // A mail client at the user's desk, after a password change.
    const user = /** @type {'bob' | 'erin'} */ (r6.pick(['bob', 'erin']));
    const from = anyTime();
    lookalike('old password at the usual desk', USERS[user].home, from, slowly([USERS[user].home], [user], r6.int(6, 30), r6.int(15, 60), from));
  }
  if (r6.chance(0.15)) {
    // The hard one: the same on a phone, from a mobile network.
    const ip = `100.64.1.${r6.int(1, 250)}`;
    const from = anyTime();
    lookalike('old password in a phone', ip, from, slowly([ip], [r6.pick(['bob', 'erin'])], r6.int(4, 20), r6.int(15, 60), from));
  }
  for (let n = r6.int(1, 3); n > 0; n--) {
    // A scanner that keeps coming back, with a list of names some of which exist.
    const ip = `100.64.2.${r6.int(1, 250)}`;
    const names = r6.sample([...PROBES, 'root', 'backup', 'www-data', 'mail', 'news', 'games'], r6.int(4, 18));
    const from = anyTime();
    lookalike('scanner that comes back', ip, from, slowly([ip], names, r6.int(4, 30), r6.int(10, 60), from));
  }
  if (r6.chance(0.3)) {
    // Someone who can't log in from a hotel, and gives up.
    const ip = `100.64.3.${r6.int(1, 250)}`;
    const from = anyTime();
    lookalike('user who gives up', ip, from, slowly([ip], [r6.pick(['bob', 'erin'])], r6.int(2, 5), 2, from));
  }
  /** @param {string} key @param {string[]} ips @param {string[]} users @param {number} tries @param {'source' | 'account'} side */
  const slowAttack = (key, ips, users, tries, side) => {
    const gap = r6.int(15, 90);
    const from = anyTime();
    let to = slowly(ips, users, tries, gap, from);
    const gotIn = r6.chance(0.3) && !down(to + gap * MIN);
    if (gotIn) session(r6.pick(ips), r6.pick(users), to += gap * MIN, 'password', 20);
    truth.push({ id: `slow-${key.replace(' ', '-')}`, kind: side === 'source' ? 'slow guessing by one source' : 'slow guessing at one account', primary: 'slow-guessing', accept: ['new-source', 'unusual-hour', 'possible-breach', 'distributed-brute-force', 'password-spray'], key, sources: ips, from: wall(from), to: wall(to), params: { [side === 'source' ? 'bySource' : 'atAccount']: tries, accounts: users.length, sources: ips.length, gapMinutes: gap, gotIn: Number(gotIn) } });
  };
  if (r6.chance(0.7)) {
    const ip = `100.64.4.${r6.int(1, 250)}`;
    slowAttack(ip, [ip], r6.sample(['bob', 'erin', 'backup', 'grace', 'www-data', 'root'], r6.int(1, 4)), r6.int(3, 24), 'source');
  }
  if (r6.chance(0.5)) {
    const user = r6.pick(['frank', 'heidi', 'list']); // no other scenario guesses at them
    for (let day = 0; day < 3 && user !== 'list'; day++) {
      const at = START + day * DAY + r6.int(0, 8 * 60) * MIN;
      if (!down(at)) session('10.0.2.1', user, at, 'password', 30);
    }
    const ips = Array.from({ length: r6.int(2, 6) }, (_, i) => `100.64.${10 + i}.${r6.int(1, 250)}`);
    slowAttack(`user ${user}`, ips, [user], r6.int(4, 24), 'account');
  }
  portRandom = r;

  // Tampering happens last, to the log as written.
  if (r.chance(0.35)) {
    // Lines wiped from the log, leaving a hole of one to six hours.
    const hours = r.int(60, 360);
    const from = START + r.int(1, 2) * DAY + r.int(0, 12) * HOUR + 30 * MIN;
    entries = entries.filter((e) => e.at < from || e.at > from + hours * MIN);
    truth.push({ id: 'wipe', kind: 'lines wiped', primary: 'log-tampering', accept: [], key: 'log', from: wall(from - HOUR), to: wall(from + hours * MIN + HOUR), params: { gapMinutes: hours } });
  } else if (r.chance(0.3)) {
    // Old lines spliced in later: timestamps jump back by hours.
    const at = START + 2 * DAY + r.int(1, 10) * HOUR;
    const back = r.int(3, 10) * HOUR;
    // Copied in their original order, as a block of real-looking lines.
    const copied = entries.filter((e) => e.at >= at - back && e.proc === 'sshd').sort((a, b) => a.at - b.at).slice(0, 8);
    if (copied.length > 0) {
      entries.push(...copied.map((e, i) => ({ ...e, at: at + i, spliced: e.at })));
      truth.push({ id: 'splice', kind: 'lines spliced in', primary: 'log-tampering', accept: [], key: 'log', from: wall(at - HOUR), to: wall(at + HOUR), params: { backHours: back / HOUR } });
    }
  }

  // --- Render ---------------------------------------------------------------

  entries.sort((a, b) => a.at - b.at);
  const pad = (/** @type {number} */ n, w = 2) => String(n).padStart(w, '0');
  const lines = entries.map((e) => {
    const shown = /** @type {{ spliced?: number }} */ (e).spliced ?? e.at;
    const d = new Date(wall(shown));
    const tag = e.pid === null ? e.proc : `${e.proc}[${e.pid}]`;
    const stamp = format === 'syslog'
      ? `${MONTHS[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2, ' ')} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`
      : `${d.toISOString().slice(0, 19)}.${pad(d.getUTCMilliseconds(), 3)}000+${pad(offsetMin(shown) / 60)}:00`;
    return `${stamp} web01 ${tag}: ${e.msg}`;
  });
  return { name: `synthetic-${String(seed).padStart(2, '0')}`, format, year: 2026, lines, truth, benign };
}

/**
 * @param {number} count
 * @returns {Dataset[]}
 */
export function generateCorpus(count) {
  return Array.from({ length: count }, (_, i) => generateDataset(i + 1));
}
