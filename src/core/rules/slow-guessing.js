// Slow guessing: the attacks that stay under the limits of brute force,
// password spraying and distributed brute force by using few guesses, or by
// leaving long pauses between them. It looks at a whole day (`windowMs`), and
// from two sides:
//
// - A source (`kind: 'source'`) that failed `minAttempts` times, or against
//   `minUsers` accounts. root doesn't count as one of those accounts: every
//   scanner on the internet tries it.
// - An account (`kind: 'account'`) that failed `minAttempts` times from
//   `minSources` sources. root is left out, for the same reason.
//
// So few failures are also what everyday mistakes look like, so most of the
// rule is about what not to count:
//
// - usernames that don't exist, which only make a source look like a scanner;
// - failures from a network the user logs in from, that several others do, or
//   that is trusted;
// - one or two failures (`typoAttempts`) and then a login as the same user;
// - anything a louder rule reports already, for a day after.
//
// It is medium only once an account that people log in to has been tried (root
// aside): a scanner's list has "mail" and "backup" on it, but not your users.
// A source also stays low while more of the names it tries don't exist than
// do, or while it is an internal address failing for a single account, which
// is mostly an old password in a script. A login by the guesser makes it high.
//
// State: for a day, the few guesses of each source and at each account. Most
// make only one, so each is kept small: a list, emptied once it is reported.

import { BoundedMap } from '../bounded.js';
import { isPrivate, networkMatcher, parseCidr, sourceOf } from '../net.js';

/** @typedef {import('../../types.js').SlowGuessingFinding} SlowGuessingFinding */
/** @typedef {import('../../types.js').SuccessEvent} SuccessEvent */
/** @typedef {import('../engine.js').RuleContext} RuleContext */
/** @typedef {import('../engine.js').Rule} Rule */

/** @typedef {{ kind: 'source', ip: string, user: null } | { kind: 'account', ip: null, user: string }} About */
/** @typedef {{ time: number, target: string, count: number }} Guess  `target`: the account a source tried, or the source that tried an account. */

/**
 * @typedef {object} Attack  One finding plus its full tallies.
 * @property {SlowGuessingFinding} finding
 * @property {Map<string, number>} targets  Attempts per target.
 * @property {Set<string>} invalid  Usernames that don't exist.
 * @property {boolean} isAimed  Whether an account that people log in to was tried.
 */

/**
 * @typedef {object} Track  What is known about one source, or one account.
 * @property {Guess[]} guesses  Within the window, oldest first, while there is no attack.
 * @property {Set<string> | null} invalid  Usernames that don't exist, tried by this source since its first real one.
 * @property {Attack | null} attack  The attack in progress.
 * @property {number} loudUntil  A louder rule reports it: nothing counts until then.
 */

const ROOT = 'root';
/** Sources listed in a finding; the count covers the rest. */
const LISTED_SOURCES = 20;

/**
 * @param {RuleContext} ctx
 * @returns {Rule}
 */
export function createSlowGuessing(ctx) {
  const { slowGuessing, windowMs: burstMs, lookbackMs, typoAttempts, ipv6Prefix, trustedNetworks, limits } = ctx.options;
  const { enabled, minAttempts, minUsers, minSources, windowMs } = slowGuessing;
  const ignored = new Set(slowGuessing.ignoreUsers);
  const trusted = networkMatcher(trustedNetworks.flatMap((c) => parseCidr(c) ?? []));
  const keep = (/** @type {Track} */ t) => t.attack !== null || t.guesses.length > 1;
  /** @type {BoundedMap<string, Track>} */
  const sources = new BoundedMap('slow-guessing: sources', limits.maxKeys, ctx.health, { keep });
  /** @type {BoundedMap<string, Track>} */
  const accounts = new BoundedMap('slow-guessing: accounts', limits.maxKeys, ctx.health, { keep });
  /** @type {WeakMap<SlowGuessingFinding, Attack>} */
  const attacks = new WeakMap();
  let nextSweep = -Infinity;

  /** @returns {Track} */
  const newTrack = () => ({ guesses: [], invalid: null, attack: null, loudUntil: -Infinity });

  /** Lets go of guesses. @param {Track} track @param {(guess: Guess) => boolean} isGone */
  function forget(track, isGone) {
    track.guesses = track.guesses.filter((g) => !isGone(g));
    if (track.guesses.length === 0 && !track.attack) track.invalid = null;
  }

  /** Lets go of what is older than the window. @param {Track} track @param {number} time */
  function expire(track, time) {
    if (track.attack && time - track.attack.finding.until > windowMs) track.attack = null;
    if (track.guesses.length === 0 || track.guesses[0].time < time - windowMs) forget(track, (g) => g.time < time - windowMs);
  }

  /** Attempts per target. @param {Guess[]} guesses */
  function tallyOf(guesses) {
    /** @type {Map<string, number>} */
    const tally = new Map();
    for (const { target, count } of guesses) tally.set(target, (tally.get(target) ?? 0) + count);
    return tally;
  }

  /** Whether a set or tally that belongs to a finding can take this name. @param {{ has: (name: string) => boolean, size: number }} names @param {string} name */
  function hasRoom(names, name) {
    if (names.has(name) || names.size < limits.maxUsersPerFinding) return true;
    ctx.health.drop('slow-guessing: usernames per finding');
    return false;
  }

  /** Whether someone has logged in to it before. @param {string} user */
  const isInUse = (user) => user !== ROOT && ctx.knownNetworks.of(user).length > 0;

  /** @param {Attack} attack @param {Guess} guess */
  function tally(attack, { time, target, count }) {
    const { finding, targets } = attack;
    attack.isAimed ||= isInUse(finding.user ?? target);
    finding.until = time;
    finding.attempts += count;
    if (hasRoom(targets, target)) targets.set(target, (targets.get(target) ?? 0) + count);
  }

  /**
   * Counts a guess, towards the attack in progress or a new one.
   * @param {Track} track
   * @param {Guess} guess
   * @param {About} about
   * @param {(targets: Map<string, number>, attempts: number) => boolean} isEnough  Whether the window now holds an attack.
   * @param {(attack: Attack) => boolean} isHarmless  Whether it is low even if it is aimed at accounts in use.
   */
  function add(track, guess, about, isEnough, isHarmless) {
    const isNew = !track.attack;
    if (track.attack) {
      tally(track.attack, guess);
    } else {
      const window = track.guesses = [...track.guesses, guess];
      if (window.length > limits.maxEntriesPerKey) {
        window.shift();
        ctx.health.drop('slow-guessing: guesses per source or account');
      }
      // A burst is for the other rules; it is slow once it outlasts theirs.
      if (guess.time - window[0].time <= burstMs) return;
      if (!isEnough(tallyOf(window), window.reduce((sum, g) => sum + g.count, 0))) return;
      /** @type {SlowGuessingFinding} */
      const finding = {
        rule: 'slow-guessing', severity: 'low', ...about, time: window[0].time, until: guess.time,
        attempts: 0, users: [], invalidUsers: 0, sourceCount: 0, sources: [], loggedIn: null,
      };
      track.attack = { finding, targets: new Map(), invalid: track.invalid ??= new Set(), isAimed: false };
      attacks.set(finding, track.attack);
      for (const g of window) tally(track.attack, g);
      track.guesses = [];
    }
    const { finding } = track.attack;
    if (finding.severity === 'low' && track.attack.isAimed && !isHarmless(track.attack)) finding.severity = 'medium';
    if (isNew) ctx.emit(finding);
    else ctx.update(finding);
  }

  /** @param {Track} track @param {SuccessEvent} login */
  function loggedIn({ attack }, { time, user, ip, method }) {
    if (!attack || attack.finding.loggedIn) return;
    attack.finding.loggedIn = { time, user, ip, method };
    attack.finding.severity = 'high';
    ctx.update(attack.finding);
  }

  /** @param {SuccessEvent} event @param {string} source */
  function onLogin(event, source) {
    const { user, ip, time, method } = event;
    const isUsual = ctx.knownNetworks.has(user, ip, time);

    const bySource = sources.get(source);
    if (bySource) {
      expire(bySource, time);
      if (bySource.attack) {
        const { targets } = bySource.attack;
        // Early in a log, before the first login, a desk with an old password
        // looks like an internal address that guessed its way in.
        const isDesk = isPrivate(ip) && targets.size === 1 && targets.has(user) && ctx.knownNetworks.of(user).length === 0;
        // Nobody guesses a key, so one only counts for an account it wanted.
        if (!isUsual && !isDesk && (targets.has(user) || method !== 'publickey')) loggedIn(bySource, event);
      } else if ((tallyOf(bySource.guesses).get(user) ?? 0) <= typoAttempts) {
        forget(bySource, (g) => g.target === user);
      }
    }

    const account = accounts.get(user);
    if (account) {
      expire(account, time);
      if (account.attack) {
        if (!isUsual && account.attack.targets.has(source)) loggedIn(account, event);
      } else {
        // Someone who tried from one or two other places just before.
        const tries = tallyOf(account.guesses);
        const earlier = tallyOf(account.guesses.filter((g) => g.time < time - lookbackMs));
        forget(account, (g) => !earlier.has(g.target) && (tries.get(g.target) ?? 0) <= typoAttempts);
      }
    }
  }

  /** Whether a louder rule reports this one already, and then forgets what it had. @param {Track} track @param {number} time */
  function isLoud(track, time) {
    if (track.attack || time > track.loudUntil) return false;
    forget(track, () => true);
    return true;
  }

  return {
    name: 'slow-guessing',

    onEvent(event) {
      if (!enabled || (event.type !== 'failure' && event.type !== 'success')) return;
      if (ignored.has(event.user) || trusted(event.ip)) return;
      const { user, ip, time } = event;
      const source = sourceOf(ip, ipv6Prefix);
      if (event.type === 'success') {
        onLogin(event, source);
        return;
      }
      if (event.invalidUser) {
        // Kept only for a source that has also tried a real account.
        const track = sources.get(source);
        if (!track || (track.guesses.length === 0 && !track.attack)) return;
        track.invalid ??= new Set();
        if (hasRoom(track.invalid, user)) track.invalid.add(user);
        if (track.attack) ctx.update(track.attack.finding);
        return;
      }
      if (ctx.knownNetworks.has(user, ip, time) || ctx.knownNetworks.isShared(user, ip)) return;

      const bySource = sources.touch(source, newTrack);
      expire(bySource, time);
      if (isLoud(bySource, time)) return;
      const isReal = (/** @type {Map<string, number>} */ users) => users.size - Number(users.has(ROOT));
      add(bySource, { time, target: user, count: event.count }, { kind: 'source', ip: source, user: null },
        (users, attempts) => attempts >= minAttempts || isReal(users) >= minUsers,
        ({ targets, invalid }) => isReal(targets) < invalid.size || (isPrivate(ip) && targets.size === 1));

      if (user === ROOT) return;
      const account = accounts.touch(user, newTrack);
      expire(account, time);
      if (isLoud(account, time)) return;
      add(account, { time, target: source, count: event.count }, { kind: 'account', ip: null, user },
        (from, attempts) => attempts >= minAttempts && from.size >= minSources,
        () => false);
    },

    onFinding(finding) {
      if (!enabled) return;
      let track;
      if (finding.rule === 'brute-force' || finding.rule === 'password-spray') track = sources.touch(finding.ip, newTrack);
      else if (finding.rule === 'distributed-brute-force') track = accounts.touch(finding.user, newTrack);
      else return;
      track.loudUntil = Math.max(track.loudUntil, finding.until + windowMs);
    },

    onAdvance(time) {
      if (time < nextSweep) return;
      nextSweep = time + burstMs;
      for (const tracks of [sources, accounts]) {
        tracks.sweep((track) => {
          expire(track, time);
          return track.guesses.length === 0 && track.attack === null && track.loudUntil < time;
        });
      }
    },

    materialize(finding) {
      const attack = finding.rule === 'slow-guessing' && attacks.get(finding);
      if (!attack) return;
      const tallies = [...attack.targets].sort(([a, m], [b, n]) => n - m || a.localeCompare(b));
      if (finding.kind === 'source') {
        finding.users = tallies.map(([user, attempts]) => ({ user, attempts }));
        finding.invalidUsers = attack.invalid.size;
        finding.sources = [{ ip: finding.ip, attempts: finding.attempts }];
        finding.sourceCount = 1;
      } else {
        finding.users = [{ user: finding.user, attempts: finding.attempts }];
        finding.sources = tallies.slice(0, LISTED_SOURCES).map(([ip, attempts]) => ({ ip, attempts }));
        finding.sourceCount = tallies.length;
      }
    },

    size() {
      let entries = 0;
      for (const tracks of [sources, accounts]) {
        for (const t of tracks.values()) entries += t.guesses.length + (t.invalid?.size ?? 0) + (t.attack?.targets.size ?? 0);
      }
      return { keys: sources.size + accounts.size, entries };
    },
  };
}
