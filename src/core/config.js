// The config file: one JSON object, every key optional, validated strictly so
// a typo ("treshold") is an error instead of a silently ignored setting.
// Durations are strings with a unit ("90s", "10m", "1h", "7d") so seconds and
// milliseconds can't be confused. Keys starting with "$" (such as "$schema"
// or "$comment") are ignored.
//
// parseConfig maps the file's shape onto the engine's options; toConfig does
// the reverse, for `--print-config`.

import { parseCidr } from './net.js';

/** @typedef {import('../types.js').AnalyzerOptions} AnalyzerOptions */
/** @typedef {import('../types.js').ResolvedOptions} ResolvedOptions */
/** @typedef {import('../types.js').Severity} Severity */

/**
 * Settings for the shell rather than the detectors: alerting and live mode.
 * @typedef {object} ShellSettings
 * @property {{ minSeverity: Severity, burst: number, perMinute: number }} discord
 * @property {{ idleMs: number, pollMs: number }} live
 * @property {{ keepMs: number | null, maxBytes: number | null }} storage
 */

/** @type {ShellSettings} */
export const SHELL_DEFAULTS = {
  discord: { minSeverity: 'medium', burst: 5, perMinute: 20 },
  live: { idleMs: 24 * 3_600_000, pollMs: 1000 },
  storage: { keepMs: null, maxBytes: null },
};

const UNITS = /** @type {Record<string, number>} */ ({ s: 1000, m: 60_000, h: 3_600_000, d: 86_400_000 });

/**
 * "90s", "10m", "1h", "7d" → milliseconds, or null.
 * @param {unknown} text
 */
export function parseDuration(text) {
  if (typeof text !== 'string') return null;
  const m = /^(\d{1,9})(s|m|h|d)$/.exec(text);
  return m && Number(m[1]) > 0 ? Number(m[1]) * UNITS[m[2]] : null;
}

/**
 * The shortest exact form of a duration: 600000 → "10m".
 * @param {number} ms
 */
export function formatDuration(ms) {
  for (const unit of ['d', 'h', 'm']) if (ms % UNITS[unit] === 0) return `${ms / UNITS[unit]}${unit}`;
  return `${Math.round(ms / 1000)}s`;
}

const MB = 1 << 20;

/** The least that limits on the database may be: an hour's typo shouldn't empty it. */
export const MIN_KEEP_MS = UNITS.d;
const MIN_SIZE_MB = 10;

/**
 * "500MB", "2GB" → bytes, or null if it isn't a size of at least 10MB.
 * @param {unknown} text
 */
export function parseSize(text) {
  const m = typeof text === 'string' ? /^(\d{1,6})(MB|GB)$/.exec(text) : null;
  if (!m) return null;
  const megabytes = Number(m[1]) * (m[2] === 'GB' ? 1024 : 1);
  return megabytes >= MIN_SIZE_MB ? megabytes * MB : null;
}

/** @param {number} bytes */
const formatSize = (bytes) => (bytes % (1024 * MB) === 0 ? `${bytes / (1024 * MB)}GB` : `${Math.round(bytes / MB)}MB`);

/**
 * "1-5" → [1, 5]; the end hour is excluded and may be 24.
 * @param {unknown} text
 * @returns {[number, number] | null}
 */
export function parseHours(text) {
  const m = typeof text === 'string' ? /^(\d{1,2})-(\d{1,2})$/.exec(text) : null;
  if (!m) return null;
  const [from, to] = [Number(m[1]), Number(m[2])];
  return from <= 23 && to <= 24 && from !== to ? [from, to] : null;
}

/**
 * @typedef {(value: unknown) => { ok: true, value: unknown } | { ok: false, expected: string }} Check
 */

/** @param {number} min @param {number} [max] @returns {Check} */
const int = (min, max = Number.MAX_SAFE_INTEGER) => (v) =>
  Number.isInteger(v) && /** @type {number} */ (v) >= min && /** @type {number} */ (v) <= max
    ? { ok: true, value: v }
    : { ok: false, expected: `a whole number from ${min}${max === Number.MAX_SAFE_INTEGER ? ' up' : ` to ${max}`}` };
/** @type {Check} */
const bool = (v) => (typeof v === 'boolean' ? { ok: true, value: v } : { ok: false, expected: 'true or false' });
/** @type {Check} */
const duration = (v) => {
  const ms = parseDuration(v);
  return ms === null ? { ok: false, expected: 'a duration like "90s", "10m", "1h" or "7d"' } : { ok: true, value: ms };
};
/** @type {Check} */
const keep = (v) => {
  const ms = parseDuration(v);
  if (v === null || (ms !== null && ms >= MIN_KEEP_MS)) return { ok: true, value: ms };
  return { ok: false, expected: 'at least one day, like "90d", or null to keep everything' };
};
/** @type {Check} */
const size = (v) => {
  const bytes = parseSize(v);
  return v === null || bytes !== null ? { ok: true, value: bytes } : { ok: false, expected: 'a size of at least 10MB, like "500MB" or "2GB", or null for no limit' };
};
/** @type {Check} */
const hours = (v) => {
  const range = parseHours(v);
  return range ? { ok: true, value: range } : { ok: false, expected: 'two different hours like "1-5" or "22-6"' };
};
/** @param {RegExp} pattern @param {string} what @returns {Check} */
const strings = (pattern, what) => (v) =>
  Array.isArray(v) && v.every((s) => typeof s === 'string' && pattern.test(s))
    ? { ok: true, value: [...v] }
    : { ok: false, expected: `a list of ${what}` };
/** @type {Check} */
const severity = (v) => (v === 'high' || v === 'medium' || v === 'low' ? { ok: true, value: v } : { ok: false, expected: '"high", "medium" or "low"' });
/** @type {Check} */
const cidrs = (v) =>
  Array.isArray(v) && v.every((s) => typeof s === 'string' && parseCidr(s) !== null)
    ? { ok: true, value: [...v] }
    : { ok: false, expected: 'a list of networks like "10.0.0.0/8" or "2001:db8::/32"' };

/**
 * For each config key: how to check it, and where it goes in the options.
 * @type {Record<string, Record<string, [Check, string]> | [Check, string]>}
 */
const SPEC = {
  bruteForce: {
    threshold: [int(1), 'threshold'],
    window: [duration, 'windowMs'],
    ipv6Prefix: [int(1, 128), 'ipv6Prefix'],
    typoAttempts: [int(0), 'typoAttempts'],
  },
  possibleBreach: {
    lookback: [duration, 'lookbackMs'],
    ignoreKeyLoginsAfterOthersFailures: [bool, 'ignoreKeyLoginsAfterOthersFailures'],
  },
  unusualHour: { night: [hours, 'night'] },
  accountChange: { adminGroups: [strings(/^[\w.-]+$/, 'group names'), 'adminGroups'] },
  passwordSpray: {
    enabled: [bool, 'spray.enabled'],
    minUsers: [int(2), 'spray.minUsers'],
    window: [duration, 'spray.windowMs'],
    maxAttemptsPerUser: [int(1), 'spray.maxAttemptsPerUser'],
    countInvalidUsers: [bool, 'spray.countInvalidUsers'],
  },
  distributedBruteForce: {
    enabled: [bool, 'distributed.enabled'],
    minSources: [int(2), 'distributed.minSources'],
    minAttempts: [int(2), 'distributed.minAttempts'],
    window: [duration, 'distributed.windowMs'],
    countInvalidUsers: [bool, 'distributed.countInvalidUsers'],
    ignoreUsers: [strings(/^\S+$/, 'usernames'), 'distributed.ignoreUsers'],
  },
  slowGuessing: {
    enabled: [bool, 'slowGuessing.enabled'],
    minAttempts: [int(2), 'slowGuessing.minAttempts'],
    minUsers: [int(2), 'slowGuessing.minUsers'],
    minSources: [int(2), 'slowGuessing.minSources'],
    window: [duration, 'slowGuessing.windowMs'],
    ignoreUsers: [strings(/^\S+$/, 'usernames'), 'slowGuessing.ignoreUsers'],
  },
  newSource: {
    enabled: [bool, 'newSource.enabled'],
    learning: [duration, 'newSource.learningMs'],
    prefixV4: [int(1, 32), 'newSource.prefixV4'],
    prefixV6: [int(1, 128), 'newSource.prefixV6'],
    remember: [duration, 'newSource.rememberMs'],
    sharedNetworkUsers: [int(0), 'newSource.sharedNetworkUsers'],
  },
  newKey: {
    enabled: [bool, 'newKey.enabled'],
    learning: [duration, 'newKey.learningMs'],
    remember: [duration, 'newKey.rememberMs'],
  },
  sudoAbuse: {
    enabled: [bool, 'sudoAbuse.enabled'],
    minGuesses: [int(1), 'sudoAbuse.minGuesses'],
    window: [duration, 'sudoAbuse.windowMs'],
    ignoreUsers: [strings(/^\S+$/, 'usernames'), 'sudoAbuse.ignoreUsers'],
  },
  logTampering: {
    enabled: [bool, 'tampering.enabled'],
    maxGap: [duration, 'tampering.maxGapMs'],
    maxBackwards: [duration, 'tampering.maxBackwardsMs'],
    allowDstJumps: [bool, 'tampering.allowDstJumps'],
  },
  trustedNetworks: [cidrs, 'trustedNetworks'],
  discord: {
    minSeverity: [severity, 'shell.discord.minSeverity'],
    burst: [int(1, 50), 'shell.discord.burst'],
    perMinute: [int(1, 600), 'shell.discord.perMinute'],
  },
  live: {
    incidentIdle: [duration, 'shell.live.idleMs'],
    poll: [duration, 'shell.live.pollMs'],
  },
  storage: {
    keep: [keep, 'shell.storage.keepMs'],
    maxSize: [size, 'shell.storage.maxBytes'],
  },
  limits: {
    maxKeys: [int(1), 'limits.maxKeys'],
    maxEntriesPerKey: [int(1), 'limits.maxEntriesPerKey'],
    maxUsersPerFinding: [int(1), 'limits.maxUsersPerFinding'],
    memory: [duration, 'limits.memoryMs'],
  },
};

/** @param {unknown} v @returns {v is Record<string, unknown>} */
const isObject = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);

/**
 * Validates a parsed config file and turns it into engine options plus the
 * shell's own settings.
 * @param {unknown} raw
 * @returns {{ options: AnalyzerOptions, settings: ShellSettings, errors: string[] }}
 */
export function parseConfig(raw) {
  /** @type {Record<string, any>} */
  const options = {};
  /** @type {Record<string, any>} */
  const shell = structuredClone(SHELL_DEFAULTS);
  /** @type {string[]} */
  const errors = [];
  if (!isObject(raw)) return { options, settings: SHELL_DEFAULTS, errors: ['the config must be a JSON object'] };

  /**
   * @param {string} path  Where the value goes, e.g. "spray.minUsers", or "shell.live.pollMs".
   * @param {unknown} value
   */
  const set = (path, value) => {
    const isShell = path.startsWith('shell.');
    const keys = (isShell ? path.slice(6) : path).split('.');
    let target = isShell ? shell : options;
    for (const key of keys.slice(0, -1)) target = target[key] ??= {};
    target[keys[keys.length - 1]] = value;
  };

  for (const [section, value] of Object.entries(raw)) {
    if (section.startsWith('$')) continue;
    const spec = SPEC[section];
    if (spec === undefined) {
      errors.push(`unknown setting "${section}"`);
    } else if (Array.isArray(spec)) {
      const [check, path] = spec;
      const result = check(value);
      if (result.ok) set(path, result.value);
      else errors.push(`"${section}" must be ${result.expected}`);
    } else if (!isObject(value)) {
      errors.push(`"${section}" must be an object`);
    } else {
      for (const [key, inner] of Object.entries(value)) {
        if (key.startsWith('$')) continue;
        const entry = spec[key];
        if (entry === undefined) {
          errors.push(`unknown setting "${section}.${key}"`);
          continue;
        }
        const result = entry[0](inner);
        if (result.ok) set(entry[1], result.value);
        else errors.push(`"${section}.${key}" must be ${result.expected}`);
      }
    }
  }
  return { options, settings: /** @type {ShellSettings} */ (shell), errors };
}

/**
 * The config-file form of resolved options, for `--print-config`.
 * @param {ResolvedOptions} o
 * @param {ShellSettings} [shell]
 */
export function toConfig(o, shell = SHELL_DEFAULTS) {
  return {
    bruteForce: { threshold: o.threshold, window: formatDuration(o.windowMs), ipv6Prefix: o.ipv6Prefix, typoAttempts: o.typoAttempts },
    possibleBreach: { lookback: formatDuration(o.lookbackMs), ignoreKeyLoginsAfterOthersFailures: o.ignoreKeyLoginsAfterOthersFailures },
    unusualHour: { night: o.night.join('-') },
    accountChange: { adminGroups: o.adminGroups },
    passwordSpray: {
      enabled: o.spray.enabled, minUsers: o.spray.minUsers, window: formatDuration(o.spray.windowMs),
      maxAttemptsPerUser: o.spray.maxAttemptsPerUser, countInvalidUsers: o.spray.countInvalidUsers,
    },
    distributedBruteForce: {
      enabled: o.distributed.enabled, minSources: o.distributed.minSources, minAttempts: o.distributed.minAttempts,
      window: formatDuration(o.distributed.windowMs), countInvalidUsers: o.distributed.countInvalidUsers,
      ignoreUsers: o.distributed.ignoreUsers,
    },
    slowGuessing: {
      enabled: o.slowGuessing.enabled, minAttempts: o.slowGuessing.minAttempts, minUsers: o.slowGuessing.minUsers,
      minSources: o.slowGuessing.minSources, window: formatDuration(o.slowGuessing.windowMs), ignoreUsers: o.slowGuessing.ignoreUsers,
    },
    newSource: {
      enabled: o.newSource.enabled, learning: formatDuration(o.newSource.learningMs),
      prefixV4: o.newSource.prefixV4, prefixV6: o.newSource.prefixV6, remember: formatDuration(o.newSource.rememberMs),
      sharedNetworkUsers: o.newSource.sharedNetworkUsers,
    },
    newKey: { enabled: o.newKey.enabled, learning: formatDuration(o.newKey.learningMs), remember: formatDuration(o.newKey.rememberMs) },
    sudoAbuse: {
      enabled: o.sudoAbuse.enabled, minGuesses: o.sudoAbuse.minGuesses,
      window: formatDuration(o.sudoAbuse.windowMs), ignoreUsers: o.sudoAbuse.ignoreUsers,
    },
    logTampering: {
      enabled: o.tampering.enabled, maxGap: formatDuration(o.tampering.maxGapMs),
      maxBackwards: formatDuration(o.tampering.maxBackwardsMs), allowDstJumps: o.tampering.allowDstJumps,
    },
    trustedNetworks: o.trustedNetworks,
    discord: { ...shell.discord },
    live: { incidentIdle: formatDuration(shell.live.idleMs), poll: formatDuration(shell.live.pollMs) },
    storage: {
      keep: shell.storage.keepMs === null ? null : formatDuration(shell.storage.keepMs),
      maxSize: shell.storage.maxBytes === null ? null : formatSize(shell.storage.maxBytes),
    },
    limits: {
      maxKeys: o.limits.maxKeys, maxEntriesPerKey: o.limits.maxEntriesPerKey,
      maxUsersPerFinding: o.limits.maxUsersPerFinding, memory: formatDuration(o.limits.memoryMs),
    },
  };
}
