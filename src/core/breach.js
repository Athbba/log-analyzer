// What counts as a break-in to an account, for the rules that ask what happened
// before: a login that followed guessing, as the guessing rules see it.

/** @typedef {import('../types.js').Finding} Finding */
/** @typedef {{ user: string, ip: string, time: number }} Breach  The login. */

/**
 * The break-in a finding reports, if it does.
 * @param {Finding} f
 * @returns {Breach | null}
 */
export function breachIn(f) {
  if (f.severity !== 'high') return null;
  switch (f.rule) {
    case 'possible-breach':
      return { user: f.user, ip: f.ip, time: f.time };
    case 'brute-force':
    case 'password-spray':
      return f.loggedIn && { user: f.loggedIn.user, ip: f.ip, time: f.loggedIn.time };
    case 'distributed-brute-force':
      return f.loggedIn && { user: f.user, ip: f.loggedIn.ip, time: f.loggedIn.time };
    case 'slow-guessing':
      return f.loggedIn && { user: f.loggedIn.user, ip: f.loggedIn.ip, time: f.loggedIn.time };
    default:
      return null;
  }
}
