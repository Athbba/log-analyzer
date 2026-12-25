# Detections

What each rule looks for, which log lines it reads, how to tune it, and when
it is wrong. Settings are shown as they appear in the config file
(`log-analyzer.config.json`; run `node bin/analyze.js --print-config` for the
full list with current values). Measured precision and recall are in
[evaluation.md](evaluation.md).

Every finding is labelled with the [MITRE ATT&CK](https://attack.mitre.org/)
techniques it is evidence of (Enterprise, ATT&CK v20): in the terminal report
(`ATT&CK T1110.001 Brute Force: Password Guessing`), as an `attack` array of
`{ id, name }` on each finding in the JSON output and in the SQLite `data`
column, and as links on the dashboard's incident page. The labels are worked
out from the finding itself ([ADR-0017](adr/0017-attack-labels.md)).

| Rule | Finds | Severity |
|---|---|---|
| [Brute force](#brute-force) | many failed logins from one source in a short time | medium; high if that source logs in |
| [Password spray](#password-spray) | many real accounts tried a few times each from one source | medium; high on a login as one of them |
| [Distributed brute force](#distributed-brute-force) | one account guessed from many sources | medium (low from the account's own networks); high on a login from one of them |
| [Slow guessing](#slow-guessing) | guesses too few or too far apart for the three above, over a day | medium when aimed at accounts in use, otherwise low; high on a login by the guesser |
| [Possible breach](#possible-breach) | a login from a source that just failed | low; high after 5+ failures or a brute force |
| [New source](#new-source) | a login from a network the user never used | low for keys and between internal networks, medium for passwords |
| [New key](#new-key) | a login with an SSH key the user never used | low; medium from a network that is new too; high after a break-in to the account |
| [Unusual hour](#unusual-hour) | a login in the night window | low |
| [Account change](#account-change) | a new user, or a user given admin rights | low, medium, or high if made from a breached session |
| [Sudo abuse](#sudo-abuse) | wrong sudo passwords, commands sudo refused, risky commands | low or medium; medium after a suspicious login, high in a session that broke in |
| [Log tampering](#log-tampering) | lines removed from or spliced into the log, truncation | low (gaps, NULs), medium (time going back), high (truncation) |

| Rule (`rule` in JSON) | ATT&CK techniques |
|---|---|
| `brute-force` | T1110.001 |
| `password-spray` | T1110.003 |
| `distributed-brute-force` | T1110.001 |
| `slow-guessing` | T1110.001, or T1110.003 when it tried more than two accounts |
| `possible-breach` | T1110.001, T1078.003 |
| `new-source` | T1078.003, T1021.004 |
| `new-key` | T1098.004, T1078.003 |
| `unusual-hour` | T1078.003 |
| `account-change` | T1136.001 for a new account, T1098.007 for admin rights (both when a new account gets them) |
| `sudo-abuse` | T1548.003, with T1110.001 for wrong passwords, T1003.008 for reading password hashes, T1685 for stopping the logging, T1685.006 for destroying logs |
| `log-tampering` | T1685.006 |

**Sources.** Rules that count attempts count them per *source*: an IPv4
address, or an IPv6 /64 (`bruteForce.ipv6Prefix`; 128 means exact addresses).
An IPv6 attacker usually controls a whole /64 and could otherwise use a fresh
address for every guess. Incidents group findings by the same source.

**Trusted networks.** `trustedNetworks` lists CIDRs (for example
`["10.0.0.0/8"]`) that the spray, distributed, slow-guessing and new-source rules never
report. The new-key rule still reports a new key from them, at low severity.
Brute force and possible breach still apply to them: an internal
machine hammering passwords is worth knowing about.

## Brute force

**Looks for** `threshold` (5) or more failed logins from one source within
`window` (10 minutes), fail2ban's defaults. Every failure inside such a window
is part of the attack; failures less than a window apart join the same
finding, so one attack is one finding.

**Reads** sshd's `Failed <method> for [invalid user] <name> from <ip> port <n>`
lines, counting rsyslog's `message repeated N times: [ … ]` as N. The PAM
`authentication failure` and `Invalid user` lines describe the same attempts
and are not counted, which would double the total.

A connection that ends before login without any `Failed …` line counts as one
failed login: `Connection closed by authenticating user root <ip> port <n>`, and
the `reset by`, `Disconnected from` and `maximum authentication attempts
exceeded` variants. On a server that only accepts keys that is all sshd logs
about an attempt on a real account
([ADR-0019](adr/0019-connections-that-end-before-login.md)). This holds for
every rule that counts failed logins.

**Typos:** one or two failures (`typoAttempts`) followed by a login as the same
user from the same source stop counting, unless an attack is already under way.
Several people behind one office address who mistype within ten minutes are not
a brute force ([ADR-0022](adr/0022-fewer-false-alerts.md)). 0 counts them all.

**Tuning:** `bruteForce.threshold`, `bruteForce.window`, `bruteForce.ipv6Prefix`,
`bruteForce.typoAttempts`;
also `--threshold` and `--window` on the command line.

**False positives:** someone who mistypes five times and gives up (4 in the
corpus); a misconfigured client retrying a wrong password.

**Misses:** attacks slower than the threshold allows (3–4 guesses per 10
minutes). The rules below cover the slow variants.

**ATT&CK:** [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/). Many guesses at one account from one source.

## Password spray

**Looks for** one source failing against at least `minUsers` (6) **existing**
accounts within `window` (1 hour), each tried no more than
`maxAttemptsPerUser` (2) times. This is the attack brute force misses: no
single account (and, done slowly, no ten-minute window) gets many guesses.

**Why only existing accounts:** internet scanners cycle through names like
`admin`, `oracle` and `ubuntu`, which sshd logs as `invalid user`. A spray aimed
at your server uses accounts that exist. `countInvalidUsers: true` counts both.

**Typo handling:** a failure followed by a successful login as the same user
from the same source, before a spray is detected, is a typo and is taken back
out. This is what keeps an office NAT, where several people mistype their
password in one morning, from looking like a spray. After a spray is detected,
such a login is the spray succeeding, and makes the finding high, if it comes
within `window` of the last guess.

**Tuning:** `passwordSpray.minUsers`, `.window`, `.maxAttemptsPerUser`,
`.countInvalidUsers`, `.enabled`.

**False positives:** none in the corpus. Conceivable: a script testing one
password against many service accounts.

**Misses:** sprays of 3–5 accounts (0 of 14 caught in the corpus). With [slow
guessing](#slow-guessing), 10 of them are reported anyway; lowering `minUsers`
catches more, at the risk of the office-NAT pattern.

**ATT&CK:** [T1110.003 Brute Force: Password Spraying](https://attack.mitre.org/techniques/T1110/003/). One or two guesses each at many accounts, to stay under lockouts.

## Distributed brute force

**Looks for** failed logins for one existing account from at least
`minSources` (4) sources within `window` (1 hour), totalling at least
`minAttempts` (8). Botnets do this to stay under per-source defences such as
fail2ban. The finding has no single source IP; its incident is "user <name>".

**Severity:** low while every source is in a network the account already logs in
from (`newSource.prefixV4` and `.prefixV6` set its size), medium as soon as one
is not, and high if any of them logs in as that account within `window` plus
`possibleBreach.lookback` (1½ hours) of the last guess.

**Tuning:** `distributedBruteForce.minSources`, `.minAttempts`, `.window`,
`.countInvalidUsers`, `.ignoreUsers`, `.enabled`, and `trustedNetworks`.

**False positives:**

- **A misconfigured internal service**: several CI runners or monitoring hosts
  with an expired credential failing for the same account (11 of the 12 false
  positives in the corpus). They are low, so not alerts, when the account
  already logs in from their network (all but 1 in the corpus). Trusting
  internal networks removes them.
- **root on an internet-facing server** is guessed by unrelated scanners all
  the time. That is a real distributed attack, but a constant one; with
  `PermitRootLogin no`, add `root` to `ignoreUsers`.

**Misses:** attacks from 2–3 sources, or with fewer than 8 attempts in all. From
3 sources, [slow guessing](#slow-guessing) finds them.

**ATT&CK:** [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/): the same guessing, spread over many sources. ATT&CK has no separate technique for where the guesses come from.

## Slow guessing

**Looks for** guessing that stays under the limits above, over a whole day
(`window`, 24 hours), from two sides:

- **one source** that failed `minAttempts` (8) times, or against `minUsers` (3)
  existing accounts other than root;
- **one account** that failed `minAttempts` (8) times from at least `minSources`
  (3) sources. root is left out: every scanner tries it.

It has to take longer than `bruteForce.window` (10 minutes); anything faster is
for the other rules, and what they report isn't reported again for a day. A
finding about a source is filed under its address, one about an account under
"user <name>".

**Doesn't count:**

- usernames that don't exist, though the finding says how many were tried;
- failures from a network the user has logged in from, or that
  `newSource.sharedNetworkUsers` (2) others have;
- up to `bruteForce.typoAttempts` (2) failures before a login as the same user from
  the same source, or from elsewhere within `possibleBreach.lookback` (30 minutes).

**Severity:** medium when at least one account it tried is in use: someone has
logged in to it before. A scanner's list has `mail` and `backup` on it, but not
your users. It stays low while more of the names a source tries don't exist than
do, and for an internal address that fails for a single account, which is mostly an
old password in a script. High when the guesser logs in within `window` of the last
guess: a source as an account it tried, or as anyone with a password; for one
account, any of the sources as that account.

**Tuning:** `slowGuessing.minAttempts`, `.minUsers`, `.minSources`, `.window`,
`.ignoreUsers`, `.enabled`, and `trustedNetworks`.

**False positives:** at low, scanners that keep coming back and old passwords in
scripts (58 of the 63 in the corpus). At medium, a phone that keeps trying an old
password from a mobile network (2), and scanners that try an account an attacker had
logged in to (3). In the corpus, 34 of 42 slow attacks are found, and it also
reports most of the sprays and shared attacks that are too small for the rules
above ([ADR-0029](adr/0029-slow-guessing.md)).

**Misses:** fewer than 8 guesses at one or two accounts; two sources sharing one
account; more than a day between guesses; guessing from the user's own network. In
the first hours of a new log nobody has logged in yet, so a real attack may be low.

**ATT&CK:** [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/), or [T1110.003 Password Spraying](https://attack.mitre.org/techniques/T1110/003/) when it tried more than two accounts.

## Possible breach

**Looks for** a successful login from a source that failed within `lookback`
(30 minutes) before it. High when those failures reach the brute-force
threshold or a brute force from that source covers the login; low for the odd
mistyped password. If a brute force becomes visible only after the login (four
failures, the login, a fifth failure), the finding is escalated then.

**Shared IPs:** a **key** login after a few failures for *other* usernames from
the same IP is not reported (`possibleBreach.ignoreKeyLoginsAfterOthersFailures`,
on by default). That is a colleague behind the same office NAT; a key can't be
the payoff of guessing someone else's password. The Docker lab found this false
positive. If a brute force from the IP covers the login after all, it is
reported, at high.

**Typos:** one or two failures (`bruteForce.typoAttempts`) before a login as the
same user make that login low, and then stop counting. Otherwise, once five
people in an office had mistyped within half an hour, everyone who logged in
after them would be a high-severity break-in. Failures for anyone who hasn't
logged in go on counting.

**Aborted connections:** a login after nothing but connections that ended
before login, with no wrong password logged, is not reported below the
brute-force threshold. `ssh-copy-id` and Ctrl+C at the password prompt look
exactly like that.

**Tuning:** `possibleBreach.lookback` (`--lookback`).

**False positives:** typos, by design reported at low: they are context. None at
high in the corpus.

**Misses:** someone who gets into several accounts within two tries each is
reported at low for each. The new-source rule reports the first two of those
logins at medium.

**ATT&CK:** [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) for the failures, and [T1078.003 Valid Accounts: Local Accounts](https://attack.mitre.org/techniques/T1078/003/) for the login that follows: guessing that ends in a working account.

## New source

**Looks for** a successful login from a network the user has never logged in
from: the /24 (IPv4) or /64 (IPv6) around the address, so a home connection
that changes address within its ISP block isn't new each time. Stolen
credentials are usually used from the attacker's own infrastructure, so this
catches logins that look normal in every other way: no failures, daytime, the
right password.

**Baseline:** the first `learning` (24 hours) of the log only build it. A
user's first-ever login is never reported; new accounts are the account-change
rule's job. A network that `sharedNetworkUsers` (2) other users already log in
from is known for everyone: that is an office NAT or a VPN exit, not an
attacker. Logins from trusted networks build the baseline but are never
reported. Networks are forgotten after `remember` (90 days) without a login.

**Severity:** medium for password logins, low for key logins (a key can't be
guessed, so a key login from somewhere new is more often travel). Also low when
a user who works from one internal network (RFC 1918 or IPv6 unique local) logs
in from another: usually a different floor or the VPN, but also what an attacker
moving between machines looks like.

**Tuning:** `newSource.learning`, `.prefixV4`, `.prefixV6`, `.remember`,
`.sharedNetworkUsers`, `.enabled`, and `trustedNetworks`.

**False positives:** inherent. A user travelling, a new ISP, a new VPN exit, or
the first few people through a new office NAT all look exactly like stolen
credentials from the log alone. In the corpus: 28 from travel and 15 from the
office NAT, against 24 real stolen-credential logins, all caught. None of the 43
is more than low, so none is an alert. This is why
the rule is low or medium and never high on its own; it adds weight to an
incident rather than being one.

**ATT&CK:** [T1078.003 Valid Accounts: Local Accounts](https://attack.mitre.org/techniques/T1078/003/), an account used from somewhere it never was, and [T1021.004 Remote Services: SSH](https://attack.mitre.org/techniques/T1021/004/), the way in.

## New key

**Looks for** a successful login with an SSH key the user has never logged in
with. An attacker who got in once often adds their own key to
`~/.ssh/authorized_keys`, which keeps working after the password is changed;
the first login with it is where that shows in the log
([ADR-0026](adr/0026-new-ssh-keys.md)).

**Reads** the key type and fingerprint at the end of sshd's `Accepted publickey
for <name> from <ip> port <n> ssh2: ED25519 SHA256:…` (or the MD5 form of older
servers).

**Baseline:** the first `learning` (24 hours) of the log only build it. Someone
who has only used a password until now is reported at their first key. An
account's very first login is not, unless another account already uses that key:
the finding lists those accounts. Keys are forgotten after `remember` (90 days)
without a login.

**Severity:** low, because people get new keys too. Medium when the network is
also new for the user, by the same test as [New source](#new-source) (shared,
trusted, and other internal networks don't count). High when the account was
broken into in the last `limits.memory` (7 days): a high-severity possible
breach, or a brute force, spray, distributed attack or slow guessing that ended in
a login.

**Tuning:** `newKey.learning`, `.remember`, `.enabled`, and `trustedNetworks`.

**False positives:** a new laptop, a key rotation, or a second device first used
after the learning period, at low; the same while travelling, at medium. After a
real break-in, the user's own new key is reported at high too: check that the
fingerprint is theirs. In the corpus, 17 of 20 planted keys are caught, all at
medium or high, against 40 harmless new keys: 31 at low, 8 at medium from new
laptops first used while travelling, and 1 at high after a break-in. The 3
missed are on an account that never logged in before.

**Misses:** a stolen copy of a key the user already has (its fingerprint is the
same; New source may see it), a planted key on an account that never logged in
before, and servers that don't log fingerprints (OpenSSH before 6.3).
Certificates are left out, because they are often issued anew for every login.
A break-in only recognized as one after the key was used doesn't raise it.

**ATT&CK:** [T1098.004 Account Manipulation: SSH Authorized Keys](https://attack.mitre.org/techniques/T1098/004/), how the key got there, and [T1078.003 Valid Accounts: Local Accounts](https://attack.mitre.org/techniques/T1078/003/), its use.

## Unusual hour

**Looks for** a successful SSH login during `night` (01:00–04:59), by the
server's own clock. Times are never converted between timezones: "3 AM" is 3
AM where the server is. The end hour is excluded so a 05:30 backup job isn't
flagged; windows can wrap midnight (`22-6`).

**Tuning:** `unusualHour.night` (`--night`).

**False positives:** on-call admins and night jobs, by design at low: context.

**ATT&CK:** [T1078.003 Valid Accounts: Local Accounts](https://attack.mitre.org/techniques/T1078/003/). An unusual time is weak evidence of an account in the wrong hands.

## Account change

**Looks for** changes to user accounts, from the lines the account tools write
([ADR-0028](adr/0028-more-account-changes.md)):

| Change | Tools | Severity |
|---|---|---|
| new user | `useradd`, `adduser` | low; medium with UID 0 or in an admin group |
| added to an admin group (`sudo`, `wheel`, `admin`) | `usermod`, `gpasswd` | medium |
| UID changed | `usermod -u` | low; medium to 0, the same as root |
| login shell changed | `usermod -s`, `chsh` | low; medium from `nologin` or `false` to a real shell |
| password changed, locked or unlocked | `passwd`, `chpasswd`, `usermod` | low; medium for root's, unless locked |
| user deleted | `userdel`, `deluser` | low |
| any of these from an IP that had broken in | | high |

Not reported: people changing their own password or shell, unless from an IP
that had broken in; the password set within ten minutes of creating a user; and
additions to other groups.

The tools
don't log who ran them or from where, so the rule works it out: the `sudo`
line that ran the tool names the user, and that user's SSH sessions open at the
time give the IP. "Broken in" means a high possible breach from one of those IPs,
or slow guessing that got in.

**Tuning:** `accountChange.adminGroups` (`--admin-groups`).

**Limits:** a change made from a root shell has no sudo line, so every open
session is a candidate. sudo's `PWD=` is user-controlled and precedes
`COMMAND=`, so a directory named `x ; COMMAND=…` can disguise the command; the
effect is the same weaker attribution. sudo's JSON log format would remove the
ambiguity. A password changed from a root shell while its owner is logged in
looks like the owner's own change. `chsh` doesn't log the old shell, so a
service account opened with it is only low. `passwd -l` and `-u` are logged like
a new password. Editing `/etc/passwd` directly leaves no line.

**False positives:** at medium, an admin setting root's password or giving a
service account a shell. The low ones are a record of admin work, not a claim
that something is wrong.

**ATT&CK:** [T1136.001 Create Account: Local Account](https://attack.mitre.org/techniques/T1136/001/) when the account is new, [T1098.007 Account Manipulation: Additional Local or Domain Groups](https://attack.mitre.org/techniques/T1098/007/) when it gets admin rights (`adminGroups`), both for a backdoor account created straight into `sudo`. A changed UID, shell or password is [T1098 Account Manipulation](https://attack.mitre.org/techniques/T1098/); a deleted user or locked password is [T1531 Account Access Removal](https://attack.mitre.org/techniques/T1531/).

## Sudo abuse

**Looks for** someone on the server trying to get root's rights, or using them
for what attackers do next ([ADR-0027](adr/0027-sudo-abuse.md)). Three signs,
each its own finding (`kind`):

- **wrong-password** (medium): `minGuesses` (6) or more wrong sudo
  passwords. sudo asks three times, so that is two failed commands. Someone who
  got in with a stolen key doesn't know the password. The finding also says what
  sudo ran next, because the last guess may have been right.
- **not-allowed** (low): sudo refused because the user has no rights, or not to
  that command. A service account such as `www-data` here can mean a hole in a
  web application.
- **risky-command** (low): sudo ran a command that reads password hashes
  (`/etc/shadow`), stops the logging (rsyslog, journald, auditd), or removes or
  overwrites the main logs. The list is in
  [sudo-risk.js](../src/core/sudo-risk.js).

**Severity** depends mostly on the session. If one of the user's SSH sessions
open at the time began with a suspicious login (a medium new source, new key or
possible breach), the first sign of any kind is medium. If it broke in (as for
[New key](#new-key)), it is high.

**Reads** the lines sudo writes for each command: `<user> : <reason> ; TTY=… ;
PWD=… ; USER=… ; COMMAND=…`, where the reason is there only if it refused.
Signs of one kind, by one user on one server, each within `window` (10 minutes)
of the one before, are one finding.

**Tuning:** `sudoAbuse.minGuesses`, `.window`, `.ignoreUsers` (for example a
monitoring agent whose sudo rule is missing), `.enabled`.

**False positives:** someone who forgot their password, at medium; new
colleagues without sudo rights, misconfigured agents, and admins who really do
read `/etc/shadow` or clean up logs, at low. In the corpus, 46 of 51 attacks are
found: all 17 after a break-in at high, 15 of 20 guesses with a stolen key at
medium, and all 14 from a web shell at low. Against them are 25 harmless
findings, 8 of them medium (forgotten passwords).

**Misses:** fewer than six wrong passwords when the login itself was not
suspicious (4 of the 5 missed; the fifth was wiped from the log), and wrong
passwords followed by the right one within one command, which sudo doesn't
report. A root shell (`sudo -i`, `sudo su`) is not reported, because admins open
them all day, and nothing done in it is logged. Risky commands are recognized by
their text, so a script, a wildcard, or a very long command (sudo splits its log
line) hides them. Tested with the original sudo; other implementations, such as
sudo-rs, may word their refusals differently.

**ATT&CK:** [T1548.003 Abuse Elevation Control Mechanism: Sudo and Sudo Caching](https://attack.mitre.org/techniques/T1548/003/) for all of it, with [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) for wrong passwords, [T1003.008 OS Credential Dumping: /etc/passwd and /etc/shadow](https://attack.mitre.org/techniques/T1003/008/), [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/) for stopping the logging, and [T1685.006 Clear Linux or Mac System Logs](https://attack.mitre.org/techniques/T1685/006/).

## Log tampering

**Looks for** traces that lines were removed from or added to the log:

- **gap** (low): no lines for more than `maxGap` (2 hours). On a normal Debian or
  Ubuntu host cron writes to auth.log at least hourly, so hours of silence mean
  the logger was down, the machine was off, or lines were deleted.
- **backwards** (medium): a line more than `maxBackwards` (5 minutes) earlier
  than the line before it, as when old lines are spliced in. Small steps back
  (NTP, several writers) are normal.
- **nul-bytes** (low): lines containing NUL characters, left by truncating or
  zero-filling a file that is still being written. The NULs are stripped and
  the rest of the line is still read.
- **truncated** (high, live mode only): the file got shorter without being
  rotated.

**DST:** with RFC 3339 timestamps the offsets turn each line into a real
instant, so gaps and steps are measured in real time and the end of DST is
invisible. Classic syslog timestamps have no offset, so a one-hour step back is
allowed (`allowDstJumps`).

**Needs the whole log**, so it runs when the CLI reads a file or stdin, but not
through the `analyze(events)` API, which only sees authentication events.

**Tuning:** `logTampering.maxGap`, `.maxBackwards`, `.allowDstJumps`, `.enabled`.

**False positives:** maintenance downtime and reboots (8 in the corpus, against
26 real tamperings). **Misses:** wiping less than `maxGap` of lines leaves no
gap long enough (1 of 26 missed).

**ATT&CK:** [T1685.006 Disable or Modify Tools: Clear Linux or Mac System Logs](https://attack.mitre.org/techniques/T1685/006/). ATT&CK v20 moved this from T1070.002 (Indicator Removal) to the new Defense Impairment tactic; older tools may still show the old ID.

## What no rule can see

- **Forged lines.** auth.log doesn't authenticate the program name, so any
  local user can write a line that looks like sshd's with `logger -t sshd`. The
  analyzer is only as trustworthy as the system logger.
- **Successful logins with stolen keys from a known network**, with no failures,
  at normal hours: they look exactly like the real user.
