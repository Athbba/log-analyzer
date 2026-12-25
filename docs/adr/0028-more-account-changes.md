# ADR-0028: More kinds of account change

- Status: accepted
- Date: 2026-12-25

## Context

The account-change rule saw new users and additions to admin groups. After
getting in, attackers also change a password to lock the owner out, give a
service account a shell, turn an account into a second root by changing its
UID, or delete users. All of these are in the log. Admins do them too, and
everyone changes their own password.

## Decision

- **The same rule, not a new one.** The question (who changed this account, and
  had they broken in?) and the way to answer it are the same.
- **One run of a tool on one account is one finding,** also when
  `usermod -u 0 -s /bin/bash` changes two things. What happened is in optional
  fields (`deleted`, `password`, `uidFrom`, `shell`) that are absent otherwise.
  Findings stored before read as they did, and the original rules' behaviour is
  still checked against the frozen version.
- **Medium for what opens a closed door:** UID 0, a password for root (many
  servers have none), a login shell for an account that had `nologin`. The rest
  is low: a record of admin work.
- **People's own changes are not reported.** `passwd` and `chsh` need no root for
  one's own account. Without a sudo line, the change counts as the user's own if
  they have an SSH session open.
- **After a break-in everything is high,** own password included: that is how an
  attacker locks the owner out.
- **The password set while creating a user belongs to the creation,** for ten
  minutes, unless it is worse (after a break-in).

## Alternatives

- Reporting own password changes at low: true every few weeks for every user,
  and it says nothing.
- Medium in any session that began with a suspicious login, as in `sudo-abuse`:
  it would catch a stolen key that resets a colleague's password, now low. Left
  out until the simple version has been used for a while.
- Group removals, renames, expiry dates and home directories: rarer, and none of
  them gives anyone access.

## Consequences

- An admin setting root's password or a shell for a service account causes an
  alert: 6 of the 24 false alerts on the labelled corpus.
- Someone changing a user's password from a root shell while that user is
  logged in looks like the user's own change, and is not reported.
- `passwd -l` and `-u` are logged like a new password, so they are reported as
  "changed". `usermod -L` and `-U` say which.
- Editing `/etc/passwd` directly (or with `vipw`) leaves no line, and isn't seen.
- The database schema is unchanged; `events.action` has new values.
