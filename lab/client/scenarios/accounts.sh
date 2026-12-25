#!/bin/bash
# Changes to accounts, from a third workstation (172.30.0.22): dave creates a
# contractor who can't log in, sets a password, then allows logins; the
# contractor picks another password; dave resets alice's password, gives the
# games account root's UID, and deletes the contractor.
# Expected: account change, low for the new user, alice's password and the
# deletion, medium for the login shell and UID 0. The contractor's first
# password (part of creating the user) and own change are not reported.
source /scenarios/lib.sh

# -k: always ask, so that sudo and not the command reads the password.
readonly SUDO="echo lab-dave-pass | sudo -k -S -p ''"

log "dave creates a contractor without a login, then allows one"
with_key dave "$SUDO /usr/sbin/useradd -m -s /usr/sbin/nologin contractor
  { echo lab-dave-pass; echo 'contractor:Lab-first-2026'; } | sudo -k -S -p '' /usr/sbin/chpasswd
  $SUDO /usr/sbin/usermod -s /bin/bash contractor"

log "the contractor picks another password"
try_password contractor 'Lab-first-2026' "printf '%s\n' Lab-first-2026 Other-pick-77 Other-pick-77 | passwd 2>/dev/null"

log "dave resets alice's password, gives games UID 0, deletes the contractor"
with_key dave "{ echo lab-dave-pass; echo 'alice:Lab-reset-2026'; } | sudo -k -S -p '' /usr/sbin/chpasswd
  $SUDO /usr/sbin/usermod -o -u 0 games
  sleep 2
  $SUDO /usr/sbin/userdel -r contractor 2>/dev/null
  sleep 1"
log done
