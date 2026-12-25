#!/bin/bash
# What sudo refuses, from a second workstation (172.30.0.21): bob, who has no
# sudo rights, tries a command; dave gives the wrong password twice over (six
# guesses), then reads the first bytes of the password hashes.
# Expected: sudo abuse, medium for the wrong passwords and low for the others.
source /scenarios/lib.sh

log "bob tries sudo, which he is not allowed to use"
try_password bob 'lab-bob-pass' "echo lab-bob-pass | sudo -S -p '' /usr/bin/id" || true

log "dave gives the wrong password six times"
with_key dave "printf 'wrong\n%.0s' 1 2 3 | sudo -S -p '' /usr/bin/id
  printf 'wrong\n%.0s' 1 2 3 | sudo -S -p '' /usr/bin/id
  sleep 1" || true

log "dave looks at the password hashes"
with_key dave "echo lab-dave-pass | sudo -S -p '' /usr/bin/head -c 1 /etc/shadow >/dev/null
  sleep 1"
log done
