#!/bin/bash

# Run only on a disposable macOS test machine: this changes admin trust settings.

set -ex

ANY_CA_PEM=integration-tests/one-existing-ca.pem
ANY_CA_SUBJECT="OU=GlobalSign Root CA - R3, O=GlobalSign, CN=GlobalSign"

reset() {
  security remove-trusted-cert -d $ANY_CA_PEM || true
  list | grep "$ANY_CA_SUBJECT"
}

list() {
  cargo test util_list_certs -- --nocapture 2>/dev/null
}

assert_missing() {
  set +e
  list | grep "$1"
  ret=$?
  set -e
  test $ret -eq 1
}

assert_exists() {
  list | grep "$1" > /dev/null
}

test_distrust_existing_root() {
  assert_exists "$ANY_CA_SUBJECT"
  security add-trusted-cert -d -r deny $ANY_CA_PEM
  assert_missing "$ANY_CA_SUBJECT"
  reset
}

AUTHORIZATION_RIGHT=com.apple.trust-settings.admin
AUTHORIZATION_BACKUP=$(mktemp /private/tmp/rustls-native-certs-authorization.XXXXXX)
AUTHORIZATION_SAVED=false

restore_authorization() {
  local status=$?
  local restore_status
  trap - EXIT
  trap '' HUP INT TERM
  set +e

  if [ "$AUTHORIZATION_SAVED" = true ]; then
    security authorizationdb write "$AUTHORIZATION_RIGHT" < "$AUTHORIZATION_BACKUP"
    restore_status=$?
    if [ "$restore_status" -ne 0 ]; then
      printf 'Failed to restore %s (exit %s); saved policy retained at %s\n' \
        "$AUTHORIZATION_RIGHT" "$restore_status" "$AUTHORIZATION_BACKUP" >&2
      if [ "$status" -eq 0 ]; then
        status=$restore_status
      fi
      exit "$status"
    fi
  fi

  if ! rm -f "$AUTHORIZATION_BACKUP"; then
    printf 'Failed to remove policy backup at %s\n' "$AUTHORIZATION_BACKUP" >&2
    if [ "$status" -eq 0 ]; then
      status=1
    fi
  fi
  exit "$status"
}

trap restore_authorization EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

security authorizationdb read "$AUTHORIZATION_RIGHT" > "$AUTHORIZATION_BACKUP"
plutil -lint "$AUTHORIZATION_BACKUP"
AUTHORIZATION_SAVED=true

# https://developer.apple.com/forums/thread/671582?answerId=693632022#693632022
security authorizationdb write "$AUTHORIZATION_RIGHT" allow

reset
test_distrust_existing_root
printf "\n*** All tests passed ***\n"
