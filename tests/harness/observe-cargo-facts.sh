#!/usr/bin/env bash
# Existing disposable root fixture only: never elevate the Cargo client, and
# expose only a boolean about its exact bulk holder, not the active list.
set -euo pipefail
test "$(id -u)" = 0
test -f /run/sccache-shared/managed-rust-test
project=$1 uid=$2 gid=$3 subject=$4
[[ "$SCCACHE_SERVER_UDS" == /run/native-inspection-*/client.sock ]]
[[ "$project" == "${SCCACHE_SERVER_UDS%/*}/project" ]]
[[ "$subject" == /run/sccache-managed-ci-bin/sccache && "$uid" != 0 ]]
exec 5>&1
coproc CARGO_TEST {
  # The test sends a holder PID on fd 3 and reads a boolean on fd 4.
  # Keep ordinary test output on the CI log and normal stdin at EOF.
  exec 3>&1 4<&0 1>&5 5>&- 0</dev/null
  cd "$project"
  exec /usr/bin/setpriv --reuid "$uid" --regid "$gid" --clear-groups \
    /bin/bash "$project/check" "$subject"
}
test_pid=$CARGO_TEST_PID
exec 7<&"${CARGO_TEST[0]}" 8>&"${CARGO_TEST[1]}"
exec 5>&-
while IFS= read -r pid <&7; do
  [[ "$pid" =~ ^[1-9][0-9]{0,9}$ ]] || exit 73
  # The request, permissions and physical-child count are exactly the same
  # as production administration. No request goes to any production daemon.
  active=$("$subject" --active-compiles)
  if /usr/bin/jq -e --argjson pid "$pid" \
      'any(.[]; .client_pid == $pid and .phase == "compiler_query" and .compiler_children == 1)' \
      >/dev/null <<<"$active"; then
    printf 'Sole ordinary admission held: client_pid=%s phase=compiler_query compiler_children=1\n' "$pid"
    printf 'yes\n' >&8
  else
    printf 'no\n' >&8
  fi
done
wait "$test_pid"
