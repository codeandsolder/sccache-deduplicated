#!/usr/bin/env bash
# Resolve the exact preceding tree of the checked-out validation subject.
# GitHub can regenerate a synthetic PR merge against a newer base while
# retaining the original event payload. The commit's first parent, not the
# payload's stale base, owns the comparison.
set -euo pipefail

[[ $# == 3 ]] || { echo 'usage: ci-validation-base.sh EVENT EVENT_BASE SOURCE_SHA' >&2; exit 2; }
event=$1
event_base=$2
source=$3
[[ "$event_base" =~ ^[a-f0-9]{40}$ && "$source" =~ ^[a-f0-9]{40}$ ]]

case "$event" in
    pull_request)
        # Both parents must be available (checkout depth >= 2). Validate
        # that the merge actually includes the PR head named by the event.
        read -r base head extra <<< "$(git show -s --format=%P HEAD)"
        if [[ ! "$base" =~ ^[a-f0-9]{40}$ || "$head" != "$source" || -n "$extra" ]]; then
            echo 'ci-validation-base: checkout is not the expected two-parent PR merge' >&2
            exit 1
        fi
        if [[ "$base" != "$event_base" ]]; then
            printf 'ci-validation-base: event base %s differs from actual merge parent %s; validating the checked-out merge\n' "$event_base" "$base" >&2
        fi
        ;;
    push)
        if [[ "$(git rev-parse HEAD)" != "$source" ]]; then
            echo 'ci-validation-base: checkout does not match the push source' >&2
            exit 1
        fi
        base=$event_base
        ;;
    *) printf 'ci-validation-base: unsupported event %s\n' "$event" >&2; exit 2 ;;
esac
printf '%s\n' "$base"
