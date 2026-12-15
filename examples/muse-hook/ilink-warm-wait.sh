#!/usr/bin/env bash
# Warm wait: after sending a reply, the worker stays alive for a short
# idle window instead of exiting, so a follow-up message from the user
# is handled by the already-warm worker (context loaded) instead of
# paying a full cold start per message.
#
# Protocol: this script owns the marker file $STATE_DIR/ilink-warm.json
# ({since, activity, heartbeat, until}). While the marker's heartbeat
# is fresh, the hook script does NOT wake a second worker for newly
# landed batches — this waiter sees the pending file within seconds
# and the worker claims it. If the worker dies, the heartbeat goes
# stale and the hook resumes normal waking on its own (self-healing).
#
# Run it once after each reply. It blocks, refreshing the heartbeat,
# and prints exactly one line:
#   NEW_MESSAGES  a batch is waiting in the pending queue — claim it
#                 and handle it WITHOUT re-reading context files
#   IDLE_TIMEOUT  nobody spoke for ILINK_WARM_IDLE seconds — exit
#   TOTAL_CAP     this warm session hit ILINK_WARM_TOTAL seconds
#                 since it started — exit (next message wakes fresh)
#
# Env: ILINK_HOOK_STATE_DIR (legacy alias ILINK_HOOK_STATE),
#      ILINK_WARM_IDLE (default 900 = 15 min), ILINK_WARM_TOTAL
#      (default 3600 = 60 min), ILINK_WARM_POLL (default 1).
# Defaults match the production deployment: a follow-up within
# 15 minutes stays warm, continuous chat is capped at 60 minutes.
# Pending is checked every second, but the marker heartbeat is only
# rewritten every ~10s (the hook treats <=45s as fresh).
set -uo pipefail
umask 077

STATE_DIR=${ILINK_HOOK_STATE_DIR:-${ILINK_HOOK_STATE:-$HOME/hooks/state}}
WARM=$STATE_DIR/ilink-warm.json
PENDING=$STATE_DIR/ilink-pending.json
IDLE=${ILINK_WARM_IDLE:-900}
TOTAL=${ILINK_WARM_TOTAL:-3600}
POLL=${ILINK_WARM_POLL:-1}
# Numeric env must be positive integers; anything else falls back to
# the default with a stderr note instead of an arithmetic crash or a
# busy loop (POLL=0/abc).
for _pair in "IDLE 900" "TOTAL 3600" "POLL 1"; do
  set -- $_pair
  eval "_val=\$$1"
  case "$_val" in
    ''|*[!0-9]*|0)
      echo "ilink-warm-wait: $1=$_val invalid, using $2" >&2
      eval "$1=$2" ;;
  esac
done
mkdir -p "$STATE_DIR"
chmod 700 "$STATE_DIR" 2>/dev/null || true

now_s=$(date +%s)
# Continue `since` from an existing marker so the total cap spans the
# whole warm session across successive waits; a marker left by a dead
# session has its cap in the past and ends this call immediately.
since=$now_s
if [ -f "$WARM" ]; then
  prev=$(jq -r '.since // empty' "$WARM" 2>/dev/null || true)
  case "$prev" in
    ''|*[!0-9]*) : ;;  # malformed marker: ignore it
    *) [ "$prev" -le "$now_s" ] && since=$prev ;;
  esac
fi
activity=$now_s
cap=$((since + TOTAL))
deadline=$((activity + IDLE))
[ "$deadline" -gt "$cap" ] && deadline=$cap

write_marker() {
  local tmp="$WARM.tmp.$$"
  jq -n --argjson s "$since" --argjson a "$activity" \
        --argjson h "$(date +%s)" --argjson u "$cap" \
        '{since: $s, activity: $a, heartbeat: $h, until: $u}' \
        > "$tmp" 2>/dev/null && chmod 600 "$tmp" 2>/dev/null && mv "$tmp" "$WARM" 2>/dev/null || true
}
write_marker
last_write=$now_s

while :; do
  n=$(date +%s)
  if [ -s "$PENDING" ]; then
    cnt=$(jq '[.msgs[]?] | length' "$PENDING" 2>/dev/null || echo 0)
    if [ "${cnt:-0}" -gt 0 ] 2>/dev/null; then
      # Keep the marker: its heartbeat going stale is what re-arms the
      # hook if this worker dies before claiming the batch.
      echo NEW_MESSAGES
      exit 0
    fi
  fi
  if [ "$n" -ge "$deadline" ]; then
    rm -f "$WARM"
    if [ "$n" -ge "$cap" ]; then echo TOTAL_CAP; else echo IDLE_TIMEOUT; fi
    exit 0
  fi
  if [ $((n - last_write)) -ge 10 ]; then
    write_marker
    last_write=$n
  fi
  sleep "$POLL"
done
