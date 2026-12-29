#!/bin/sh
# One slot of the field campaign from this vantage point. A systemd timer
# starts it every two hours at this vantage's own minute, so the vantage
# points take turns and never load the server at the same moment. Each slot
# measures every tier and the TLS 1.3 baseline 100 times against the
# Nuremberg server with QUIC's standard initial window (RFC 9002), and 100
# times against its twin instance, whose 64,000-byte initial window is larger
# than any tier's flight. The two alternate in order from slot to slot.
# During the campaign's first day the Helsinki vantage also measures a
# dedicated-core copy of the server between the two.
set -u
. /opt/caltrop/vantage.env
export CALTROP_OPERATOR=MSBJ CALTROP_MACHINE
SERVER=78.18.15.82
START=$(date -u -d '2026-12-20 16:00:00' +%s)
END=$(date -u -d '2026-12-30 16:00:00' +%s)
NOW=$(date -u +%s)
[ "$NOW" -ge "$START" ] && [ "$NOW" -lt "$END" ] || exit 0
SLOT=$(( (NOW - START) / 7200 ))
STAMP=$(date -u +%Y%m%d-%H%M%SZ)
DATA=/opt/caltrop/data/field
RUN=/opt/caltrop/run
mkdir -p "$DATA/campaign" "$DATA/campaign-wide" "$RUN"
LOG="$DATA/campaign/run-$STAMP-$SLUG.log"
SSH="ssh -T -i /opt/caltrop/keys/bundles -o BatchMode=yes -o ConnectTimeout=20 -o UserKnownHostsFile=/opt/caltrop/keys/known_hosts -o StrictHostKeyChecking=yes"

echo "Slot $SLOT of the field campaign from $VANTAGE, started $STAMP." > "$LOG"
if ! $SSH "root@$SERVER" | tar -x -C "$RUN" >> "$LOG" 2>&1; then
    echo "Could not fetch the Nuremberg trust bundles, so the last ones are used." >> "$LOG"
fi

measure() { # what, address, baseline port, bundle, window option, results folder
    echo "Measuring $1." >> "$LOG"
    /opt/caltrop/bin/caltrop-client --server "$2" --baseline-port "$3" --bundle "$4" $5 \
        --count 100 --vantage "$VANTAGE" --out "$6" >> "$LOG" 2>&1
}
standard() {
    measure "the standard initial window" "$SERVER:4433" 4443 "$RUN/trust.bundle" "" "$DATA/campaign"
}
wide() {
    measure "the 64,000-byte initial window" "$SERVER:4435" 4445 "$RUN/trust-wide.bundle" \
        "--initial-window 64000" "$DATA/campaign-wide"
}
dedicated() {
    [ -n "${DEDICATED:-}" ] && [ "$NOW" -lt $((START + 86400)) ] || return 0
    mkdir -p "$DATA/campaign-dedicated" "$RUN/dedicated"
    if ! $SSH "root@$DEDICATED" | tar -x -C "$RUN/dedicated" >> "$LOG" 2>&1; then
        echo "Could not fetch the dedicated-core server's trust bundle, so the last one is used." >> "$LOG"
    fi
    measure "the dedicated-core server" "$DEDICATED:4433" 4443 "$RUN/dedicated/trust.bundle" "" \
        "$DATA/campaign-dedicated"
}

if [ $((SLOT % 2)) -eq 0 ]; then
    standard; dedicated; wide
else
    wide; dedicated; standard
fi
echo "Slot $SLOT finished at $(date -u +%Y%m%d-%H%M%SZ)." >> "$LOG"
