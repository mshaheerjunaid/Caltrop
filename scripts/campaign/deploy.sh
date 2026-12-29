#!/bin/sh
# Installs the campaign on the servers that provision.py listed in
# servers.json in the current folder: the client, its script, timer and
# trust-bundle key on each vantage point, and the server with its own PKI on
# the dedicated-core twin. It uses the binaries built on the Nuremberg server,
# so every machine runs the same build.
set -eu
V=$(cd "$(dirname "$0")" && pwd)
J=$PWD/servers.json
ip() { python3 -c "import json,sys;print(json.load(open('$J'))['$1']['ip'])"; }
NBG=$(ip nuremberg); DED=$(ip dedicated)
O="-o StrictHostKeyChecking=accept-new -o ConnectTimeout=20 -o BatchMode=yes -i ${CALTROP_SSH_KEY:-$HOME/.ssh/caltrop}"
TMP=$(mktemp -d)
scp -q $O root@$NBG:/opt/caltrop/bin/caltrop-client root@$NBG:/opt/caltrop/bin/caltrop-server \
    root@$NBG:/etc/systemd/system/caltrop-server.service "$TMP/"

# The dedicated-core twin: the same server, its own PKI, port 4433 and 4443.
ssh $O root@$DED 'cloud-init status --wait >/dev/null; id caltrop >/dev/null'
scp -q $O "$TMP/caltrop-server" "$V/caltrop-bundles" root@$DED:/tmp/
sed 's/Hetzner CX23, Nuremberg/Hetzner CCX13, Nuremberg/' "$TMP/caltrop-server.service" > "$TMP/ded.service"
scp -q $O "$TMP/ded.service" root@$DED:/etc/systemd/system/caltrop-server.service
ssh $O root@$DED "set -e; install -m 755 /tmp/caltrop-server /opt/caltrop/bin/; install -m 755 /tmp/caltrop-bundles /usr/local/bin/;
    chown caltrop:caltrop /opt/caltrop/run; grep -q 'caltrop vantage bundles' /root/.ssh/authorized_keys ||
    echo 'command=\"/usr/local/bin/caltrop-bundles\",restrict $(cat $HOME/.ssh/caltrop_bundles.pub)' >> /root/.ssh/authorized_keys;
    systemctl daemon-reload; systemctl enable --now caltrop-server; sleep 20; systemctl is-active caltrop-server; ls /opt/caltrop/run"

# Host keys the vantage points may trust: Nuremberg and its dedicated twin.
ssh-keyscan -T 20 -t ed25519 $NBG $DED 2>/dev/null > "$TMP/known_hosts"
[ "$(wc -l < "$TMP/known_hosts")" -eq 2 ] || { echo "Host keys incomplete."; exit 1; }

deploy() { # role, vantage text, slug, machine, calendar, dedicated address or nothing
    A=$(ip "$1")
    ssh $O root@$A 'cloud-init status --wait >/dev/null; id caltrop >/dev/null'
    sed "s|SLOT_CALENDAR|$5|" "$V/caltrop-campaign.timer" > "$TMP/timer"
    printf 'VANTAGE="%s"\nSLUG=%s\nCALTROP_MACHINE="%s"\nDEDICATED=%s\n' "$2" "$3" "$4" "$6" > "$TMP/env"
    scp -q $O "$TMP/caltrop-client" "$V/campaign.sh" "$TMP/env" "$TMP/known_hosts" \
        "$HOME/.ssh/caltrop_bundles" "$V/caltrop-campaign.service" "$TMP/timer" root@$A:/tmp/
    ssh $O root@$A "set -e; cd /tmp; install -m 755 caltrop-client /opt/caltrop/bin/; install -m 755 campaign.sh /opt/caltrop/;
        install -m 644 env /opt/caltrop/vantage.env; install -m 644 known_hosts /opt/caltrop/keys/known_hosts;
        install -m 600 caltrop_bundles /opt/caltrop/keys/bundles; chown -R caltrop:caltrop /opt/caltrop/keys /opt/caltrop/run /opt/caltrop/data;
        install -m 644 caltrop-campaign.service /etc/systemd/system/; install -m 644 timer /etc/systemd/system/caltrop-campaign.timer;
        rm -f caltrop-client campaign.sh env known_hosts caltrop_bundles caltrop-campaign.service timer;
        systemctl daemon-reload; systemctl enable --now caltrop-campaign.timer;
        echo \"\$(hostname): next slot \$(systemctl show -p NextElapseUSecRealtime --value caltrop-campaign.timer)\""
}
deploy helsinki "Helsinki, Finland" helsinki "Hetzner CX23, Helsinki" "*-*-* 00/2:30:00 UTC" "$DED"
deploy ashburn "Ashburn, Virginia, United States" ashburn "Hetzner CPX11, Ashburn" "*-*-* 00/2:50:00 UTC" ""
deploy singapore "Singapore" singapore "Hetzner CPX12, Singapore" "*-*-* 01/2:15:00 UTC" ""
rm -rf "$TMP"
echo "Deployed."
