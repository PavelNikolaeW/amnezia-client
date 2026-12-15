#!/bin/bash
set -euo pipefail
umask 077
server=${1:?Expected SSH host alias}
container=${2:-amnezia-awg2}
directory=${3:?Expected bootstrap server directory}
[[ "$server" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ && "$container" =~ ^[a-zA-Z0-9_.-]+$ ]]
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$(dirname "$0")"
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$work/home-relay" .
chmod 0555 "$work/home-relay"
mkdir "$work/credentials"
for file in relay.json tls.crt tls.key; do
    cp "$directory/$file" "$work/credentials/"
done
COPYFILE_DISABLE=1 tar -C "$work" -cf - home-relay credentials |
ssh -o StrictHostKeyChecking=yes -o BatchMode=yes "$server" "set -eu
    umask 077
    test ! -e /var/lib/amnezia-home
    if docker inspect amnezia-home >/dev/null 2>&1 || docker image inspect amnezia-home:1 >/dev/null 2>&1; then exit 1; fi
    docker exec '$container' ip link show awg0 >/dev/null
    temp=\$(mktemp -d)
    trap 'rm -rf \"\$temp\"' EXIT
    tar -C \"\$temp\" -xf -
    cd \"\$temp\"
    tar -cf - home-relay | docker import - amnezia-home:1 >/dev/null
    mkdir -m 700 /var/lib/amnezia-home
    cp -r credentials /var/lib/amnezia-home/state
    chown -R 65532:65532 /var/lib/amnezia-home/state
    docker run -d --name amnezia-home --restart unless-stopped --network container:$container \
        --user 65532:65532 --cap-drop ALL --security-opt no-new-privileges --read-only \
        --mount type=bind,src=/var/lib/amnezia-home/state,dst=/state --workdir /state \
        --pids-limit 64 --memory 96m --cpus 0.5 amnezia-home:1 /home-relay >/dev/null
    sleep 2
    test \"\$(docker inspect -f '{{.State.Running}}' amnezia-home)\" = true
    docker exec '$container' ss -Hln 'sport = :18443' | grep -q 'awg0'
"
