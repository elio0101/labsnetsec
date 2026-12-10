#!/bin/sh
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
BASE="$HOME/.lab01-tor"
HOST="$(ip route | awk '/^default/ {print $3; exit}')"

mkdir -p "$BASE/data" "$BASE/hs/authorized_clients"
chmod 700 "$BASE" "$BASE/data" "$BASE/hs"
cp "$HERE/netsec.auth" "$BASE/hs/authorized_clients/netsec.auth"
sed -e "s|@BASE@|$BASE|g" -e "s|@HOST@|$HOST|g" "$HERE/torrc" > "$BASE/torrc"

echo "Forwarding onion :80 -> $HOST:8090"
[ -f "$BASE/hs/hostname" ] && echo "Onion address: $(cat "$BASE/hs/hostname")"
exec tor -f "$BASE/torrc"
