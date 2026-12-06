#!/bin/bash
# Installs a signed Tuse update, checks that the agent still works, and goes back if not.
#   update.sh            take the newest package from the drop folder, then from UPDATE_URL (if set)
# A package is <name>.tar with <name>.tar.sig (ed25519, key /usr/lib/piagent/update.pub). Inside:
# VERSION (a growing number) and files/ with any of the names in the list below.
set -euo pipefail
umask 077
DROP=/var/lib/piagent-updates STATE=/var/lib/piagent/update PUB=/usr/lib/piagent/update.pub
UPDATE_URL=""
[ ! -f /etc/piagent/update.conf ] || . /etc/piagent/update.conf
mkdir -p "$STATE"
exec 9> "$STATE/lock"; flock -n 9 || exit 0
say() { echo "piagent-update: $*"; printf '%s %s\n' "$(date '+%F %r')" "$*" >> "$STATE/log"; }

declare -A DEST=([agentd]=/usr/bin/agentd [a11y.py]=/usr/lib/piagent/a11y.py [agent-browser.sh]=/usr/lib/piagent/agent-browser.sh
	[agent-desktop.sh]=/usr/lib/piagent/agent-desktop.sh [document.py]=/usr/lib/piagent/document.py [engine.mjs]=/usr/lib/piagent/engine.mjs
	[firstboot.sh]=/usr/lib/piagent/firstboot.sh [update.sh]=/usr/lib/piagent/update.sh [wifi-check.sh]=/usr/lib/piagent/wifi-check.sh
	[screen-idle.sh]=/usr/lib/piagent/screen-idle.sh)

# work on root's own copy: the drop folder can change while we read it
W="$(mktemp -d "$STATE/new.XXXXXX")"; trap 'rm -rf "$W"' EXIT
src="$(find "$DROP" -maxdepth 1 -type f -name '*.tar' -printf '%T@ %p\n' 2>/dev/null | sort -rn | head -1 | cut -d' ' -f2-)"
if [ -n "$src" ] && [ -f "$src.sig" ]; then
	head -c 200000000 "$src" > "$W/p.tar"; head -c 1000 "$src.sig" > "$W/p.sig"
elif [ -n "$UPDATE_URL" ]; then
	curl -fsSL --proto '=https' --max-time 300 --max-filesize 200000000 -o "$W/p.sig" "$UPDATE_URL.sig"
	cmp -s "$W/p.sig" "$STATE/last.sig" && exit 0
	curl -fsSL --proto '=https' --max-time 1200 --max-filesize 200000000 -o "$W/p.tar" "$UPDATE_URL"
else exit 0; fi
clean_drop() { [ -z "$src" ] || rm -f -- "$src" "$src.sig"; }

if ! openssl pkeyutl -verify -pubin -inkey "$PUB" -rawin -in "$W/p.tar" -sigfile "$W/p.sig" >/dev/null 2>&1; then
	say "refused: the signature is wrong"; clean_drop; exit 1
fi
mkdir "$W/x"; tar -C "$W/x" --no-same-owner --no-same-permissions -xf "$W/p.tar" VERSION files
new="$(head -c 20 "$W/x/VERSION" | tr -dc 0-9)"; old="$(cat "$STATE/version" 2>/dev/null || echo 0)"
if [ -z "$new" ] || [ "$new" -le "$old" ]; then say "skipped: version ${new:-none} is not newer than $old"; clean_drop; cp "$W/p.sig" "$STATE/last.sig"; exit 0; fi

# let running work finish, for up to an hour
running() { sqlite3 -readonly /var/lib/piagent/state.db "SELECT count(*) FROM tasks WHERE status='running'" 2>/dev/null || echo 0; }
for _ in $(seq 1 120); do [ "$(running)" = 0 ] && break; sleep 30; done

healthy() {
	for _ in $(seq 1 20); do
		sleep 3
		# one unit per call: with several, is-active succeeds when any one of them runs
		if systemctl is-active -q piagent-broker && systemctl is-active -q piagent-brain && [ "$(curl -s -o /dev/null -m 5 -w '%{http_code}' http://127.0.0.1:47800/)" = 200 ]; then ok=$((ok+1)); else ok=0; fi
		[ "$ok" -lt 4 ] || return 0
	done; return 1
}
# every failure after the first file is replaced comes back here, so nothing is left half-installed
rollback() {
	bad=0
	rm -f "$STATE/backup.tmp"
	for f in "$STATE"/old/*; do [ -f "$f" ] || continue; n="$(basename "$f")"
		{ install -m0755 -o root -g root "$f" "${DEST[$n]}.new" && mv -f "${DEST[$n]}.new" "${DEST[$n]}"; } || { bad=1; say "could not put back $n"; }
	done
	sync
	# keep the backup (and the mark) until it is really back in place
	[ "$bad" = 1 ] || rm -f "$STATE/installing"
	systemctl restart piagent-broker piagent-brain || true
	# never try this package again
	cp "$W/p.sig" "$STATE/last.sig"; clean_drop; say "version $new did not start properly; went back to $old"; exit 1
}
for f in "$W"/x/files/*; do
	n="$(basename "$f")"; d="${DEST[$n]:-}"
	[ -n "$d" ] && [ -f "$f" ] && [ ! -L "$f" ] || { say "refused: unexpected file $n"; clean_drop; exit 1; }
done
# old/ holds the last version that passed its health check. An install cut short (power lost)
# leaves the "installing" mark: then old/ still holds that good version and must not be replaced
# with the half-installed files.
if [ -f "$STATE/installing" ]; then say "an earlier install was cut short; keeping the backup of the last working version"
else rm -rf "$STATE/old"; mkdir "$STATE/old"; fi
echo "$new" > "$STATE/installing"; sync
for f in "$W"/x/files/*; do
	n="$(basename "$f")"; d="${DEST[$n]}"
	# a file already in old/ was saved before the cut-short install touched it
	# copied under another name first: a backup cut short by power loss is never taken for a good one
	[ -e "$STATE/old/$n" ] || [ ! -e "$d" ] || { cp -p "$d" "$STATE/backup.tmp" && sync && mv -f "$STATE/backup.tmp" "$STATE/old/$n"; } || rollback
	{ install -m0755 -o root -g root "$f" "$d.new" && mv -f "$d.new" "$d"; } || rollback
done
sync
systemctl restart piagent-broker piagent-brain || true; ok=0
if healthy; then
	# the mark goes first: once it is gone the next update starts a fresh backup of these working files
	rm -f "$STATE/installing"; sync
	echo "$new" > "$STATE/version"; cp "$W/p.sig" "$STATE/last.sig"; clean_drop; sync; say "installed version $new"
else
	rollback
fi
