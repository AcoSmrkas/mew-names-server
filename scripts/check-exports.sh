#!/usr/bin/env bash
# Installs this package the way another project does (from a tarball or a git
# URL, with no install scripts and no build step), then imports every export
# with esbuild. The imports must load without starting anything.
#
#   scripts/check-exports.sh                      pack the working tree
#   scripts/check-exports.sh <tarball | git URL>  e.g. git+file:///path/to/repo#v0.1.3
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
esbuild="$root/node_modules/.bin/esbuild"
[ -x "$esbuild" ] || { echo "Run npm ci --ignore-scripts first." >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

spec=${1:-}
if [ -z "$spec" ]; then
	(cd "$root" && npm pack --ignore-scripts --silent --pack-destination "$work" > /dev/null)
	spec=$(ls "$work"/mew-names-server-*.tgz)
fi

mkdir "$work/consumer"
cd "$work/consumer"
echo '{ "name": "consumer", "private": true, "type": "module" }' > package.json
npm install --ignore-scripts --no-audit --no-fund --silent "$spec"

cat > check.mjs <<'JS'
import * as sync from 'mew-names-server/sync';
import * as api from 'mew-names-server/api';
import * as names from 'mew-names-server/names';
import * as webRecords from 'mew-names-server/web-records';
import * as config from 'mew-names-server/config';

const expected = {
	sync: [sync, ['createChainSource', 'createNameSync', 'createNameIndex', 'createV6Directory', 'IndexUnavailable']],
	api: [api, ['handleRequest', 'ENRS_MANIFEST', 'ENRS_PATHS']],
	names: [names, ['canonicalName', 'validV6Name', 'webName']],
	'web-records': [webRecords, ['encodeWebRecords', 'decodeWebRecords', 'checkWebRecords']],
	config: [config, ['MAINNET_REGISTRY_NFT_ID', 'REGISTRAR_TREE', 'RECORD_TREE']]
};
for (const [name, [module, keys]] of Object.entries(expected)) {
	for (const key of keys) if (!(key in module)) throw new Error(`mew-names-server/${name} has no ${key}.`);
}
if (names.canonicalName(' Alice.ERG ') !== 'alice.erg') throw new Error('canonicalName gave a wrong answer.');
const records = [{ host: '', type: 'A', value: '192.0.2.7' }];
if (JSON.stringify(webRecords.decodeWebRecords(webRecords.encodeWebRecords(records))) !== JSON.stringify(records)) throw new Error('Web records do not round-trip.');
console.log(`Exports load: ${Object.keys(expected).join(', ')}.`);
JS
"$esbuild" check.mjs --bundle --platform=node --format=esm --log-level=warning --outfile=check.bundle.mjs

# Importing must not start timers or sockets: the process has to end on its own.
node check.bundle.mjs &
pid=$!
for _ in $(seq 1 20); do
	kill -0 "$pid" 2> /dev/null || break
	sleep 1
done
if kill -0 "$pid" 2> /dev/null; then
	kill "$pid"
	echo "Importing the exports kept the process running." >&2
	exit 1
fi
wait "$pid"
