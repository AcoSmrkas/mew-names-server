/**
 * Start command. Runs the nameserver, the resolver API, or both, with one
 * chain sync between them.
 *
 *   node dist/mew-names-server.mjs [--services dns,api]
 *   node dist/mew-names-server.mjs dns-key <key file> [zones]
 *
 * Settings: see settings.ts, .env.example and the README.
 */
import { mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { startApiServer } from './api/server';
import { createChainSource } from './chain/source';
import { createNameSync } from './chain/sync';
import { createSigner } from './dns/dnssec';
import { preferIpv4, startDnsServer } from './dns/server';
import { runDnsKey } from './dnsKey';
import { readSettings, SettingsError } from './settings';

const HELP = `Mew Names server: a nameserver for .erg / .ergo and a resolver API.

Usage:
  mew-names-server [--services dns,api]   start (settings from the environment)
  mew-names-server dns-key <file> [zones] make or read a DNSSEC key and print its DS

See README.md for every setting.`;

async function main(args: string[]) {
	if (args.includes('--help') || args.includes('-h')) {
		console.log(HELP);
		return;
	}
	if (args[0] === 'dns-key') return runDnsKey(args.slice(1));

	const settings = readSettings(process.env, args);
	// Hosts without IPv6 egress: never try AAAA first (chain requests and CNAME target lookups).
	preferIpv4();

	// The registrar cache only saves time at the next start: without a writable
	// state directory it is kept in memory.
	const stateDir = path.resolve(settings.stateDir);
	const stateFile = (await writable(stateDir)) ? path.join(stateDir, 'v6-directory.json') : undefined;
	if (!stateFile) console.error(`Cannot write to the state directory ${stateDir}; the registrar cache is kept in memory.`);

	const source = createChainSource(settings.chain);
	const sync = createNameSync({ source, registryNftId: settings.registryNftId, stateFile });

	const closers: (() => unknown)[] = [];
	const started: string[] = [];
	if (settings.services.includes('dns')) {
		const { dns } = settings;
		const signer = dns.keyFile ? createSigner(await readFile(dns.keyFile, 'utf8')) : undefined;
		const standby = dns.standbyKeyFile ? createSigner(await readFile(dns.standbyKeyFile, 'utf8')) : undefined;
		if (standby && signer && standby.keyTag === signer.keyTag) throw new SettingsError('The standby key must differ from the signing key (or have a different key tag).');
		const server = await startDnsServer({
			view: sync.index.view({ maxStaleMs: dns.maxStaleSeconds * 1000, maxLagBlocks: 2 }),
			listen: dns.listen,
			port: dns.port,
			zones: dns.zones,
			nameservers: dns.nameservers,
			hostmaster: dns.hostmaster,
			rate: dns.rate,
			slip: dns.slip,
			signRate: dns.signRate,
			signer,
			standbyKeys: standby ? [standby.dnskey] : []
		});
		closers.push(server.close);
		started.push(`DNS on ${dns.listen.join(', ')} port ${dns.port} for ${dns.zones.join(', ')} (NS ${dns.nameservers.join(', ')}; ${signer ? `signed, key tag ${signer.keyTag}${standby ? `, standby key tag ${standby.keyTag}` : ''}` : 'unsigned'})`);
	}
	if (settings.services.includes('api')) {
		const { api } = settings;
		const server = await startApiServer({
			view: sync.index.view({ maxStaleMs: api.maxStaleSeconds * 1000, maxLagBlocks: api.maxLagBlocks }),
			host: api.host,
			port: api.port
		});
		closers.push(server.close);
		started.push(`API on http://${api.host.includes(':') ? `[${api.host}]` : api.host}:${api.port}`);
	}

	const chain = settings.chain.explorer ? `node ${settings.chain.node} + explorer ${settings.chain.explorer}` : `own node ${settings.chain.node}`;
	console.log(`Mew Names server: ${started.join('; ')}. Chain: ${chain}. Registry NFT ${sync.registryNftId}. State in ${stateFile ? stateDir : 'memory'}.`);
	sync.start(settings.pollSeconds * 1000);

	// Refresh failures once per change, so the log shows outages without flooding.
	let reported = '';
	setInterval(() => {
		const lastError = sync.index.lastError();
		if (lastError !== reported) console[lastError ? 'error' : 'log'](lastError ? `Chain sync failed: ${lastError}` : 'Chain sync recovered.');
		reported = lastError;
	}, 10_000).unref();

	for (const signal of ['SIGTERM', 'SIGINT'] as const) {
		process.on(signal, () => {
			sync.stop();
			for (const close of closers) void close();
			setTimeout(() => process.exit(0), 5_000).unref();
		});
	}
}

async function writable(dir: string) {
	const probe = path.join(dir, `.write-check-${process.pid}`);
	try {
		await mkdir(dir, { recursive: true });
		await writeFile(probe, '');
		await rm(probe);
		return true;
	} catch {
		return false;
	}
}

main(process.argv.slice(2)).catch((error) => {
	console.error(error instanceof SettingsError ? error.message : `Could not start: ${error instanceof Error ? error.message : String(error)}`);
	process.exit(1);
});
