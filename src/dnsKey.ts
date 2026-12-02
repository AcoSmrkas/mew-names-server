/**
 * Makes the DNSSEC signing key for the nameserver, or reads an existing one,
 * and prints the DS record each TLD owner publishes on Handshake.
 *
 *   mew-names-server dns-key <key file> [zones, default erg,ergo]
 *
 * A missing key file is created (mode 0600). An existing one is only read.
 */
import { readFile, stat, writeFile } from 'node:fs/promises';
import { createSigner, dsRecord, generateKeyPem } from './dns/dnssec';

export async function runDnsKey(args: string[], print: (line: string) => void = console.log) {
	const [file, zoneList = 'erg,ergo'] = args;
	if (!file) throw new Error('Usage: mew-names-server dns-key <key file> [zones]');
	let pem: string;
	try {
		pem = await readFile(file, 'utf8');
	} catch (error) {
		if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
		pem = generateKeyPem();
		await writeFile(file, pem, { mode: 0o600, flag: 'wx' });
		print(`Made a new key in ${file}.`);
	}
	if ((await stat(file)).mode & 0o077) print(`Warning: ${file} can be read by other users. Run: chmod 600 ${file}`);
	const signer = createSigner(pem);
	print(`Key tag ${signer.keyTag}, algorithm ${signer.algorithm}.`);
	for (const zone of zoneList.split(',').map((item) => item.trim()).filter(Boolean)) {
		const ds = dsRecord(zone, signer);
		print(`\n${zone}.  DS  ${ds.keyTag} ${ds.algorithm} ${ds.digestType} ${ds.digest}`);
		print(`Handshake resource: ${JSON.stringify({ type: 'DS', keyTag: ds.keyTag, algorithm: ds.algorithm, digestType: ds.digestType, digest: ds.digest })}`);
	}
}
