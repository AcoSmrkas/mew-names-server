/**
 * The signing key for the `erg` and `ergo` zones: ECDSA P-256 with SHA-256
 * (DNSSEC algorithm 13), one key for both zones, flagged as a key-signing key
 * so it is both the DNSKEY and what the DS on Handshake points at.
 *
 * The key is a PKCS#8 PEM file. Node only.
 */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign as signWith, type KeyObject } from 'node:crypto';
import { writeName, type Signer } from './zone';

export const ECDSAP256SHA256 = 13;
/** Zone key + secure entry point. */
const DNSKEY_FLAGS = 257;
const SHA256_DIGEST = 2;
/**
 * Signatures repeat for the same data until the validity window moves (see
 * zone.ts), so recent ones are kept: least recently used out first, keyed by a
 * hash so a long name costs no more memory than a short one.
 */
const CACHE_LIMIT = 20_000;

/** A new private key as PKCS#8 PEM. */
export function generateKeyPem(): string {
	const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
	return privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
}

function publicKeyBytes(key: KeyObject): Uint8Array {
	const jwk = createPublicKey(key).export({ format: 'jwk' });
	if (jwk.crv !== 'P-256' || !jwk.x || !jwk.y) throw new Error('The DNS signing key must be an ECDSA P-256 key.');
	return Uint8Array.from([...Buffer.from(jwk.x, 'base64url'), ...Buffer.from(jwk.y, 'base64url')]);
}

/** DNSKEY RDATA: flags, protocol 3, algorithm, public key (x then y). */
export function dnskeyData(publicKey: Uint8Array): Uint8Array {
	return Uint8Array.from([DNSKEY_FLAGS >> 8, DNSKEY_FLAGS & 0xff, 3, ECDSAP256SHA256, ...publicKey]);
}

/** RFC 4034 appendix B. */
export function keyTag(dnskey: Uint8Array): number {
	let sum = 0;
	for (let index = 0; index < dnskey.length; index++) sum += index & 1 ? dnskey[index] : dnskey[index] << 8;
	sum += (sum >> 16) & 0xffff;
	return sum & 0xffff;
}

export function createSigner(pem: string, options: { now?: () => number } = {}): Signer {
	const key = createPrivateKey(pem);
	const dnskey = dnskeyData(publicKeyBytes(key));
	const cache = new Map<string, Uint8Array>();
	return {
		algorithm: ECDSAP256SHA256,
		keyTag: keyTag(dnskey),
		dnskey,
		now: options.now,
		sign(data, keep = true, budget) {
			const id = createHash('sha256').update(data).digest('base64');
			const known = cache.get(id);
			if (known) {
				cache.delete(id);
				cache.set(id, known);
				return known;
			}
			// Only a signature that has to be made costs from the budget.
			if (budget && !budget()) return null;
			// DNSSEC wants the raw 64-byte r || s form, not DER.
			const signature = Uint8Array.from(signWith('sha256', data, { key, dsaEncoding: 'ieee-p1363' }));
			if (!keep) return signature;
			if (cache.size >= CACHE_LIMIT) cache.delete(cache.keys().next().value!);
			cache.set(id, signature);
			return signature;
		}
	};
}

/** The DS the zone's parent (the TLD owner on Handshake) publishes for this key. */
export function dsRecord(zone: string, signer: Signer) {
	const digest = createHash('sha256').update(Uint8Array.from([...writeName(zone.toLowerCase()), ...signer.dnskey])).digest('hex');
	return { keyTag: signer.keyTag, algorithm: signer.algorithm, digestType: SHA256_DIGEST, digest };
}
