/**
 * Web records: the DNS data a Name Record V3 carries in R9, set by the name's
 * controller and read by nameservers for the Handshake `erg` and `ergo` TLDs.
 * The contract stores the bytes as they are (at most WEB_RECORDS_MAX_BYTES,
 * empty for none) and clears them when the name changes hands. This module
 * defines their format.
 *
 * Version 1:
 *   version   1 byte, = 1
 *   then entries until the end, each:
 *     host        1-byte length + ASCII; "" is the name itself, otherwise
 *                 labels below it, e.g. "www" or "_dnslink"
 *     type        2 bytes, big-endian DNS type number
 *     data        1-byte length + data:
 *                   A (1)      4-byte IPv4 address
 *                   AAAA (28)  16-byte IPv6 address
 *                   CNAME (5), NS (2)  target name as lowercase ASCII, no trailing dot
 *                   TXT (16)   one UTF-8 string, at most 255 bytes
 *                   DS (43)    key tag (2), algorithm (1), digest type (1), digest:
 *                              digest type 1 (SHA-1, 20 bytes), 2 (SHA-256, 32),
 *                              3 (GOST R 34.11-94, 32), 4 (SHA-384, 48),
 *                              5 (GOST R 34.11-2012, 32) or 6 (SM3, 32)
 *                   TLSA (52)  usage (1), selector (1), matching type (1), digest:
 *                              matching type 1 (SHA-256, 32 bytes) or 2 (SHA-512, 64 bytes);
 *                              usage 2 or 3 (no CA issues certificates for these TLDs),
 *                              selector 0-1. Usually at host "_443._tcp".
 *
 * Readers ignore entry types they do not know, but still count them for the
 * rules on what may share a host (nothing beside a CNAME, nothing but DS beside
 * NS, no entry twice). A record set that is malformed, of an unknown version,
 * or breaks those rules is ignored as a whole, so every nameserver gives the
 * same answer for the same bytes whatever types it knows. An editor that finds
 * a type it does not know must not save over the set (it would drop that entry).
 */

export const WEB_RECORDS_MAX_BYTES = 1024;
export const WEB_RECORDS_VERSION = 1;

const TYPES = { A: 1, NS: 2, CNAME: 5, TXT: 16, AAAA: 28, DS: 43, TLSA: 52 } as const;
export type WebRecordType = keyof typeof TYPES;
export const WEB_RECORD_TYPES = Object.keys(TYPES) as WebRecordType[];
const TYPE_BY_NUMBER = new Map(Object.entries(TYPES).map(([name, number]) => [number as number, name as WebRecordType]));

/**
 * One record. `value` is in the usual zone-file form: "192.0.2.7",
 * "2001:db8::1", "example.netlify.app", "dnslink=/ipfs/bafy…", or for DS
 * "<key tag> <algorithm> <digest type> <hex digest>", for TLSA
 * "<usage> <selector> <matching type> <hex digest>", e.g. "3 1 1 9f86d0…".
 */
export type WebRecord = { host: string; type: WebRecordType; value: string };

const LABEL = /^_?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const MAX_HOST = 200;
const MAX_TARGET = 253;

function validHost(host: string) {
	return host === '' || (host.length <= MAX_HOST && host.split('.').every((label) => LABEL.test(label)));
}

function validTarget(target: string) {
	return target.length > 0 && target.length <= MAX_TARGET && target.includes('.') && target.split('.').every((label) => LABEL.test(label) && !label.startsWith('_'));
}

function parseIpv4(value: string): number[] | null {
	const parts = value.split('.');
	if (parts.length !== 4 || parts.some((part) => !/^(0|[1-9][0-9]{0,2})$/.test(part))) return null;
	const bytes = parts.map(Number);
	return bytes.every((byte) => byte <= 255) ? bytes : null;
}

function parseIpv6(value: string): number[] | null {
	if (!/^[0-9a-f:]+$/i.test(value) || value.split('::').length > 2) return null;
	const [head, tail] = value.includes('::') ? value.split('::') : [value, undefined];
	const groups = (part: string) => (part === '' ? [] : part.split(':'));
	const left = groups(head);
	const right = tail === undefined ? [] : groups(tail);
	const missing = 8 - left.length - right.length;
	if (tail === undefined ? missing !== 0 : missing < 1) return null;
	const all = [...left, ...new Array(tail === undefined ? 0 : missing).fill('0'), ...right];
	if (all.some((group) => !/^[0-9a-f]{1,4}$/i.test(group))) return null;
	return all.flatMap((group) => {
		const number = Number.parseInt(group, 16);
		return [number >> 8, number & 0xff];
	});
}

function formatIpv6(bytes: Uint8Array) {
	const groups: number[] = [];
	for (let index = 0; index < 16; index += 2) groups.push((bytes[index] << 8) | bytes[index + 1]);
	// Compress the longest run of two or more zero groups (RFC 5952).
	let start = -1;
	let length = 0;
	for (let index = 0; index < 8; ) {
		if (groups[index] !== 0) { index++; continue; }
		let end = index;
		while (end < 8 && groups[end] === 0) end++;
		if (end - index > length && end - index > 1) { start = index; length = end - index; }
		index = end;
	}
	const hex = groups.map((group) => group.toString(16));
	if (start < 0) return hex.join(':');
	return `${hex.slice(0, start).join(':')}::${hex.slice(start + length).join(':')}`;
}

/**
 * The IANA-assigned DS digest types and their lengths. Others (0, unassigned)
 * are refused. A resolver that does not support an assigned type treats the
 * delegation as unsigned, so it is safe to publish.
 */
const DS_DIGEST_BYTES: Record<number, number> = { 1: 20, 2: 32, 3: 32, 4: 48, 5: 32, 6: 32 };

/** Digests only: a full certificate (matching type 0) does not fit in a record. */
const TLSA_DIGEST_BYTES: Record<number, number> = { 1: 32, 2: 64 };
const validTlsa = (usage: number, selector: number, matching: number, digestBytes: number) =>
	(usage === 2 || usage === 3) && selector <= 1 && TLSA_DIGEST_BYTES[matching] === digestBytes;

const utf8 = new TextEncoder();
const ascii = (value: string) => Uint8Array.from(value, (character) => character.charCodeAt(0));
const fromAscii = (bytes: Uint8Array) => String.fromCharCode(...bytes);

/**
 * The record's data bytes, or null when the value is not valid for its type.
 * For A, AAAA and DS these are also the DNS wire-format RDATA.
 */
export function webRecordData(record: WebRecord): Uint8Array | null {
	return encodeData(record);
}

function encodeData(record: WebRecord): Uint8Array | null {
	switch (record.type) {
		case 'A': {
			const bytes = parseIpv4(record.value);
			return bytes && Uint8Array.from(bytes);
		}
		case 'AAAA': {
			const bytes = parseIpv6(record.value);
			return bytes && Uint8Array.from(bytes);
		}
		case 'CNAME':
		case 'NS': {
			const target = record.value.toLowerCase().replace(/\.$/, '');
			return validTarget(target) ? ascii(target) : null;
		}
		case 'TXT': {
			const bytes = utf8.encode(record.value);
			return bytes.length <= 255 ? bytes : null;
		}
		case 'DS': {
			const match = record.value.trim().match(/^(\d{1,5})\s+(\d{1,3})\s+(\d{1,3})\s+([0-9a-f]+)$/i);
			if (!match) return null;
			const [keyTag, algorithm, digestType] = [Number(match[1]), Number(match[2]), Number(match[3])];
			const digest = match[4];
			if (keyTag > 65535 || algorithm > 255 || DS_DIGEST_BYTES[digestType] !== digest.length / 2) return null;
			return Uint8Array.from([keyTag >> 8, keyTag & 0xff, algorithm, digestType, ...digest.match(/../g)!.map((pair) => Number.parseInt(pair, 16))]);
		}
		case 'TLSA': {
			const match = record.value.trim().match(/^(\d)\s+(\d)\s+(\d)\s+([0-9a-f]+)$/i);
			if (!match) return null;
			const [usage, selector, matching] = [Number(match[1]), Number(match[2]), Number(match[3])];
			const digest = match[4].toLowerCase();
			if (!validTlsa(usage, selector, matching, digest.length / 2)) return null;
			return Uint8Array.from([usage, selector, matching, ...digest.match(/../g)!.map((pair) => Number.parseInt(pair, 16))]);
		}
		default:
			return null;
	}
}

function decodeData(type: WebRecordType, data: Uint8Array): string | null {
	switch (type) {
		case 'A':
			return data.length === 4 ? Array.from(data).join('.') : null;
		case 'AAAA':
			return data.length === 16 ? formatIpv6(data) : null;
		case 'CNAME':
		case 'NS': {
			const target = fromAscii(data);
			return validTarget(target) ? target : null;
		}
		case 'TXT':
			try {
				return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(data);
			} catch {
				return null;
			}
		case 'DS': {
			if (data.length < 5 || DS_DIGEST_BYTES[data[3]] !== data.length - 4) return null;
			const digest = Array.from(data.slice(4), (byte) => byte.toString(16).padStart(2, '0')).join('');
			return `${(data[0] << 8) | data[1]} ${data[2]} ${data[3]} ${digest}`;
		}
		case 'TLSA': {
			if (data.length < 4 || !validTlsa(data[0], data[1], data[2], data.length - 3)) return null;
			const digest = Array.from(data.slice(3), (byte) => byte.toString(16).padStart(2, '0')).join('');
			return `${data[0]} ${data[1]} ${data[2]} ${digest}`;
		}
	}
}

/**
 * Returns why a record set cannot be published, or null when it is fine.
 * Besides each value being valid for its type:
 * - a CNAME is the only record at its host;
 * - a host with NS records is delegated: only NS and DS may sit there, and DS
 *   only where there is NS;
 * - no record appears twice.
 * Not checked, but advised: an NS target inside the delegated zone
 * (ns1.alice.erg for a delegated alice.erg) should have A or AAAA records at
 * its host (ns1), which nameservers send as glue.
 */
export function checkWebRecords(records: WebRecord[]): string | null {
	const seen = new Set<string>();
	const byHost = new Map<string, WebRecordType[]>();
	for (const record of records) {
		if (!WEB_RECORD_TYPES.includes(record.type)) return `Unsupported record type ${record.type}.`;
		const host = record.host.toLowerCase();
		if (!validHost(host)) return `"${record.host}" is not a valid host. Use letters, digits and hyphens, or leave it empty for the name itself.`;
		const data = encodeData(record);
		if (!data) return `"${record.value}" is not a valid ${record.type} value.`;
		const key = `${host} ${record.type} ${Array.from(data).join(',')}`;
		if (seen.has(key)) return `The ${record.type} record for "${host || '@'}" is listed twice.`;
		seen.add(key);
		byHost.set(host, [...(byHost.get(host) ?? []), record.type]);
	}
	for (const [host, types] of byHost) {
		const label = host || '@';
		if (types.includes('CNAME') && types.length > 1) return `A CNAME must be the only record for "${label}".`;
		if (types.includes('NS') && types.some((type) => type !== 'NS' && type !== 'DS')) return `"${label}" has NS records, so it can only also have DS records.`;
		if (types.includes('DS') && !types.includes('NS')) return `A DS record for "${label}" needs NS records there too.`;
	}
	return null;
}

/** Encodes a record set for R9. An empty set encodes to no bytes. Throws when the set is invalid or too large. */
export function encodeWebRecords(records: WebRecord[]): Uint8Array {
	if (records.length === 0) return new Uint8Array();
	const problem = checkWebRecords(records);
	if (problem) throw new Error(problem);
	const bytes: number[] = [WEB_RECORDS_VERSION];
	for (const record of records) {
		const host = ascii(record.host.toLowerCase());
		const data = encodeData(record)!;
		const type = TYPES[record.type];
		bytes.push(host.length, ...host, type >> 8, type & 0xff, data.length, ...data);
	}
	if (bytes.length > WEB_RECORDS_MAX_BYTES) {
		throw new Error(`These records take ${bytes.length} bytes; a name can hold at most ${WEB_RECORDS_MAX_BYTES}.`);
	}
	return Uint8Array.from(bytes);
}

/**
 * Decodes R9 bytes. Returns [] for no records and for any set that is
 * malformed, of an unknown version or invalid (see checkWebRecords).
 */
export function decodeWebRecords(bytes: Uint8Array): WebRecord[] {
	return parseWebRecords(bytes)?.records ?? [];
}

/** The known records and the number of unknown entries of a valid set; null for an invalid one. */
function parseWebRecords(bytes: Uint8Array): { records: WebRecord[]; unknown: number } | null {
	if (bytes.length === 0) return { records: [], unknown: 0 };
	if (bytes.length > WEB_RECORDS_MAX_BYTES || bytes[0] !== WEB_RECORDS_VERSION) return null;
	const records: WebRecord[] = [];
	/** Entries of types this reader does not know: host and raw bytes. */
	const unknown: { host: string; key: string }[] = [];
	/** Hosts with a DS this reader cannot use: their delegations are left out. */
	const unusable = new Set<string>();
	let offset = 1;
	while (offset < bytes.length) {
		const hostLength = bytes[offset];
		const typeAt = offset + 1 + hostLength;
		const dataLengthAt = typeAt + 2;
		if (dataLengthAt >= bytes.length) return null;
		const dataEnd = dataLengthAt + 1 + bytes[dataLengthAt];
		if (dataEnd > bytes.length) return null;
		const host = fromAscii(bytes.slice(offset + 1, typeAt));
		if (host !== host.toLowerCase()) return null;
		const type = TYPE_BY_NUMBER.get((bytes[typeAt] << 8) | bytes[typeAt + 1]);
		offset = dataEnd;
		if (!type) {
			unknown.push({ host, key: Array.from(bytes.slice(typeAt, dataEnd)).join(',') });
			continue;
		}
		const data = bytes.slice(dataLengthAt + 1, dataEnd);
		// Writers before v0.1.3 took a DS digest of any length. One whose type or
		// length cannot be used makes its delegation unusable, not the whole set:
		// the delegation (and everything below it) is left out, so the rest of the
		// name still answers and the delegation is never served unsigned.
		if (type === 'DS' && data.length >= 5 && DS_DIGEST_BYTES[data[3]] !== data.length - 4) {
			unusable.add(host);
			continue;
		}
		const value = decodeData(type, data);
		if (value === null) return null;
		records.push({ host, type, value });
	}
	if (unusable.size) {
		const cut = (host: string) => [...unusable].some((at) => at === '' || host === at || host.endsWith(`.${at}`));
		records.splice(0, records.length, ...records.filter((record) => !cut(record.host)));
		unknown.splice(0, unknown.length, ...unknown.filter((entry) => !cut(entry.host)));
	}
	if (checkWebRecords(records)) return null;
	// The sharing rules count unknown types too (see the format above).
	const seen = new Set<string>();
	for (const { host, key } of unknown) {
		if (seen.has(`${host} ${key}`)) return null;
		seen.add(`${host} ${key}`);
		if (records.some((record) => record.host === host && (record.type === 'CNAME' || record.type === 'NS'))) return null;
	}
	return { records, unknown: unknown.length };
}
