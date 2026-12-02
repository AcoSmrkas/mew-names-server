import { describe, expect, it } from 'vitest';
import { checkWebRecords, decodeWebRecords, encodeWebRecords, WEB_RECORDS_MAX_BYTES, type WebRecord } from '../src/names/webRecords';

const roundTrip = (records: WebRecord[]) => decodeWebRecords(encodeWebRecords(records));

describe('web records format', () => {
	it('round-trips every supported type', () => {
		const records: WebRecord[] = [
			{ host: '', type: 'A', value: '192.0.2.7' },
			{ host: '', type: 'AAAA', value: '2001:db8::1' },
			{ host: 'www', type: 'CNAME', value: 'example.netlify.app' },
			{ host: '_dnslink', type: 'TXT', value: 'dnslink=/ipfs/bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi' },
			{ host: 'shop', type: 'NS', value: 'ns1.example.com' },
			{ host: 'shop', type: 'DS', value: '12345 13 1 49fd46e6c4b45c55d4ac69cbd3cd34ac1afe51de' }
		];
		expect(roundTrip(records)).toEqual(records);
	});

	it('takes DS digests of the assigned types (1 to 6) at their own length, and no other type', () => {
		const ds = (value: string): WebRecord[] => [{ host: 'shop', type: 'NS', value: 'ns1.example.com' }, { host: 'shop', type: 'DS', value }];
		for (const value of [`1 13 1 ${'ab'.repeat(20)}`, `1 13 2 ${'ab'.repeat(32)}`, `1 13 3 ${'ab'.repeat(32)}`, `1 13 4 ${'ab'.repeat(48)}`, `1 13 5 ${'ab'.repeat(32)}`, `1 13 6 ${'ab'.repeat(32)}`]) expect(roundTrip(ds(value)), value).toEqual(ds(value));
		for (const value of ['12345 13 2 abcd', `1 13 2 ${'ab'.repeat(20)}`, `1 13 2 ${'ab'.repeat(48)}`, `1 13 1 ${'ab'.repeat(32)}`, `1 13 4 ${'ab'.repeat(32)}`, `1 13 2 ${'a'.repeat(63)}`,
			`1 13 0 ${'ab'.repeat(32)}`, `1 13 3 ${'ab'.repeat(20)}`, `1 13 5 ${'ab'.repeat(64)}`, `1 13 6 ${'ab'.repeat(48)}`, `1 13 7 ${'ab'.repeat(32)}`, `1 13 255 ${'ab'.repeat(48)}`]) {
			expect(checkWebRecords(ds(value)), value).toMatch(/not a valid DS/);
		}
		// Bytes from a writer before v0.1.3 (any digest length): a short SHA-256 digest
		// leaves out its delegation, and only it.
		const apex: WebRecord = { host: '', type: 'A', value: '192.0.2.7' };
		const glue: WebRecord = { host: 'ns1.shop', type: 'A', value: '192.0.2.53' };
		const other: WebRecord[] = [{ host: 'blog', type: 'NS', value: 'ns.example.org' }, { host: 'blog', type: 'DS', value: `2 13 2 ${'cd'.repeat(32)}` }];
		const shorten = (bytes: Uint8Array) => {
			// The shop DS entry ends the set: its length byte, then key tag, algorithm, digest type, digest.
			return Uint8Array.from([...bytes.slice(0, -37), 8, ...bytes.slice(-36, -32), ...bytes.slice(-32, -28)]);
		};
		const good = encodeWebRecords(ds(`1 13 2 ${'ab'.repeat(32)}`));
		expect(decodeWebRecords(good)).toHaveLength(2);
		expect(decodeWebRecords(shorten(good))).toEqual([]);
		const mixed = encodeWebRecords([apex, ...other, glue, ...ds(`1 13 2 ${'ab'.repeat(32)}`)]);
		expect(decodeWebRecords(mixed)).toHaveLength(6);
		// The glue below shop goes with it.
		expect(decodeWebRecords(shorten(mixed))).toEqual([apex, ...other]);
		// Unknown digest types too; a DS at the name itself leaves the whole name out.
		const unassigned = mixed.slice();
		unassigned[unassigned.length - 33] = 9;
		expect(decodeWebRecords(unassigned)).toEqual([apex, ...other]);
		const atApex = encodeWebRecords([{ host: '', type: 'NS', value: 'ns.example.org' }, { host: '', type: 'DS', value: `1 13 2 ${'ab'.repeat(32)}` }]);
		expect(decodeWebRecords(shorten(atApex))).toEqual([]);
		// Writing stays strict.
		expect(checkWebRecords([apex, ...ds('1 13 2 aabbccdd')])).toMatch(/not a valid DS/);
	});

	it('encodes no records as no bytes', () => {
		expect(encodeWebRecords([])).toEqual(new Uint8Array());
		expect(decodeWebRecords(new Uint8Array())).toEqual([]);
	});

	it('normalizes values to one canonical form', () => {
		expect(roundTrip([{ host: 'WWW', type: 'CNAME', value: 'Example.COM.' }])).toEqual([{ host: 'www', type: 'CNAME', value: 'example.com' }]);
		expect(roundTrip([{ host: '', type: 'AAAA', value: '2001:0db8:0000:0000:0000:0000:0000:0001' }])[0].value).toBe('2001:db8::1');
		expect(roundTrip([{ host: '', type: 'AAAA', value: '::' }])[0].value).toBe('::');
		expect(roundTrip([{ host: '', type: 'AAAA', value: '1:2:3:4:5:6:7:8' }])[0].value).toBe('1:2:3:4:5:6:7:8');
	});

	it('is compact: one A record takes 9 bytes', () => {
		expect(encodeWebRecords([{ host: '', type: 'A', value: '192.0.2.4' }])).toEqual(Uint8Array.from([1, 0, 0, 1, 4, 192, 0, 2, 4]));
	});

	it('rejects invalid values', () => {
		for (const record of [
			{ host: '', type: 'A', value: '192.0.2.256' },
			{ host: '', type: 'A', value: '192.0.2.01' },
			{ host: '', type: 'AAAA', value: '1::2::3' },
			{ host: '', type: 'AAAA', value: '1:2:3:4:5:6:7:8:9' },
			{ host: '', type: 'CNAME', value: 'localhost' },
			{ host: '', type: 'CNAME', value: 'bad_name.com' },
			{ host: '', type: 'TXT', value: 'x'.repeat(256) },
			{ host: 'shop', type: 'DS', value: '70000 13 2 ab' },
			{ host: '-www', type: 'A', value: '192.0.2.4' },
			{ host: 'a b', type: 'A', value: '192.0.2.4' }
		] as WebRecord[]) {
			expect(checkWebRecords([record]), JSON.stringify(record)).not.toBeNull();
			expect(() => encodeWebRecords([record])).toThrow();
		}
	});

	it('enforces the DNS rules for CNAME, NS and DS', () => {
		expect(checkWebRecords([{ host: 'www', type: 'CNAME', value: 'a.example.com' }, { host: 'www', type: 'A', value: '192.0.2.4' }])).toMatch('CNAME');
		expect(checkWebRecords([{ host: '', type: 'NS', value: 'ns1.example.com' }, { host: '', type: 'A', value: '192.0.2.4' }])).toMatch('NS');
		expect(checkWebRecords([{ host: '', type: 'DS', value: '1 13 2 ab' }])).toMatch('DS');
		expect(checkWebRecords([{ host: '', type: 'A', value: '192.0.2.4' }, { host: '', type: 'A', value: '192.0.2.4' }])).toMatch('twice');
		expect(checkWebRecords([{ host: '', type: 'A', value: '192.0.2.4' }, { host: '', type: 'A', value: '192.0.2.5' }])).toBeNull();
	});

	it(`refuses more than ${WEB_RECORDS_MAX_BYTES} bytes`, () => {
		const txt = (index: number): WebRecord => ({ host: `t${index}`, type: 'TXT', value: 'x'.repeat(200) });
		expect(() => encodeWebRecords([0, 1, 2, 3].map(txt))).not.toThrow();
		expect(() => encodeWebRecords([0, 1, 2, 3, 4].map(txt))).toThrow('at most 1024');
	});

	it('ignores a whole set that is malformed, of another version or breaks the rules', () => {
		const good = encodeWebRecords([{ host: '', type: 'A', value: '192.0.2.4' }]);
		expect(decodeWebRecords(good.slice(0, -1))).toEqual([]);
		expect(decodeWebRecords(Uint8Array.from([2, ...good.slice(1)]))).toEqual([]);
		expect(decodeWebRecords(Uint8Array.from([1, 0, 0, 1, 3, 1, 2, 3]))).toEqual([]);
		// Uppercase host bytes are not canonical.
		expect(decodeWebRecords(Uint8Array.from([1, 1, 87, 0, 1, 4, 1, 2, 3, 4]))).toEqual([]);
		// CNAME next to an A record, written without the SDK.
		const cname = encodeWebRecords([{ host: '', type: 'CNAME', value: 'a.example.com' }]);
		expect(decodeWebRecords(Uint8Array.from([...cname, ...good.slice(1)]))).toEqual([]);
	});

	it('skips entry types it does not know', () => {
		// Type 99 (SPF) between two A records.
		const bytes = Uint8Array.from([1, 0, 0, 1, 4, 192, 0, 2, 4, 0, 0, 99, 2, 104, 105, 0, 0, 1, 4, 192, 0, 2, 8]);
		expect(decodeWebRecords(bytes)).toEqual([
			{ host: '', type: 'A', value: '192.0.2.4' },
			{ host: '', type: 'A', value: '192.0.2.8' }
		]);
	});

	it('counts unknown types for the sharing rules', () => {
		const unknown = [0, 0, 99, 2, 104, 105];
		const cname = encodeWebRecords([{ host: '', type: 'CNAME', value: 'a.example.com' }]);
		const ns = encodeWebRecords([{ host: '', type: 'NS', value: 'ns1.example.com' }]);
		expect(decodeWebRecords(Uint8Array.from([...cname, ...unknown]))).toEqual([]);
		expect(decodeWebRecords(Uint8Array.from([...ns, ...unknown]))).toEqual([]);
		const a = encodeWebRecords([{ host: '', type: 'A', value: '192.0.2.4' }]);
		expect(decodeWebRecords(Uint8Array.from([...a, ...unknown, ...unknown]))).toEqual([]);
		expect(decodeWebRecords(Uint8Array.from([...a, ...unknown]))).toEqual([{ host: '', type: 'A', value: '192.0.2.4' }]);
	});

	it('keeps a leading byte-order mark in TXT data', () => {
		// version 1; TXT at the apex "\uFEFFhi"; TXT at the apex "hi"
		const bytes = Uint8Array.from([1, 0, 0, 16, 5, 0xef, 0xbb, 0xbf, 0x68, 0x69, 0, 0, 16, 2, 0x68, 0x69]);
		expect(decodeWebRecords(bytes)).toEqual([
			{ host: '', type: 'TXT', value: '\uFEFFhi' },
			{ host: '', type: 'TXT', value: 'hi' }
		]);
	});

	it('stores TLSA digests for DANE and refuses full certificates or wrong lengths', () => {
		const sha256 = 'ab'.repeat(32);
		const records: WebRecord[] = [
			{ host: '_443._tcp', type: 'TLSA', value: `3 1 1 ${sha256}` },
			{ host: '_443._tcp.www', type: 'TLSA', value: `2 0 2 ${'cd'.repeat(64)}` },
			{ host: '', type: 'A', value: '192.0.2.7' }
		];
		expect(roundTrip(records)).toEqual(records);
		expect(checkWebRecords([{ host: '_443._tcp', type: 'TLSA', value: `3 1 1 ${'ab'.repeat(31)}` }])).toMatch(/not a valid TLSA/);
		expect(checkWebRecords([{ host: '_443._tcp', type: 'TLSA', value: `3 1 0 ${sha256}` }])).toMatch(/not a valid TLSA/);
		expect(checkWebRecords([{ host: '_443._tcp', type: 'TLSA', value: `4 1 1 ${sha256}` }])).toMatch(/not a valid TLSA/);
		// Usages 0 and 1 need a CA, and none issues certificates for these TLDs.
		expect(checkWebRecords([{ host: '_443._tcp', type: 'TLSA', value: `1 1 1 ${sha256}` }])).toMatch(/not a valid TLSA/);
		expect(checkWebRecords([{ host: '_443._tcp', type: 'TLSA', value: `0 0 1 ${sha256}` }])).toMatch(/not a valid TLSA/);
		expect(checkWebRecords([{ host: '_443._tcp', type: 'TLSA', value: `3 2 1 ${sha256}` }])).toMatch(/not a valid TLSA/);
	});
});
