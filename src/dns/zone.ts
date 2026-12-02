/**
 * Authoritative DNS for the Handshake TLDs `erg` and `ergo`, answered from
 * the web records of Name Record V3 (see names/webRecords.ts). Pure functions: the
 * wire codec and the zone logic. server.ts runs them over UDP and TCP with
 * data synced from the chain.
 *
 * `alice.erg` and every host below it (`www.alice.erg`) come from the records
 * of the name `alice.erg`. A host with NS records is delegated: queries at or
 * below it get a referral, except DS at the cut, which this server answers.
 * Nameservers inside the delegated zone get their addresses as glue, from the
 * name's records at their host.
 *
 * With a signer (see dnssec.ts) the zones are signed online: queries with the
 * DO bit get RRSIGs, the DNSKEY at each zone apex, and compact denial of
 * existence (RFC 9824): a missing name or type is answered NOERROR with one
 * NSEC record at the query name, whose type bitmap lists what exists there
 * (NXNAME when the name itself does not). Without a signer, or without DO,
 * answers are unsigned. DS records at a delegation let an owner sign their own
 * zone, and TLSA records let a site use DANE.
 */
import { webRecordData, type WebRecord } from '../names/webRecords';

export const TYPE = { A: 1, NS: 2, CNAME: 5, SOA: 6, HINFO: 13, TXT: 16, AAAA: 28, OPT: 41, DS: 43, RRSIG: 46, NSEC: 47, DNSKEY: 48, TLSA: 52, NXNAME: 128, ANY: 255 } as const;
/** BADVERS (16) is an extended rcode: its high bits go in the OPT record. */
export const RCODE = { NOERROR: 0, FORMERR: 1, SERVFAIL: 2, NXDOMAIN: 3, NOTIMP: 4, REFUSED: 5, BADVERS: 16 } as const;
const CLASS_IN = 1;
export const RECORD_TTL = 300;
export const NAMESERVER_TTL = 3600;
/** SOA TTL and minimum: how long resolvers cache "no such name". */
export const NEGATIVE_TTL = 60;
/** Largest UDP answer: 512 without EDNS, else the client's size up to 1232 (DNS flag day 2020). */
export const MAX_UDP = 1232;

export type Question = { name: string; type: number; class: number };
export type Query = { id: number; rd: boolean; question: Question; edns: { size: number; do: boolean; version: number } | null };
export type ResourceRecord = { name: string; type: number; ttl: number; data: Uint8Array };
export type Answer = {
	rcode: number;
	aa: boolean;
	answers: ResourceRecord[];
	authority: ResourceRecord[];
	/**
	 * For signing: the query name has no records of the asked type (or does not
	 * exist); `types` is what it has. `asAnswer`: the query was for the NSEC
	 * itself, so it goes in the answer section.
	 */
	denial?: { owner: string; types: number[]; missing: boolean; asAnswer?: boolean };
	/** For signing: a referral to `owner`, with the DS records at that cut. */
	delegation?: { owner: string; ds: ResourceRecord[] };
	/** Addresses of a CNAME target outside these zones, after the answers. Never signed: not our data. */
	extra?: ResourceRecord[];
	/** A or AAAA at a CNAME whose target is outside these zones: `extra` comes from lookups that change, so the answer is never kept. */
	outsideTarget?: boolean;
	/**
	 * A referral's glue: A and AAAA records of the nameservers inside the
	 * delegated zone, in the additional section (RFC 9471). Never signed: they
	 * belong to the child zone.
	 */
	glue?: ResourceRecord[];
};

/** Signs for the zones (dnssec.ts makes one from a key). */
export type Signer = {
	algorithm: number;
	keyTag: number;
	/** DNSKEY RDATA, served at each zone apex. */
	dnskey: Uint8Array;
	/**
	 * `cache: false` for data that will not be signed again (denial of random
	 * names). `budget` is asked only when the signature is not cached; when it
	 * says no, the result is null.
	 */
	sign(data: Uint8Array, cache?: boolean, budget?: () => boolean): Uint8Array | null;
	/** Clock in milliseconds; tests fix it. */
	now?: () => number;
};

/** What the server knows: every active V3 name with its web records. */
export type ZoneData = {
	zones: string[];
	/** Active names (e.g. "alice.erg") with their records; names without records are present with []. */
	names: Map<string, WebRecord[]>;
	/** SOA serial: the chain height of the last sync. */
	serial: number;
	nameservers: string[];
	/** SOA RNAME as a domain, e.g. "hostmaster.example.com". */
	hostmaster: string;
	/** Present when the zones are signed. */
	signer?: Signer;
	/**
	 * DNSKEY RDATA of keys published beside the signer's but not signing: the
	 * next key before a key change, or the last one just after (see docs/nameserver.md).
	 */
	standbyKeys?: Uint8Array[];
	/**
	 * A and AAAA records of CNAME targets outside these zones (see outsideTargets),
	 * with the TTL they have left: the server's lookups (targets.ts).
	 */
	external?: { records(host: string, type: number): ResourceRecord[] };
};

export class DnsError extends Error {
	rcode: number;
	id: number | null;
	constructor(rcode: number, id: number | null) {
		super(`DNS error ${rcode}`);
		this.rcode = rcode;
		this.id = id;
	}
}

// ---------------------------------------------------------------- wire codec

/** a-z, A-Z, 0-9, '-' and '_' (for names such as _dnslink). */
const isHostByte = (byte: number) => (byte >= 0x30 && byte <= 0x39) || (byte >= 0x41 && byte <= 0x5a) || (byte >= 0x61 && byte <= 0x7a) || byte === 0x2d || byte === 0x5f;

function readName(message: Uint8Array, start: number): { labels: string[]; end: number } {
	const labels: string[] = [];
	let offset = start;
	let length = 0;
	for (;;) {
		if (offset >= message.length) throw new Error('truncated name');
		const size = message[offset];
		// Queries never need compression pointers; refuse them (and loops with them).
		if (size & 0xc0) throw new Error('compressed name');
		offset += 1;
		if (size === 0) break;
		if (offset + size > message.length) throw new Error('truncated label');
		const label = message.slice(offset, offset + size);
		// Host-name bytes only. A label holding a dot (or any other byte) would be
		// read as a different name and echoed back as a different question.
		if (!label.every(isHostByte)) throw new Error('label byte');
		labels.push(String.fromCharCode(...label));
		offset += size;
		length += size + 1;
		// At most 255 bytes on the wire, the root label's zero byte included.
		if (length + 1 > 255) throw new Error('name too long');
	}
	return { labels, end: offset };
}

/**
 * Parses a standard query. Returns null for anything that must not get an
 * answer at all (a response, or a message too short to carry an id). Throws
 * DnsError for queries that get an error answer.
 */
export function parseQuery(message: Uint8Array): Query | null {
	if (message.length < 12) return null;
	const view = new DataView(message.buffer, message.byteOffset, message.byteLength);
	const id = view.getUint16(0);
	const flags = view.getUint16(2);
	if (flags & 0x8000) return null;
	if (((flags >> 11) & 0xf) !== 0) throw new DnsError(RCODE.NOTIMP, id);
	if (view.getUint16(4) !== 1) throw new DnsError(RCODE.FORMERR, id);
	try {
		const { labels, end } = readName(message, 12);
		if (end + 4 > message.length) throw new Error('truncated question');
		const question = { name: labels.join('.'), type: view.getUint16(end), class: view.getUint16(end + 2) };
		let edns: Query['edns'] = null;
		// An OPT record in the additional section carries the client's UDP size.
		if (view.getUint16(10) >= 1 && view.getUint16(6) === 0 && view.getUint16(8) === 0) {
			const opt = readName(message, end + 4);
			if (opt.labels.length === 0 && opt.end + 10 <= message.length && view.getUint16(opt.end) === TYPE.OPT) {
				// TTL field: extended rcode, version, flags (DO is the top bit).
					edns = { size: view.getUint16(opt.end + 2), version: message[opt.end + 5], do: Boolean(view.getUint16(opt.end + 6) & 0x8000) };
			}
		}
		return { id, rd: Boolean(flags & 0x0100), question, edns };
	} catch {
		throw new DnsError(RCODE.FORMERR, id);
	}
}

export function writeName(name: string): number[] {
	const out: number[] = [];
	for (const label of name.split('.').filter(Boolean)) out.push(label.length, ...Array.from(label, (character) => character.charCodeAt(0) & 0xff));
	out.push(0);
	return out;
}

const u16 = (value: number) => [(value >> 8) & 0xff, value & 0xff];
const u32 = (value: number) => [(value >>> 24) & 0xff, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff];

function writeRecord(record: ResourceRecord): number[] {
	return [...writeName(record.name), ...u16(record.type), ...u16(CLASS_IN), ...u32(record.ttl), ...u16(record.data.length), ...record.data];
}

/** A header-only error answer (FORMERR, NOTIMP, SERVFAIL...), echoing the id. */
export function errorResponse(id: number, rcode: number, question?: Question): Uint8Array {
	const body = question ? [...writeName(question.name), ...u16(question.type), ...u16(question.class)] : [];
	return Uint8Array.from([...u16(id), 0x80, rcode & 0xf, ...u16(question ? 1 : 0), 0, 0, 0, 0, 0, 0, ...body]);
}

/**
 * The answer for a UDP query over the rate limit that is sent one anyway: the
 * header and the question, truncated (TC), nothing else, so the client retries
 * over TCP. Never larger than the query. Null when the message is not a
 * standard query with one question.
 */
export function slipResponse(message: Uint8Array): Uint8Array | null {
	let query: Query | null;
	try {
		query = parseQuery(message);
	} catch {
		return null;
	}
	if (!query) return null;
	const question = [...writeName(query.question.name), ...u16(query.question.type), ...u16(query.question.class)];
	const reply = Uint8Array.from([...u16(query.id), 0x80 | 0x02 | (query.rd ? 0x01 : 0), 0, ...u16(1), 0, 0, 0, 0, 0, 0, ...question]);
	return reply.length <= message.length ? reply : null;
}

/**
 * Builds the answer message. Over UDP a message larger than the client's
 * limit is replaced by a truncated (TC) one, so the client retries over TCP;
 * that includes a referral whose glue does not fit (RFC 9471 requires all of
 * it or TC). `limit` overrides the size limit (0 always truncates).
 */
export function buildResponse(query: Query, answer: Answer, transport: 'udp' | 'tcp', limit = sizeLimit(query, transport)): Uint8Array {
	return finish(encode(query, answer), limit);
}

const sizeLimit = (query: Query, transport: 'udp' | 'tcp') => (transport === 'tcp' ? 65535 : query.edns ? Math.min(Math.max(query.edns.size, 512), MAX_UDP) : 512);

/**
 * A whole answer message, with what is needed to truncate it or to send it
 * for another query with the same question: where the question ends, where
 * the OPT record starts (or -1), and where each name equal to the question
 * name starts (the question's own and the records' owners).
 */
type Encoded = { full: Uint8Array; questionEnd: number; opt: number; names: number[] };

function encode(query: Query, answer: Answer): Encoded {
	const qname = writeName(query.question.name);
	const question = [...qname, ...u16(query.question.type), ...u16(query.question.class)];
	// OPT: root name, type 41, our UDP size as class, the extended rcode, version 0, the DO bit echoed.
	const opt = query.edns ? [0, ...u16(TYPE.OPT), ...u16(MAX_UDP), answer.rcode >> 4, 0, query.edns.do ? 0x80 : 0, 0, 0, 0] : [];
	const answers = [...answer.answers, ...(answer.extra ?? [])];
	const glue = answer.glue ?? [];
	const out = [
		...u16(query.id),
		0x80 | (answer.aa ? 0x04 : 0) | (query.rd ? 0x01 : 0),
		answer.rcode & 0xf,
		...u16(1), ...u16(answers.length), ...u16(answer.authority.length), ...u16(glue.length + (query.edns ? 1 : 0)),
		...question
	];
	const names = [12];
	const folded = query.question.name.toLowerCase();
	for (const record of [...answers, ...answer.authority, ...glue]) {
		if (record.name.toLowerCase() === folded) names.push(out.length);
		for (const byte of writeRecord(record)) out.push(byte);
	}
	const optAt = query.edns ? out.length : -1;
	for (const byte of opt) out.push(byte);
	return { full: Uint8Array.from(out), questionEnd: 12 + question.length, opt: optAt, names };
}

/** The message as it goes out: whole, or truncated (TC, the question and OPT only) when over `limit`. */
function finish(encoded: Encoded, limit: number): Uint8Array {
	const { full, questionEnd, opt } = encoded;
	if (full.length <= limit) return full;
	const optBytes = opt >= 0 ? full.subarray(opt) : new Uint8Array(0);
	const reply = new Uint8Array(questionEnd + optBytes.length);
	reply.set(full.subarray(0, questionEnd));
	reply.set(optBytes, questionEnd);
	reply[2] |= 0x02;
	reply.fill(0, 6, 10);
	reply[10] = 0;
	reply[11] = opt >= 0 ? 1 : 0;
	return reply;
}

/**
 * `encoded` (made for the lowercase question) for this query: its id, its RD
 * bit, and its question name as written, case and all, at every place the
 * question name is (many resolvers check that the case they sent comes back).
 */
function forQuery(encoded: Encoded, message: Uint8Array, query: Query): Encoded {
	const full = Uint8Array.from(encoded.full);
	full[0] = query.id >> 8;
	full[1] = query.id & 0xff;
	full[2] = (full[2] & ~0x01) | (query.rd ? 0x01 : 0);
	const length = encoded.questionEnd - 12 - 4;
	const written = message.subarray(12, 12 + length);
	if (!written.every((byte, n) => byte === encoded.full[12 + n])) for (const at of encoded.names) full.set(written, at);
	return { ...encoded, full };
}

// ---------------------------------------------------------------- zone logic

const TYPE_OF: Record<WebRecord['type'], number> = { A: TYPE.A, AAAA: TYPE.AAAA, CNAME: TYPE.CNAME, NS: TYPE.NS, TXT: TYPE.TXT, DS: TYPE.DS, TLSA: TYPE.TLSA };

/** RDATA of each record, made once: records do not change while a snapshot of the zone is served. */
const RDATA = new WeakMap<WebRecord, Uint8Array>();

function rdata(record: WebRecord): Uint8Array {
	let data = RDATA.get(record);
	if (data) return data;
	data = webRecordData(record)!;
	if (record.type === 'CNAME' || record.type === 'NS') data = Uint8Array.from(writeName(record.value));
	else if (record.type === 'TXT') data = Uint8Array.from([data.length, ...data]);
	RDATA.set(record, data);
	return data;
}

/**
 * One name's records by host, the hosts with NS records (delegations) from the
 * top down, and every host that has records below it. Made once per records
 * array.
 */
type HostIndex = { byHost: Map<string, WebRecord[]>; cuts: string[]; parents: Set<string> };
const HOSTS = new WeakMap<WebRecord[], HostIndex>();

function hostsOf(records: WebRecord[]): HostIndex {
	let index = HOSTS.get(records);
	if (index) return index;
	const byHost = new Map<string, WebRecord[]>();
	const parents = new Set<string>();
	for (const record of records) {
		const list = byHost.get(record.host);
		if (list) list.push(record);
		else byHost.set(record.host, [record]);
		const labels = record.host.split('.');
		for (let n = 1; n < labels.length; n += 1) parents.add(labels.slice(n).join('.'));
	}
	const depth = (host: string) => (host ? host.split('.').length : 0);
	const cuts = [...new Set(records.filter((record) => record.type === 'NS').map((record) => record.host))].sort((a, b) => depth(a) - depth(b));
	index = { byHost, cuts, parents };
	HOSTS.set(records, index);
	return index;
}

const fqdn = (host: string, name: string) => (host ? `${host}.${name}` : name);

/** A CNAME target as a host name: lowercase, without the final dot. */
const targetHost = (value: string) => value.toLowerCase().replace(/\.$/, '');
const outside = (host: string, zones: string[]) => Boolean(host) && !zones.includes(host.split('.').at(-1) ?? '');

/** The CNAME targets outside `zones`, for the server to look up (ZoneData.external). */
export function outsideTargets(names: Map<string, WebRecord[]>, zones: string[]): string[] {
	const targets = new Set<string>();
	for (const records of names.values()) {
		for (const record of records) if (record.type === 'CNAME' && outside(targetHost(record.value), zones)) targets.add(targetHost(record.value));
	}
	return [...targets];
}

/** A or AAAA records for `host` from text addresses; addresses that do not parse are skipped. */
export function addressRecords(host: string, type: 'A' | 'AAAA', addresses: string[], ttl: number): ResourceRecord[] {
	return addresses.flatMap((value) => {
		const data = webRecordData({ host: '', type, value });
		return data ? [{ name: host, type: TYPE[type], ttl, data }] : [];
	});
}

function soa(zone: string, data: ZoneData): ResourceRecord {
	const body = [
		...writeName(data.nameservers[0] ?? zone),
		...writeName(data.hostmaster),
		...u32(data.serial >>> 0),
		...u32(3600), ...u32(600), ...u32(86400), ...u32(NEGATIVE_TTL)
	];
	return { name: zone, type: TYPE.SOA, ttl: NEGATIVE_TTL, data: Uint8Array.from(body) };
}

/**
 * In-domain glue (RFC 9471): A and AAAA records for the targets of `servers`
 * that lie inside the zone delegated at `owner`, from the records of `name`
 * at their host. Below the cut those records are not answered on their own,
 * so this is the only way a resolver finds those nameservers.
 */
function glueOf(hosts: HostIndex, name: string, owner: string, servers: WebRecord[]): ResourceRecord[] {
	const glue: ResourceRecord[] = [];
	for (const target of new Set(servers.map((record) => targetHost(record.value)))) {
		if (target !== owner && !target.endsWith(`.${owner}`)) continue;
		const host = target === name ? '' : target.slice(0, -(name.length + 1));
		for (const record of hosts.byHost.get(host) ?? []) {
			if (record.type === 'A' || record.type === 'AAAA') glue.push({ name: target, type: TYPE_OF[record.type], ttl: RECORD_TTL, data: rdata(record) });
		}
	}
	return glue;
}

const nameserverRecords = (zone: string, data: ZoneData): ResourceRecord[] =>
	data.nameservers.map((server) => ({ name: zone, type: TYPE.NS, ttl: NAMESERVER_TTL, data: Uint8Array.from(writeName(server)) }));

/** The answer to one question, from the zone data alone. */
export function resolve(data: ZoneData, question: Question): Answer {
	const labels = question.name.toLowerCase().split('.').filter(Boolean);
	const zone = labels.at(-1) ?? '';
	if (question.class !== CLASS_IN || !data.zones.includes(zone)) return { rcode: RCODE.REFUSED, aa: false, answers: [], authority: [] };
	// NXNAME is a meta-type (RFC 9824); RRSIGs come with the data they sign, not on their own.
	if (question.type === TYPE.NXNAME) return { rcode: RCODE.FORMERR, aa: false, answers: [], authority: [] };
	if (question.type === TYPE.RRSIG) return { rcode: RCODE.NOTIMP, aa: false, answers: [], authority: [] };
	const ok = (answers: ResourceRecord[]): Answer => ({ rcode: RCODE.NOERROR, aa: true, answers, authority: [] });
	/** No records of this type here; `types` are the ones there are (for the NSEC when signed). */
	const empty = (rcode: number, types: number[] = []): Answer => ({
		rcode, aa: true, answers: [], authority: [soa(zone, data)],
		denial: { owner: question.name, types, missing: rcode === RCODE.NXDOMAIN, asAnswer: question.type === TYPE.NSEC }
	});
	// RFC 8482: answer ANY at a name that exists with one small synthesized record instead of everything.
	const any = () => {
		const text = Array.from('RFC8482', (character) => character.charCodeAt(0));
		return ok([{ name: question.name, type: TYPE.HINFO, ttl: RECORD_TTL, data: Uint8Array.from([text.length, ...text, 0]) }]);
	};

	if (labels.length === 1) {
		if (question.type === TYPE.ANY) return any();
		if (question.type === TYPE.SOA) return ok([{ ...soa(zone, data), name: question.name }]);
		if (question.type === TYPE.NS) return ok(nameserverRecords(question.name, data));
		if (question.type === TYPE.DNSKEY && data.signer) {
			return ok([data.signer.dnskey, ...(data.standbyKeys ?? [])].map((key) => ({ name: question.name, type: TYPE.DNSKEY, ttl: NAMESERVER_TTL, data: key })));
		}
		return empty(RCODE.NOERROR, [TYPE.NS, TYPE.SOA, ...(data.signer ? [TYPE.DNSKEY] : [])]);
	}

	const name = labels.slice(-2).join('.');
	const records = data.names.get(name);
	if (!records) return empty(RCODE.NXDOMAIN);
	const host = labels.slice(0, -2).join('.');
	const hosts = hostsOf(records);

	// The topmost delegation at or above the queried host wins.
	const cut = hosts.cuts.find((cut) => cut === '' || host === cut || host.endsWith(`.${cut}`));
	if (cut !== undefined) {
		const at = (type: WebRecord['type']) => (hosts.byHost.get(cut) ?? []).filter((record) => record.type === type);
		if (question.type === TYPE.DS && host === cut) {
			const ds = at('DS').map((record) => ({ name: question.name, type: TYPE.DS, ttl: RECORD_TTL, data: rdata(record) }));
			return ds.length ? ok(ds) : empty(RCODE.NOERROR, [TYPE.NS]);
		}
		const owner = fqdn(cut, name);
		const ds = at('DS').map((record) => ({ name: owner, type: TYPE.DS, ttl: RECORD_TTL, data: rdata(record) }));
		const glue = glueOf(hosts, name, owner, at('NS'));
		return {
			rcode: RCODE.NOERROR, aa: false, answers: [],
			authority: at('NS').map((record) => ({ name: owner, type: TYPE.NS, ttl: RECORD_TTL, data: rdata(record) })),
			delegation: { owner, ds },
			...(glue.length ? { glue } : {})
		};
	}

	const here = hosts.byHost.get(host) ?? [];
	// The name itself, a host with records, or a host with records below it exists.
	const exists = host === '' || here.length > 0 || hosts.parents.has(host);
	// A CNAME answers every type at its host, ANY too; in a signed zone the host also has an NSEC.
	const cname = here.find((record) => record.type === 'CNAME');
	if (cname && question.type !== TYPE.CNAME && !(question.type === TYPE.NSEC && data.signer)) {
		const answer = ok([{ name: question.name, type: TYPE.CNAME, ttl: RECORD_TTL, data: rdata(cname) }]);
		// Some resolvers (hickory's) then ask this server for the target too, which is
		// refused when it is outside these zones: give them its addresses with the CNAME.
		// Resolvers that follow the RFCs ignore them and look the target up themselves.
		const target = targetHost(cname.value);
		if ((question.type === TYPE.A || question.type === TYPE.AAAA) && outside(target, data.zones)) {
			answer.outsideTarget = true;
			const extra = (data.external?.records(target, question.type) ?? []).filter((record) => record.type === question.type);
			if (extra.length) answer.extra = extra.map((record) => ({ ...record, ttl: Math.min(record.ttl, RECORD_TTL) }));
		}
		return answer;
	}
	if (question.type === TYPE.ANY) return exists ? any() : empty(RCODE.NXDOMAIN);
	const matching = here.filter((record) => TYPE_OF[record.type] === question.type);
	if (matching.length) return ok(matching.map((record) => ({ name: question.name, type: TYPE_OF[record.type], ttl: RECORD_TTL, data: rdata(record) })));
	return empty(exists ? RCODE.NOERROR : RCODE.NXDOMAIN, [...new Set(here.map((record) => TYPE_OF[record.type]))]);
}

// ---------------------------------------------------------------- signing

/**
 * Signatures are valid from an hour before the current hour for a day: long
 * enough to outlast every TTL here, short enough that records of a name that
 * changed hands cannot be replayed for long.
 */
const SIGNATURE_HOURS = 24;

function compareBytes(a: Uint8Array, b: Uint8Array) {
	for (let index = 0; index < Math.min(a.length, b.length); index++) if (a[index] !== b[index]) return a[index] - b[index];
	return a.length - b.length;
}

/** Thrown when the signing budget refuses a signature that is not cached. */
class SignRefused extends Error {}

/** The RRSIG for one RRset (same owner and type), over its canonical form (RFC 4034 section 6). */
function rrsig(rrset: ResourceRecord[], zone: string, signer: Signer, cache = true, budget?: () => boolean): ResourceRecord {
	const { name, type, ttl } = rrset[0];
	const owner = writeName(name.toLowerCase());
	const hour = Math.floor((signer.now?.() ?? Date.now()) / 3_600_000) * 3600;
	const inception = hour - 3600;
	const expiration = hour + SIGNATURE_HOURS * 3600;
	const labels = name.split('.').filter(Boolean).length;
	const head = [...u16(type), signer.algorithm, labels, ...u32(ttl), ...u32(expiration >>> 0), ...u32(inception >>> 0), ...u16(signer.keyTag), ...writeName(zone)];
	const unique = [...new Map(rrset.map((record) => [record.data.join(','), record.data])).values()].sort(compareBytes);
	const body = unique.flatMap((data) => [...owner, ...u16(type), ...u16(CLASS_IN), ...u32(ttl), ...u16(data.length), ...data]);
	const signature = signer.sign(Uint8Array.from([...head, ...body]), cache, budget);
	if (!signature) throw new SignRefused();
	return { name, type: TYPE.RRSIG, ttl, data: Uint8Array.from([...head, ...signature]) };
}

/** Each RRset followed by its RRSIG, in the order the sets first appear. */
function signSets(records: ResourceRecord[], zone: string, signer: Signer, cache = true, budget?: () => boolean): ResourceRecord[] {
	const sets = new Map<string, ResourceRecord[]>();
	for (const record of records) {
		const key = `${record.name.toLowerCase()} ${record.type}`;
		sets.set(key, [...(sets.get(key) ?? []), record]);
	}
	return [...sets.values()].flatMap((set) => [...set, rrsig(set, zone, signer, cache, budget)]);
}

/** NSEC type bitmap (RFC 4034 section 4.1.2). */
function typeBitmap(types: number[]): number[] {
	const windows = new Map<number, number[]>();
	for (const type of [...new Set(types)].sort((a, b) => a - b)) {
		const window = type >> 8;
		const bits = windows.get(window) ?? [];
		const low = type & 0xff;
		while (bits.length <= low >> 3) bits.push(0);
		bits[low >> 3] |= 0x80 >> (low & 7);
		windows.set(window, bits);
	}
	return [...windows].flatMap(([window, bits]) => [window, bits.length, ...bits]);
}

/**
 * A next name for an NSEC at `owner`, as wire bytes. With `below`, the name
 * right after it (\000.owner), when that fits in 255 bytes. Otherwise the name
 * right after its whole subtree (first label + \000), so a delegation's NSEC
 * never covers names inside the child zone. A name too long for either cannot
 * have children or longer siblings, so raising the last byte of its first
 * label skips nothing that can exist (labels here are a-z, 0-9, - and _, which
 * never become an uppercase letter).
 */
function successor(owner: string, below: boolean): number[] {
	const name = owner.toLowerCase();
	const wire = writeName(name);
	if (below && wire.length + 2 <= 255) return [1, 0, ...wire];
	const [first, ...rest] = name.split('.').filter(Boolean);
	const label = Array.from(first, (character) => character.charCodeAt(0) & 0xff);
	const tail = writeName(rest.join('.'));
	if (label.length < 63 && wire.length + 1 <= 255) return [label.length + 1, ...label, 0, ...tail];
	label[label.length - 1] += 1;
	return [label.length, ...label, ...tail];
}

/** Compact denial: an NSEC at the name whose next name is the one right after it (see successor). */
function nsec(owner: string, types: number[], below = true): ResourceRecord {
	const next = successor(owner, below);
	return { name: owner, type: TYPE.NSEC, ttl: NEGATIVE_TTL, data: Uint8Array.from([...next, ...typeBitmap([...types, TYPE.RRSIG, TYPE.NSEC])]) };
}

/** The NSEC that denies what `denial` says is missing. */
const denialNsec = ({ owner, types, missing }: NonNullable<Answer['denial']>) => nsec(owner, missing ? [TYPE.NXNAME] : types);

/** Adds signatures and denial records to an answer, for a query with the DO bit. */
export function signAnswer(answer: Answer, zone: string, signer: Signer): Answer {
	return signWithin(answer, zone, signer);
}

/** signAnswer, with each signature that is not cached asked of `budget`; throws SignRefused when it says no. */
function signWithin(answer: Answer, zone: string, signer: Signer, budget?: () => boolean): Answer {
	const answers = signSets(answer.answers, zone, signer, true, budget);
	let authority: ResourceRecord[];
	if (answer.delegation) {
		// A referral: the NS set belongs to the child and stays unsigned; the DS set
		// (or proof there is none) is ours.
		const { owner, ds } = answer.delegation;
		const proof = ds.length ? ds : [nsec(owner, [TYPE.NS], false)];
		authority = [...answer.authority, ...signSets(proof, zone, signer, true, budget)];
	} else {
		authority = signSets(answer.authority, zone, signer, true, budget);
	}
	let rcode = answer.rcode;
	if (answer.denial) {
		const { missing, asAnswer } = answer.denial;
		// A missing name's NSEC is never asked for again, so its signature is not kept.
		const proof = signSets([denialNsec(answer.denial)], zone, signer, !missing, budget);
		if (missing) rcode = RCODE.NOERROR;
		// Asked for the NSEC itself: it is the answer (it exists at every name).
		if (asAnswer) return { ...answer, rcode, answers: proof, authority: [] };
		authority.push(...proof);
	}
	return { ...answer, rcode, answers, authority };
}

/**
 * Answers kept per snapshot of the zone data, so a repeated question is not
 * resolved, signed and encoded again. Keyed by the lowercase question name,
 * type, class and whether the query had EDNS and DO; the id, the RD bit and
 * the case of the question name are set per query, and truncation is decided
 * per query. Only answers for names that exist are kept, never one with
 * addresses from outside lookups. Emptied when the signatures' hour changes.
 */
const CACHE_ENTRIES = 20_000;
const CACHE_BYTES = 8 * 1024 * 1024;
type AnswerCache = { hour: number; entries: Map<string, Encoded>; bytes: number };
const ANSWERS = new WeakMap<ZoneData, AnswerCache>();

function answersOf(data: ZoneData): AnswerCache {
	const hour = Math.floor((data.signer?.now?.() ?? Date.now()) / 3_600_000);
	let cache = ANSWERS.get(data);
	if (!cache || cache.hour !== hour) {
		cache = { hour, entries: new Map(), bytes: 0 };
		ANSWERS.set(data, cache);
	}
	return cache;
}

/** How many answers are kept for this zone data, and their size (for tests). */
export function keptAnswers(data: ZoneData) {
	const cache = ANSWERS.get(data);
	return { entries: cache?.entries.size ?? 0, bytes: cache?.bytes ?? 0 };
}

function remember(cache: AnswerCache, key: string, encoded: Encoded) {
	if (encoded.full.length > CACHE_BYTES) return;
	// The oldest go first.
	for (const [oldKey, old] of cache.entries) {
		if (cache.entries.size < CACHE_ENTRIES && cache.bytes + encoded.full.length <= CACHE_BYTES) break;
		cache.entries.delete(oldKey);
		cache.bytes -= old.full.length;
	}
	cache.entries.set(key, encoded);
	cache.bytes += encoded.full.length;
}

/**
 * Parses, resolves and encodes one message; null means send nothing.
 * `canSign` is asked for each signature that has to be made (cached ones are
 * free); when it says no, the answer is truncated (over UDP the client
 * retries over TCP, which cannot be spoofed). `zones` are the zones served,
 * so other zones are refused even while there is no zone data.
 */
export function handleMessage(message: Uint8Array, transport: 'udp' | 'tcp', data: ZoneData | null, canSign?: () => boolean, zones?: string[]): Uint8Array | null {
	let query: Query | null;
	try {
		query = parseQuery(message);
	} catch (error) {
		if (error instanceof DnsError && error.id !== null) return errorResponse(error.id, error.rcode);
		return null;
	}
	if (!query) return null;
	if (query.edns && query.edns.version !== 0) return buildResponse(query, { rcode: RCODE.BADVERS, aa: false, answers: [], authority: [] }, transport);
	// No fresh chain data: say so rather than answer from an old view. Other zones are refused as always.
	if (!data) {
		const asked = query.question.name.toLowerCase().split('.').filter(Boolean).at(-1) ?? '';
		const ours = query.question.class === CLASS_IN && (zones ?? [asked]).includes(asked);
		return buildResponse(query, { rcode: ours ? RCODE.SERVFAIL : RCODE.REFUSED, aa: false, answers: [], authority: [] }, transport);
	}
	const limit = sizeLimit(query, transport);
	// Answered for the lowercase name; the name as asked is put back in forQuery.
	const folded: Query = { ...query, question: { ...query.question, name: query.question.name.toLowerCase() } };
	const { name, type } = folded.question;
	const key = `${name} ${type} ${folded.question.class} ${query.edns ? (query.edns.do ? 'do' : 'edns') : '-'}`;
	const cache = answersOf(data);
	const kept = cache.entries.get(key);
	if (kept) return finish(forQuery(kept, message, query), limit);

	const answer = resolve(data, folded.question);
	const keep = answer.rcode === RCODE.NOERROR && !answer.denial?.missing && !answer.outsideTarget && (!answer.delegation || answer.delegation.owner === name);
	const send = (final: Answer, cacheable: boolean) => {
		const encoded = encode(folded, final);
		if (cacheable) remember(cache, key, encoded);
		return finish(forQuery(encoded, message, query), limit);
	};
	const zone = name.split('.').filter(Boolean).at(-1) ?? '';
	const sign = data.signer && query.edns?.do && (answer.rcode === RCODE.NOERROR || answer.rcode === RCODE.NXDOMAIN);
	if (!sign) {
		// Asked for the NSEC without DO: the NSEC alone, still the record that was asked for.
		const nsecOnly = data.signer && answer.denial?.asAnswer;
		return send(nsecOnly ? { ...answer, rcode: RCODE.NOERROR, answers: [denialNsec(answer.denial!)], authority: [] } : answer, keep);
	}
	let signed: Answer;
	try {
		signed = signWithin(answer, zone, data.signer!, canSign);
	} catch (error) {
		if (error instanceof SignRefused) return finish(forQuery(encode(folded, answer), message, query), 0);
		throw error;
	}
	return send(signed, keep);
}
