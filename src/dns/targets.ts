/**
 * Addresses of CNAME targets outside our zones (github.io and the like), which
 * the nameserver answers with the CNAME (see `external` in zone.ts). The server
 * looks them up in the background; a query never triggers a lookup.
 *
 * Each address family is kept on its own: a lookup that succeeds replaces that
 * family, "no such data" clears it, and a timeout keeps the last answer. An
 * answer carries what is left of the upstream TTL, never a fresh one, and
 * nothing once it has run out. Only when the family's latest lookup failed are
 * expired addresses served, with a short TTL for up to an hour (RFC 8767).
 *
 * Only public addresses are kept: the lookup goes through the host's resolver,
 * which may know private names (a hosts file, an internal zone), and those
 * must not be published.
 */
import net from 'node:net';
import { addressRecords, TYPE, type ResourceRecord } from './zone';

export type Family = 'A' | 'AAAA';
export type LookupResult =
	| { status: 'ok'; addresses: { address: string; ttl: number }[] }
	| { status: 'missing' }
	| { status: 'failed' };
export type Lookup = (host: string, family: Family) => Promise<LookupResult>;

const FAMILIES: Family[] = ['A', 'AAAA'];

// Addresses that are not reachable on the public internet, or not meant to be.
// Two lists: Node checks IPv4 addresses against IPv6 rules in their mapped form.
const NOT_PUBLIC_V4 = new net.BlockList();
const NOT_PUBLIC_V6 = new net.BlockList();
for (const [address, prefix] of [
	['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12],
	['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15],
	['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4]
] as const) NOT_PUBLIC_V4.addSubnet(address, prefix, 'ipv4');
for (const [address, prefix] of [
	// Unspecified, loopback and IPv4-compatible; every IPv4-mapped address; NAT64;
	// 6to4 and Teredo, which carry an IPv4 address inside.
	['::', 96], ['::ffff:0:0', 96], ['64:ff9b::', 96], ['64:ff9b:1::', 48], ['2002::', 16], ['2001::', 32],
	['100::', 64], ['2001:2::', 48], ['2001:10::', 28], ['2001:db8::', 32], ['3fff::', 20],
	['fc00::', 7], ['fe80::', 10], ['fec0::', 10], ['ff00::', 8]
] as const) NOT_PUBLIC_V6.addSubnet(address, prefix, 'ipv6');

/** Whether an address may be published: public unicast only. */
export function isPublicAddress(address: string): boolean {
	if (net.isIPv4(address)) return !NOT_PUBLIC_V4.check(address, 'ipv4');
	if (net.isIPv6(address)) return !NOT_PUBLIC_V6.check(address, 'ipv6');
	return false;
}
/** Refresh this long before the upstream TTL runs out, so the 30-second loop gets there first. */
export const REFRESH_AHEAD_MS = 45_000;
/** After a failed lookup. */
export const RETRY_MS = 30_000;
/** After "no such data", like a negative-cache TTL. */
export const MISSING_RETRY_MS = 300_000;
/** Expired addresses are served this long while lookups fail, with STALE_TTL. */
export const MAX_STALE_MS = 3_600_000;
export const STALE_TTL = 30;
const CONCURRENCY = 8;

type Kept = { records: ResourceRecord[]; ttl: number; expiresAt: number };
/** `failing`: the latest lookup of this family failed (timeout, server error). */
type Slot = { kept?: Kept; nextAt: number; failing?: boolean };

export function createTargetCache(options: { lookup: Lookup; now?: () => number }) {
	const now = options.now ?? Date.now;
	const hosts = new Map<string, Record<Family, Slot>>();

	const dueAt = (slot: Slot) => Math.min(slot.nextAt, slot.kept ? slot.kept.expiresAt - REFRESH_AHEAD_MS : Infinity);

	async function update(host: string, slots: Record<Family, Slot>) {
		await Promise.all(FAMILIES.map(async (family) => {
			const slot = slots[family];
			const result = await options.lookup(host, family).catch((): LookupResult => ({ status: 'failed' }));
			const at = now();
			const addresses = result.status === 'ok' ? result.addresses.filter((entry) => isPublicAddress(entry.address)) : [];
			if (result.status === 'ok' && addresses.length) {
				const ttl = Math.max(0, Math.min(...addresses.map((entry) => entry.ttl)));
				const records = addressRecords(host, family, addresses.map((entry) => entry.address), ttl);
				slot.kept = records.length ? { records, ttl, expiresAt: at + ttl * 1000 } : undefined;
				slot.nextAt = Infinity;
				slot.failing = false;
			} else if (result.status === 'failed') {
				slot.nextAt = at + RETRY_MS;
				slot.failing = true;
			} else {
				slot.kept = undefined;
				slot.nextAt = at + MISSING_RETRY_MS;
				slot.failing = false;
			}
		}));
	}

	return {
		/** Looks up the targets that are due (all families of a host together) and forgets the others. */
		async refresh(targets: string[]) {
			const wanted = new Set(targets);
			for (const host of hosts.keys()) if (!wanted.has(host)) hosts.delete(host);
			const at = now();
			const due: [string, Record<Family, Slot>][] = [];
			for (const host of wanted) {
				let slots = hosts.get(host);
				if (!slots) hosts.set(host, (slots = { A: { nextAt: 0 }, AAAA: { nextAt: 0 } }));
				if (FAMILIES.some((family) => dueAt(slots![family]) <= at)) due.push([host, slots]);
			}
			for (let start = 0; start < due.length; start += CONCURRENCY) {
				await Promise.all(due.slice(start, start + CONCURRENCY).map(([host, slots]) => update(host, slots)));
			}
		},

		/** The addresses of `host` for query type A or AAAA, with the TTL that is left. */
		records(host: string, type: number): ResourceRecord[] {
			const family = type === TYPE.A ? 'A' : type === TYPE.AAAA ? 'AAAA' : null;
			const slot = family ? hosts.get(host)?.[family] : undefined;
			const kept = slot?.kept;
			if (!kept) return [];
			const left = Math.ceil((kept.expiresAt - now()) / 1000);
			if (left > 0) return kept.records.map((record) => ({ ...record, ttl: left }));
			// Expired: stale addresses only while lookups of this family fail.
			if (!slot.failing || now() - kept.expiresAt > MAX_STALE_MS) return [];
			return kept.records.map((record) => ({ ...record, ttl: Math.min(STALE_TTL, kept.ttl) }));
		},

		/** When the next kept family runs out (ms), for a lookup right after it; null when none will. */
		nextExpiry(): number | null {
			let next = Infinity;
			for (const slots of hosts.values()) {
				for (const family of FAMILIES) {
					const expiresAt = slots[family].kept?.expiresAt ?? Infinity;
					if (expiresAt > now() && expiresAt < next) next = expiresAt;
				}
			}
			return Number.isFinite(next) ? next : null;
		}
	};
}
