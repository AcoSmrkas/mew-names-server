/**
 * Settings come from the environment only (and `--services` on the command
 * line). Nothing defaults to anyone's infrastructure: the chain source and the
 * nameserver's identity must be set by whoever runs the server.
 */
import { MAINNET_REGISTRY_NFT_ID } from './config';

export type Service = 'dns' | 'api';

export type Settings = {
	services: Service[];
	chain: { node: string; explorer?: string };
	registryNftId: string;
	stateDir: string;
	pollSeconds: number;
	dns: {
		listen: string[];
		port: number;
		zones: string[];
		nameservers: string[];
		hostmaster: string;
		maxStaleSeconds: number;
		rate: number;
		slip: number;
		signRate: number;
		keyFile?: string;
		standbyKeyFile?: string;
		signed: boolean;
	};
	api: { host: string; port: number; maxStaleSeconds: number; maxLagBlocks: number };
};

export class SettingsError extends Error {}

type Env = Record<string, string | undefined>;

const DOMAIN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

const list = (value: string | undefined, fallback: string) =>
	(value?.trim() ? value : fallback).split(',').map((item) => item.trim().toLowerCase()).filter(Boolean);

function number(env: Env, name: string, fallback: number, options: { min?: number; max?: number; integer?: boolean } = {}) {
	const raw = env[name]?.trim();
	if (!raw) return fallback;
	const value = Number(raw);
	const { min = 0, max = Number.MAX_SAFE_INTEGER, integer = true } = options;
	if (!Number.isFinite(value) || value < min || value > max || (integer && !Number.isInteger(value))) {
		throw new SettingsError(`${name} must be ${integer ? 'a whole number' : 'a number'} from ${min} to ${max}.`);
	}
	return value;
}

function url(env: Env, name: string) {
	const raw = env[name]?.trim();
	if (!raw) return undefined;
	let parsed: URL;
	try {
		parsed = new URL(raw);
	} catch {
		throw new SettingsError(`${name} is not a URL.`);
	}
	if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') throw new SettingsError(`${name} must be an http or https URL.`);
	if (parsed.username || parsed.password) throw new SettingsError(`${name} must not hold a user name or password.`);
	return raw.replace(/\/+$/, '');
}

/** Reads `--services dns,api` (or `--services=dns,api`) from the arguments. */
export function servicesFlag(args: string[]) {
	for (let index = 0; index < args.length; index += 1) {
		if (args[index] === '--services') return args[index + 1] ?? '';
		if (args[index].startsWith('--services=')) return args[index].slice('--services='.length);
	}
	return undefined;
}

export function readSettings(env: Env, args: string[] = []): Settings {
	const services = list(servicesFlag(args) ?? env.MEW_NAMES_SERVICES, 'dns,api');
	for (const service of services) if (service !== 'dns' && service !== 'api') throw new SettingsError(`Unknown service "${service}". Use dns, api, or dns,api.`);
	if (!services.length) throw new SettingsError('Choose at least one service: dns, api, or dns,api.');

	const node = url(env, 'MEW_NAMES_NODE_URL');
	const explorer = url(env, 'MEW_NAMES_EXPLORER_URL');
	if (!node) throw new SettingsError('Set MEW_NAMES_NODE_URL to an Ergo node (with extraIndex = true, or together with MEW_NAMES_EXPLORER_URL).');

	const registryNftId = (env.MEW_NAMES_REGISTRY_NFT_ID?.trim() || MAINNET_REGISTRY_NFT_ID).toLowerCase();
	if (!/^[0-9a-f]{64}$/.test(registryNftId)) throw new SettingsError('MEW_NAMES_REGISTRY_NFT_ID must be 64 hex characters.');
	// The Registrar V6 contract names its registry NFT, so no other id can ever match a registrar box.
	if (registryNftId !== MAINNET_REGISTRY_NFT_ID) throw new SettingsError(`MEW_NAMES_REGISTRY_NFT_ID must be ${MAINNET_REGISTRY_NFT_ID}, the NFT the Registrar V6 contract names. Leave it unset.`);

	const hostmaster = (env.MEW_NAMES_DNS_HOSTMASTER?.trim() ?? '').toLowerCase().replace('@', '.').replace(/\.$/, '');
	const dns: Settings['dns'] = {
		listen: list(env.MEW_NAMES_DNS_LISTEN, '127.0.0.1'),
		port: number(env, 'MEW_NAMES_DNS_PORT', 5300, { min: 1, max: 65535 }),
		zones: list(env.MEW_NAMES_DNS_ZONES, 'erg,ergo').map((zone) => zone.replace(/\.$/, '')),
		nameservers: list(env.MEW_NAMES_DNS_NAMESERVERS, '').map((name) => name.replace(/\.$/, '')),
		hostmaster,
		maxStaleSeconds: number(env, 'MEW_NAMES_DNS_MAX_STALE', 900, { min: 1 }),
		rate: number(env, 'MEW_NAMES_DNS_RATE', 20, { min: 1 }),
		slip: number(env, 'MEW_NAMES_DNS_SLIP', 2, { min: 0, max: 10 }),
		signRate: number(env, 'MEW_NAMES_DNS_SIGN_RATE', 500, { min: 1 }),
		keyFile: env.MEW_NAMES_DNS_KEY_FILE?.trim() || undefined,
		standbyKeyFile: env.MEW_NAMES_DNS_STANDBY_KEY_FILE?.trim() || undefined,
		signed: env.MEW_NAMES_DNS_SIGNED?.trim() === '1'
	};
	if (services.includes('dns')) {
		if (!dns.nameservers.length) throw new SettingsError('Set MEW_NAMES_DNS_NAMESERVERS to the NS names of your zones (the first is the SOA primary), or run only the API (MEW_NAMES_SERVICES=api).');
		for (const name of dns.nameservers) if (!DOMAIN.test(name)) throw new SettingsError(`"${name}" in MEW_NAMES_DNS_NAMESERVERS is not a host name.`);
		if (!hostmaster) throw new SettingsError('Set MEW_NAMES_DNS_HOSTMASTER to the SOA contact, e.g. hostmaster.example.com.');
		if (!DOMAIN.test(hostmaster)) throw new SettingsError('MEW_NAMES_DNS_HOSTMASTER must be a domain such as hostmaster.example.com.');
		for (const zone of dns.zones) if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(zone)) throw new SettingsError(`"${zone}" in MEW_NAMES_DNS_ZONES is not a top-level domain.`);
		if (!dns.listen.length) throw new SettingsError('MEW_NAMES_DNS_LISTEN names no address.');
		// With a DS on Handshake, unsigned answers fail validation for every name: never fall back to them.
		if (dns.signed && !dns.keyFile) throw new SettingsError('MEW_NAMES_DNS_SIGNED=1 but no MEW_NAMES_DNS_KEY_FILE is set.');
		if (dns.standbyKeyFile && !dns.keyFile) throw new SettingsError('MEW_NAMES_DNS_STANDBY_KEY_FILE is set but no MEW_NAMES_DNS_KEY_FILE.');
	}

	return {
		services: [...new Set(services)] as Service[],
		chain: { node, ...(explorer ? { explorer } : {}) },
		registryNftId,
		stateDir: env.MEW_NAMES_STATE_DIR?.trim() || 'state',
		pollSeconds: number(env, 'MEW_NAMES_POLL', 10, { min: 1 }),
		dns,
		api: {
			host: env.MEW_NAMES_API_HOST?.trim() || '127.0.0.1',
			port: number(env, 'MEW_NAMES_API_PORT', 3032, { min: 1, max: 65535 }),
			maxStaleSeconds: number(env, 'MEW_NAMES_API_MAX_STALE', 300, { min: 1 }),
			maxLagBlocks: number(env, 'MEW_NAMES_API_MAX_LAG', 2, { min: 0 })
		}
	};
}
