import { describe, expect, it } from 'vitest';
import { MAINNET_REGISTRY_NFT_ID, REGISTRAR_TREE } from '../src/config';
import { readSettings } from '../src/settings';

const DNS = { MEW_NAMES_NODE_URL: 'http://127.0.0.1:9053', MEW_NAMES_DNS_NAMESERVERS: 'ns1.example.com,ns2.example.com', MEW_NAMES_DNS_HOSTMASTER: 'hostmaster.example.com' };

describe('settings', () => {
	it('needs a node and, for DNS, the zone identity; nothing defaults to a hosted service', () => {
		expect(() => readSettings({})).toThrow('MEW_NAMES_NODE_URL');
		expect(() => readSettings({ MEW_NAMES_NODE_URL: 'http://127.0.0.1:9053' })).toThrow('MEW_NAMES_DNS_NAMESERVERS');
		expect(() => readSettings({ MEW_NAMES_NODE_URL: 'http://127.0.0.1:9053', MEW_NAMES_DNS_NAMESERVERS: 'ns1.example.com' })).toThrow('MEW_NAMES_DNS_HOSTMASTER');
		const api = readSettings({ MEW_NAMES_NODE_URL: 'http://127.0.0.1:9053/', MEW_NAMES_SERVICES: 'api' });
		expect(api).toMatchObject({ services: ['api'], chain: { node: 'http://127.0.0.1:9053' }, registryNftId: MAINNET_REGISTRY_NFT_ID, stateDir: 'state', pollSeconds: 10, api: { host: '127.0.0.1', port: 3032, maxStaleSeconds: 300, maxLagBlocks: 2 } });
		expect(api.chain).not.toHaveProperty('explorer');
	});

	it('reads both services with their defaults', () => {
		const settings = readSettings({ ...DNS, MEW_NAMES_EXPLORER_URL: 'https://explorer.example.com/api/v1' });
		expect(settings.services).toEqual(['dns', 'api']);
		expect(settings.chain).toEqual({ node: 'http://127.0.0.1:9053', explorer: 'https://explorer.example.com/api/v1' });
		expect(settings.dns).toMatchObject({ listen: ['127.0.0.1'], port: 5300, zones: ['erg', 'ergo'], nameservers: ['ns1.example.com', 'ns2.example.com'], hostmaster: 'hostmaster.example.com', maxStaleSeconds: 900, rate: 20, slip: 2, signRate: 500, signed: false });
		expect(readSettings({ ...DNS, MEW_NAMES_DNS_SLIP: '0' }).dns.slip).toBe(0);
	});

	it('takes --services over the environment', () => {
		expect(readSettings({ ...DNS, MEW_NAMES_SERVICES: 'api' }, ['--services', 'dns']).services).toEqual(['dns']);
		expect(readSettings({ ...DNS }, ['--services=api']).services).toEqual(['api']);
		expect(() => readSettings(DNS, ['--services', 'web'])).toThrow('Unknown service');
	});

	it('refuses bad values', () => {
		expect(() => readSettings({ ...DNS, MEW_NAMES_NODE_URL: 'ftp://node' })).toThrow('http or https');
		expect(() => readSettings({ ...DNS, MEW_NAMES_NODE_URL: 'https://user:secret@node.example.com' })).toThrow('user name or password');
		expect(() => readSettings({ ...DNS, MEW_NAMES_DNS_PORT: '70000' })).toThrow('MEW_NAMES_DNS_PORT');
		expect(() => readSettings({ ...DNS, MEW_NAMES_DNS_SLIP: '11' })).toThrow('MEW_NAMES_DNS_SLIP');
		expect(() => readSettings({ ...DNS, MEW_NAMES_DNS_SLIP: '1.5' })).toThrow('MEW_NAMES_DNS_SLIP');
		expect(() => readSettings({ ...DNS, MEW_NAMES_POLL: '0' })).toThrow('MEW_NAMES_POLL');
		expect(() => readSettings({ ...DNS, MEW_NAMES_REGISTRY_NFT_ID: 'abc' })).toThrow('64 hex');
		expect(() => readSettings({ ...DNS, MEW_NAMES_REGISTRY_NFT_ID: '5e'.repeat(32) })).toThrow('Registrar V6 contract names');
		expect(() => readSettings({ ...DNS, MEW_NAMES_DNS_NAMESERVERS: 'not a host' })).toThrow('not a host name');
		expect(() => readSettings({ ...DNS, MEW_NAMES_DNS_SIGNED: '1' })).toThrow('MEW_NAMES_DNS_KEY_FILE');
		expect(() => readSettings({ ...DNS, MEW_NAMES_DNS_STANDBY_KEY_FILE: '/keys/next.pem' })).toThrow('MEW_NAMES_DNS_KEY_FILE');
	});

	it('takes only the registry NFT that the registrar contract names', () => {
		// A Coll[Byte] constant of 32 bytes in the registrar's ErgoTree.
		expect(REGISTRAR_TREE).toContain(`0e20${MAINNET_REGISTRY_NFT_ID}`);
		expect(readSettings({ ...DNS, MEW_NAMES_REGISTRY_NFT_ID: MAINNET_REGISTRY_NFT_ID.toUpperCase() }).registryNftId).toBe(MAINNET_REGISTRY_NFT_ID);
	});

	it('accepts the SOA contact as an email address too', () => {
		expect(readSettings({ ...DNS, MEW_NAMES_DNS_HOSTMASTER: 'hostmaster@example.com' }).dns.hostmaster).toBe('hostmaster.example.com');
	});
});
