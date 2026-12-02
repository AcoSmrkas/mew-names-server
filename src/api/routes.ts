/**
 * The resolver API's routes, as plain functions of (view, method, URL), so
 * they can be tested without a server and mounted in another one.
 * docs/resolver-api.md describes every endpoint.
 */
import { IndexUnavailable, validMainnetAddress, type NameView } from '../chain/nameIndex';

export type RouteAnswer = { status: number; body: unknown; headers?: Record<string, string> };

/**
 * ENRS, the wallet standard for name services (Nautilus RFC-0001,
 * github.com/nautls/nautilus-wallet/discussions/431). A wallet that supports it
 * reads the manifest at the site's origin, sends .erg and .ergo names to
 * /v1/names/resolve and uses the answer as given, so these two routes keep to
 * the standard's shapes and error codes.
 */
export const ENRS_PATHS = Object.freeze(['/.well-known/enrs', '/v1/names/resolve']);
export const ENRS_MANIFEST = Object.freeze({
	versions: Object.freeze([1]),
	network: 'mainnet',
	name: 'Mew Names',
	capabilities: Object.freeze({ resolution: Object.freeze({ suffixes: Object.freeze(['.erg', '.ergo']) }) })
});
const ENRS_HTTP_STATUS: Record<string, number> = { invalid_name: 400, not_registered: 404, expired: 410 };
// 'invalid': the name was issued but its record cannot be used (duplicate or damaged). Never not_registered.
const ENRS_UNRESOLVABLE = { status: 409, code: 'unresolvable', message: 'This name is registered but its record cannot be used.' };
const NO_STORE = { 'cache-control': 'no-store' };

function enrs(view: NameView, method: string, url: URL): RouteAnswer {
	const fail = (status: number, code: string, message: string, headers: Record<string, string> = {}): RouteAnswer => ({ status, body: { error: { code, message } }, headers: { ...NO_STORE, ...headers } });
	if (method !== 'GET' && method !== 'HEAD') return fail(405, 'method_not_allowed', 'Use GET.', { allow: 'GET, HEAD' });
	if (url.pathname === '/.well-known/enrs') return { status: 200, body: ENRS_MANIFEST, headers: { 'cache-control': 'public, max-age=300' } };
	const requested = url.searchParams.get('name');
	if (!requested) return fail(400, 'invalid_name', 'Pass a name such as alice.erg.');
	let result;
	try {
		result = view.resolve(requested, { proof: false });
	} catch (error) {
		// Never an answer (or "not registered") from an index that may be behind the chain.
		if (error instanceof IndexUnavailable) return fail(503, 'unavailable', error.message);
		return fail(500, 'internal_error', 'Resolver error.');
	}
	// The name goes back in its canonical form (lowercase, no variation selectors); wallets show it next to the address.
	if (result.found && validMainnetAddress(String(result.address))) return { status: 200, body: { name: result.name, address: result.address }, headers: NO_STORE };
	if (!result.found && ENRS_HTTP_STATUS[result.status]) return fail(ENRS_HTTP_STATUS[result.status], result.status, result.error);
	// Issued, but the record (or the address it holds) cannot be used.
	return fail(ENRS_UNRESOLVABLE.status, ENRS_UNRESOLVABLE.code, ENRS_UNRESOLVABLE.message);
}

function answer(result: ReturnType<NameView['resolve']> | ReturnType<NameView['webRecords']>): RouteAnswer {
	if (result.found) {
		const { found, ...rest } = result;
		return { status: 200, body: rest };
	}
	const { error, name, status, registry, registrarBoxId, proof, tokenId, recordBoxId } = result as unknown as Record<string, string | undefined>;
	const present = Object.entries({ registry, registrarBoxId, proof, tokenId, recordBoxId }).filter(([, value]) => value);
	return { status: status === 'invalid_name' ? 400 : 404, body: { error, name, status, ...Object.fromEntries(present) } };
}

/** Paths whose work grows with the request (many names, each with a proof): servers bound how many run at once. */
export const HEAVY_PATHS = Object.freeze(['/v1/resolve/batch']);

/**
 * The request target as a URL, or null unless it is a plain path ("/v1/...",
 * as proxies send it). Servers route and limit by the same parse.
 */
export function requestUrl(rawUrl: string): URL | null {
	const path = rawUrl.split('?', 1)[0];
	if (!path.startsWith('/') || path.startsWith('//') || path.includes('\\')) return null;
	try {
		return new URL(rawUrl, 'http://localhost');
	} catch {
		return null;
	}
}

/**
 * Routes the resolver API (paths as the service sees them; a proxy may mount
 * it under a prefix such as /api). Returns null for a path it does not serve.
 * The ENRS paths belong at the site's root.
 */
export async function handleRequest(view: NameView, method: string, rawUrl: string): Promise<RouteAnswer | null> {
	const url = requestUrl(rawUrl);
	if (!url) return { status: 400, body: { error: 'Bad request.' } };
	if (ENRS_PATHS.includes(url.pathname)) return enrs(view, method, url);
	const routes: Record<string, () => RouteAnswer | Promise<RouteAnswer>> = {
		'/v1/health': () => {
			const health = view.health();
			return { status: health.status === 'ok' ? 200 : 503, body: health };
		},
		'/v1/resolve': () => answer(view.resolve(url.searchParams.get('name'))),
		'/v1/resolve/batch': async () => ({ status: 200, body: await view.resolveMany(String(url.searchParams.get('names') ?? '').split(',')) }),
		'/v1/reverse': () => ({ status: 200, body: view.reverse(url.searchParams.get('address')) }),
		'/v1/search': () => ({ status: 200, body: view.search(url.searchParams.get('q'), url.searchParams.get('limit')) }),
		'/v1/web-records': () => answer(view.webRecords(url.searchParams.get('name'))),
		'/v1/names': () => ({ status: 200, body: view.list(url.searchParams.get('offset'), url.searchParams.get('limit'), url.searchParams.get('controller')) })
	};
	const route = Object.hasOwn(routes, url.pathname) ? routes[url.pathname] : undefined;
	if (!route) return null;
	if (method !== 'GET' && method !== 'HEAD') return { status: 405, body: { error: 'Use GET.' } };
	try {
		return await route();
	} catch (error) {
		if ((error as { badRequest?: boolean })?.badRequest) return { status: 400, body: { error: (error as Error).message } };
		if (error instanceof IndexUnavailable) return { status: 502, body: { error: error.message } };
		return { status: 500, body: { error: 'Resolver error.' } };
	}
}
