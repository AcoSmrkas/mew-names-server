/**
 * HTTP server for the resolver API. Plain HTTP: put it behind a proxy that
 * adds HTTPS (ENRS requires it). Every route is a GET, answered from memory.
 */
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { NameView } from '../chain/nameIndex';
import { throttledLog } from '../log';
import { HEAVY_PATHS, handleRequest, requestUrl } from './routes';

export type ApiServerOptions = {
	view: NameView;
	host: string;
	port: number;
	/** Heavy requests (batch, reverse) running at once, for all clients together (default 2). */
	heavyConcurrency?: number;
	/** Heavy requests waiting for a turn; past that they get 503 (default 32). */
	heavyQueue?: number;
	log?: (line: string) => void;
};

/**
 * Runs at most `concurrency` tasks at once and lets at most `queue` wait.
 * `run` returns null when the queue is full. One limiter for all clients:
 * behind a proxy every client has the proxy's address.
 */
export function createLimiter(concurrency: number, queue: number) {
	let active = 0;
	const waiting: (() => void)[] = [];
	return {
		async run<T>(task: () => Promise<T>): Promise<T | null> {
			if (active >= concurrency) {
				if (waiting.length >= queue) return null;
				// A finishing task hands its slot over directly.
				await new Promise<void>((resume) => waiting.push(resume));
			} else {
				active += 1;
			}
			try {
				return await task();
			} finally {
				const next = waiting.shift();
				if (next) next();
				else active -= 1;
			}
		},
		get active() {
			return active;
		},
		get waiting() {
			return waiting.length;
		}
	};
}

function respond(response: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}) {
	response.writeHead(status, {
		'content-type': 'application/json',
		'cache-control': 'no-store',
		'access-control-allow-origin': '*',
		'access-control-allow-methods': 'GET, HEAD, OPTIONS',
		'access-control-allow-headers': 'content-type',
		...headers
	});
	response.end(JSON.stringify(body));
}

export async function startApiServer(options: ApiServerOptions) {
	// Errors here come from client requests: never one log line per request.
	const logError = throttledLog(options.log ?? console.log);
	const heavy = createLimiter(options.heavyConcurrency ?? 2, options.heavyQueue ?? 32);

	async function handle(request: IncomingMessage, response: ServerResponse) {
		if (request.method === 'OPTIONS') return respond(response, 204, {});
		const method = request.method ?? 'GET';
		const rawUrl = request.url ?? '/';
		const isHeavy = HEAVY_PATHS.includes(requestUrl(rawUrl)?.pathname ?? '') && (method === 'GET' || method === 'HEAD');
		const routed = isHeavy ? await heavy.run(() => handleRequest(options.view, method, rawUrl)) : await handleRequest(options.view, method, rawUrl);
		if (routed === null && isHeavy) {
			return respond(response, 503, { error: 'The server is busy. Try again shortly.' }, { 'retry-after': '1' });
		}
		if (routed) return respond(response, routed.status, routed.body, routed.headers);
		return respond(response, 404, { error: 'Unknown endpoint.' });
	}

	const server = createServer((request, response) => {
		handle(request, response).catch((error) => {
			// Nothing a client sends may take the process down.
			logError(`API request failed: ${error instanceof Error ? error.message : String(error)}`);
			if (response.headersSent) response.destroy();
			else respond(response, 500, { error: 'Request failed.' });
		});
	});
	server.keepAliveTimeout = 5_000;
	server.requestTimeout = 30_000;
	await new Promise<void>((resolve, reject) => {
		server.once('error', reject);
		server.listen(options.port, options.host, () => {
			server.off('error', reject);
			resolve();
		});
	});
	server.on('error', (error) => logError(`API server: ${error.message}`));
	return {
		server,
		/** Stops accepting connections and closes idle ones. */
		close() {
			return new Promise<void>((resolve) => {
				server.close(() => resolve());
				server.closeIdleConnections();
			});
		}
	};
}
