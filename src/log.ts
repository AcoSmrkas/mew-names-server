/**
 * A log for errors that clients can trigger: the first one is written, then at
 * most one line per interval, with the number left out in between. No timers.
 */
export function throttledLog(log: (line: string) => void, intervalMs = 60_000, now: () => number = Date.now) {
	let lastAt = -Infinity;
	let skipped = 0;
	return (line: string) => {
		const at = now();
		if (at - lastAt < intervalMs) {
			skipped += 1;
			return;
		}
		lastAt = at;
		log(skipped ? `${line} (${skipped} more since the last line)` : line);
		skipped = 0;
	};
}

/**
 * One throttledLog per kind of error, so a flood of one kind never hides
 * another. Kinds are names fixed in the code, never anything a client sent.
 */
export function throttledLogs(log: (line: string) => void, intervalMs = 60_000, now: () => number = Date.now) {
	const kinds = new Map<string, (line: string) => void>();
	return (kind: string, line: string) => {
		let write = kinds.get(kind);
		if (!write) kinds.set(kind, (write = throttledLog(log, intervalMs, now)));
		write(line);
	};
}
