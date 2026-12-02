# Mew Names server

A self-hostable server for Mew Names, the `.erg` and `.ergo` names on the Ergo blockchain. It runs two read-only services:

- **Nameserver:** an authoritative DNS server for the Handshake top-level domains `erg` and `ergo`. It answers from the web records that each name carries on chain.
- **Resolver API:** HTTP lookups for wallets and apps: name to address, address to names, search and lists. It also serves ENRS, the wallet standard for name services.

Both read everything from the Ergo chain, so every server at the same height gives the same answers. The server holds no wallet keys and cannot change anything on chain. The only secret it can use is an optional DNSSEC signing key.

Run one service or both in one process. When both run, they share one chain sync and one cache.

## What it answers

**DNS** (details in [docs/nameserver.md](docs/nameserver.md)):

- A, AAAA, CNAME, TXT and TLSA records of a name and of hosts below it (`www.alice.erg`, `_dnslink.alice.erg`).
- NS and DS records for a host that the name delegates to other nameservers.
- SOA and NS at the zone apex, and DNSKEY when the zones are signed.
- NXDOMAIN for a name that is not registered, has expired or has an invalid record.
- Emoji names in their ASCII form: `🐱.erg` is `xn--5o8h.erg`.

**HTTP** (details in [docs/resolver-api.md](docs/resolver-api.md)):

| Path | Answer |
| --- | --- |
| `GET /v1/resolve?name=alice.erg` | The address a name resolves to, its controlling wallet and expiry, with a lookup proof |
| `GET /v1/resolve/batch?names=alice.erg,bob.ergo` | Up to 50 names at once |
| `GET /v1/reverse?address=9f…` | The names an address controls or resolves to |
| `GET /v1/search?q=ali&limit=20` | Names that start with a string, and whether the exact name is free |
| `GET /v1/names?offset=0&limit=100` | Every name record, sorted, with its status (active, expired or not valid) |
| `GET /v1/web-records?name=alice.erg` | A name's web records (the DNS data) |
| `GET /v1/health` | Sync status |
| `GET /.well-known/enrs` | ENRS manifest |
| `GET /v1/names/resolve?name=alice.erg` | ENRS lookup |

Only V6 names are served (Registrar V6 and Name Record V3).

## Chain source

The server needs an Ergo node. Pick one of two setups:

- **Your own node with `extraIndex = true` (recommended).** Nothing else is needed. The server reads boxes and transactions from the node's index and checks every box against the node's UTXO set.
- **A node plus an explorer API (v1).** Use this when your node has no index. The server reads boxes and transactions from the explorer and takes the chain height and the spent checks from the node. Tested with `https://api.ergoplatform.com/api/v1`.

There is no default. Set `MEW_NAMES_NODE_URL`, and `MEW_NAMES_EXPLORER_URL` for the second setup.

To turn on the index, add this to the node's config and let it index the chain (this takes a while on first start):

```
ergo {
  node {
    extraIndex = true
  }
}
```

## Quick start with Docker

```bash
git clone https://github.com/AcoSmrkas/mew-names-server.git
cd mew-names-server
cp .env.example .env
```

Edit `.env`: set `MEW_NAMES_NODE_URL`, and for the nameserver `MEW_NAMES_DNS_NAMESERVERS` and `MEW_NAMES_DNS_HOSTMASTER`. A node on the same machine is `http://host.docker.internal:9053`. Then:

```bash
docker compose -f examples/docker-compose.yml up -d --build
```

The container runs as a non-root user with a read-only root file system. It keeps its cache in the `mew-names-state` volume. DNS listens on port 5300 inside the container; the example publishes it as port 53 (UDP and TCP) on the host. The API listens on port 3032, published on 127.0.0.1 only, for a reverse proxy in front.

The first sync reads the registrar's history and takes a minute or two. Check it:

```bash
curl -s http://127.0.0.1:3032/v1/health
```

## Quick start from source

Needs Node.js 22 or newer.

```bash
git clone https://github.com/AcoSmrkas/mew-names-server.git
cd mew-names-server
npm ci --ignore-scripts
npm test
npm run build
```

The build is one file, `dist/mew-names-server.mjs`, with no runtime dependencies. Start it with your settings in the environment:

```bash
MEW_NAMES_NODE_URL=http://127.0.0.1:9053 \
MEW_NAMES_DNS_NAMESERVERS=ns1.example.com \
MEW_NAMES_DNS_HOSTMASTER=hostmaster.example.com \
node dist/mew-names-server.mjs
```

This runs both services: DNS on 127.0.0.1 port 5300, the API on http://127.0.0.1:3032. Run one with `--services dns` or `--services api` (or `MEW_NAMES_SERVICES`). The API alone needs only the chain settings.

If another program on the machine already uses port 5300, set `MEW_NAMES_DNS_PORT` to a free port. Avoid 5353: it is the multicast DNS port, often taken on desktops.

## Settings

All settings come from environment variables. [.env.example](.env.example) lists them.

**Shared**

| Variable | Default | Meaning |
| --- | --- | --- |
| `MEW_NAMES_SERVICES` | `dns,api` | Which services to run: `dns`, `api` or both. `--services` on the command line wins. |
| `MEW_NAMES_NODE_URL` | none (required) | Ergo node REST API, such as `http://127.0.0.1:9053` |
| `MEW_NAMES_EXPLORER_URL` | none | Explorer API v1, such as `https://api.ergoplatform.com/api/v1`. Leave empty when the node has `extraIndex = true`. |
| `MEW_NAMES_STATE_DIR` | `state` | Where the registrar cache is kept, relative to the working directory |
| `MEW_NAMES_POLL` | `10` | Seconds between checks for a new block |
| `MEW_NAMES_REGISTRY_NFT_ID` | mainnet registry NFT | Leave it unset. The registrar contract names this NFT, so the server refuses to start with any other value. |

**Nameserver**

| Variable | Default | Meaning |
| --- | --- | --- |
| `MEW_NAMES_DNS_NAMESERVERS` | none (required) | The NS names of the zones, comma-separated. The first is the SOA primary. |
| `MEW_NAMES_DNS_HOSTMASTER` | none (required) | The SOA contact, such as `hostmaster.example.com` (an `@` is accepted) |
| `MEW_NAMES_DNS_LISTEN` | `127.0.0.1` | Addresses to listen on, comma-separated. `::` takes IPv6 only: list `0.0.0.0,::` for both |
| `MEW_NAMES_DNS_PORT` | `5300` | UDP and TCP port |
| `MEW_NAMES_DNS_ZONES` | `erg,ergo` | Zones to answer |
| `MEW_NAMES_DNS_MAX_STALE` | `900` | Seconds to keep answering after the chain could not be read; then SERVFAIL |
| `MEW_NAMES_DNS_RATE` | `20` | UDP queries a second per client network (/24 or /56), and twice that per IPv6 /48; bursts up to twice that |
| `MEW_NAMES_DNS_SLIP` | `2` | Of the UDP queries over that rate, every this-many-th gets an empty truncated answer, so the client retries over TCP; the rest get none. `0` sends none. |
| `MEW_NAMES_DNS_SIGN_RATE` | `500` | New signatures a second for all clients together, over UDP and as many again over TCP; one client network gets at most a tenth of each. Cached signatures are free. Past that, answers are truncated |
| `MEW_NAMES_DNS_KEY_FILE` | none | DNSSEC signing key (PEM). Without one, answers are unsigned. |
| `MEW_NAMES_DNS_STANDBY_KEY_FILE` | none | A second key, published but not used to sign, for a key change |
| `MEW_NAMES_DNS_SIGNED` | off | `1` refuses to start without a signing key. Set it once a DS is published. |

**Resolver API**

| Variable | Default | Meaning |
| --- | --- | --- |
| `MEW_NAMES_API_HOST` | `127.0.0.1` | Address to listen on |
| `MEW_NAMES_API_PORT` | `3032` | Port |
| `MEW_NAMES_API_MAX_STALE` | `300` | Seconds to keep answering after the chain could not be read; then errors |
| `MEW_NAMES_API_MAX_LAG` | `2` | Blocks the answers may trail the node before lookups fail |

## Using the nameserver

Ask it directly with `dig`:

```bash
dig @127.0.0.1 -p 5300 +norec erg SOA
dig @127.0.0.1 -p 5300 +norec erg NS
dig @127.0.0.1 -p 5300 +norec alice.erg A
dig @127.0.0.1 -p 5300 +norec _dnslink.alice.erg TXT
dig @127.0.0.1 -p 5300 +norec +tcp alice.erg A
dig @127.0.0.1 -p 5300 +norec +dnssec alice.erg A
```

A list of registered names is at `/v1/names` on the API.

### Your own resolver

Point a local resolver at the server to resolve `.erg` and `.ergo` names on your machine or network. For Unbound, see [examples/unbound/mew-names.conf](examples/unbound/mew-names.conf):

```
server:
    do-not-query-localhost: no
    domain-insecure: "erg"
    domain-insecure: "ergo"

stub-zone:
    name: "erg"
    stub-addr: 127.0.0.1@5300

stub-zone:
    name: "ergo"
    stub-addr: 127.0.0.1@5300
```

Then `dig @127.0.0.1 alice.erg A` through Unbound gets the answer from your server.

### Public delegation

`erg` and `ergo` are Handshake top-level domains. Their owner lists the nameservers on Handshake. A server only gets public DNS traffic if the TLD owner lists it there (an NS record, plus a DS record when the zone is signed). Anyone can still run one for their own resolver, as above, or as a mirror. [docs/nameserver.md](docs/nameserver.md#who-gets-public-traffic) has the steps for the TLD owner.

### DNSSEC

Make a key and print the DS records to publish:

```bash
node dist/mew-names-server.mjs dns-key /path/to/dns-signing-key.pem
```

A missing file is created with mode 0600; an existing one is only read. Set `MEW_NAMES_DNS_KEY_FILE` to the file. Queries with the DO bit then get signed answers, and a missing name gets a signed NSEC (compact denial, RFC 9824).

Every nameserver listed for a zone must use the same key. A server with another key gives answers that validating resolvers reject. Copy the key to each server over a secure channel, keep it readable only by the server's user, and keep a backup. [docs/nameserver.md](docs/nameserver.md#changing-the-key) describes a key change.

With Docker, mount the key read-only (see the commented lines in [examples/docker-compose.yml](examples/docker-compose.yml)). The container's user (uid 1000) must be able to read it.

## Using the API

```bash
curl -s 'http://127.0.0.1:3032/v1/resolve?name=alice.erg'
curl -s 'http://127.0.0.1:3032/v1/resolve/batch?names=alice.erg,alice.ergo'
curl -s 'http://127.0.0.1:3032/v1/reverse?address=9f…'
curl -s 'http://127.0.0.1:3032/v1/search?q=ali&limit=10'
curl -s 'http://127.0.0.1:3032/v1/names?offset=0&limit=100'
curl -s 'http://127.0.0.1:3032/v1/web-records?name=alice.erg'
curl -s 'http://127.0.0.1:3032/v1/health'
```

Every endpoint is a plain `GET` with no API key and no custom headers, so browsers need no CORS preflight. Answers allow any origin and are not cached. A name that is not registered or has expired answers 404 with the reason. An answer carries the registrar box and a lookup proof, so a wallet can check it against its own node without trusting the server ([Checking an answer](docs/resolver-api.md#checking-an-answer)).

### ENRS for wallets

Wallets that support ENRS ([Nautilus RFC-0001](https://github.com/nautls/nautilus-wallet/discussions/431)) add a name service by its origin, such as `https://names.example.com`. They read two paths, which must be at the origin's root:

```bash
curl -s 'https://names.example.com/.well-known/enrs'
curl -s 'https://names.example.com/v1/names/resolve?name=alice.erg'
```

ENRS needs HTTPS. Put the API behind a reverse proxy (below).

[docs/wallet-integration.md](docs/wallet-integration.md) describes how a wallet resolves names, through the API or from the chain on its own.

## Behind a reverse proxy

The API speaks plain HTTP on 127.0.0.1. Put a proxy in front for HTTPS and, if you like, rate limits. Serve it at the root of its own host name, so the ENRS paths are where wallets look.

- Caddy (gets certificates by itself): [examples/caddy/Caddyfile](examples/caddy/Caddyfile)
- nginx with rate limits: [examples/nginx/mew-names.conf](examples/nginx/mew-names.conf)

The proxy should keep the server's headers (`Access-Control-Allow-Origin`, `Cache-Control`) as they are. The nginx example also shows how to mount the API under `/api/` while keeping ENRS at the root.

## Running as a service

[examples/systemd/mew-names-server.service](examples/systemd/mew-names-server.service) runs the build as a systemd service with a dynamic user, a state directory and the usual sandboxing. `AmbientCapabilities=CAP_NET_BIND_SERVICE` lets it listen on port 53 without root. Install it like this (as root):

```bash
install -D -m 0644 dist/mew-names-server.mjs /usr/local/lib/mew-names-server/mew-names-server.mjs
install -D -m 0600 .env /etc/mew-names-server/env
install -m 0644 examples/systemd/mew-names-server.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now mew-names-server
journalctl -u mew-names-server -f
```

For port 53, set `MEW_NAMES_DNS_PORT=53` and `MEW_NAMES_DNS_LISTEN` to the public address in `/etc/mew-names-server/env`.

## Operations

- **Caches.** The state directory holds one file, the registrar's directory of issued names (`v6-directory.json`). It is read at start, checked against the chain and rebuilt when it does not match. After that the directory is kept in memory, and each sync adds only the new registrations, each checked against the registrar box it made. If the rebuild does not match either, the chain source is giving answers that disagree: the server keeps syncing from the saved copy where it can, and reads the whole history again only when the registrar changes or after 10 minutes. Deleting it is safe; the next start rebuilds it from the chain. If the directory cannot be written, the server says so at start and keeps the cache in memory. Everything else is kept in memory. DNS keeps up to 20,000 recent answers (8 MB) for names that exist, emptied with every new snapshot of the chain (at least once a minute) and when signatures move to the next hour.
- **Staleness.** The server never answers from old data. If the chain cannot be read for longer than the services' limits, or the answers trail the node by more than 2 blocks, DNS answers SERVFAIL and the API answers 502 (503 on `/v1/health` and the ENRS paths). It never answers "not registered" for a name it could not check. A refresh also fails while the node's box index is more than 30 blocks behind the node.
- **Rate limits.** DNS limits UDP queries per client network, with an empty truncated answer to every 2nd query over the limit. It limits new signatures (one budget for UDP, one for TCP, a tenth of each per client network), and TCP connections and queries per client network and per IPv6 /48 ([docs/nameserver.md](docs/nameserver.md#limits)). The API runs at most 4 batch lookups at a time for all clients together and queues 256 more; past that it answers 503 with `Retry-After`. Set per-client limits in the proxy.
- **Busy hosts.** DNS and the API share one thread. On a busy public host, run them as two processes, one with `--services dns` and one with `--services api`, each with its own state directory. Each syncs the chain on its own.
- **Logs.** The server logs to stdout: its settings at start, sync failures and recoveries, and when DNS starts or stops answering. Errors that clients can cause are logged at most once a minute. It sends no telemetry.
- **IPv4 first.** The server looks up host names IPv4 first and does not try IPv6 and IPv4 in parallel. This suits hosts without IPv6 egress, and works on hosts with it.
- **Requests to the chain source.** About one request to the node every 10 seconds, a few more for each new block, and a full read of every name every 30 minutes (one or two requests per name).

## Using the code in another program

The package exports its building blocks, so another program can add its own routes on the same chain sync:

| Import | Contents |
| --- | --- |
| `mew-names-server/sync` | Chain source adapters, the registrar directory sync and the name index |
| `mew-names-server/api` | The resolver API routes as a plain function |
| `mew-names-server/names` | Name rules: validation, canonical form, DNS form |
| `mew-names-server/web-records` | Encoding and decoding of the web records in R9 |
| `mew-names-server/config` | Mainnet registry NFT id and contract trees |

None of these modules does anything when imported. Add the repository as a dependency pinned to a release's commit, not its tag (a tag can be moved), and install with `--ignore-scripts`. `git ls-remote https://github.com/AcoSmrkas/mew-names-server 'refs/tags/v*^{}'` lists each release's commit. For example, v0.1.2:

```json
"dependencies": {
  "mew-names-server": "github:AcoSmrkas/mew-names-server#e317e4880a36ecd0c84662a0d990ad703753230a"
}
```

The exports are TypeScript sources. Bundle them with esbuild, Vite or a similar tool; Vitest runs them as they are.

```ts
import { createChainSource, createNameSync } from 'mew-names-server/sync';
import { handleRequest } from 'mew-names-server/api';

const sync = createNameSync({
  source: createChainSource({ node: 'http://127.0.0.1:9053' }),
  stateFile: 'state/v6-directory.json'
});
sync.start();

const view = sync.index.view({ maxStaleMs: 300_000, maxLagBlocks: 2 });
const answer = await handleRequest(view, 'GET', '/v1/resolve?name=alice.erg');
// answer: { status, body, headers } or null for a path it does not serve
```

## Development

```bash
npm ci --ignore-scripts
npm test            # unit tests (vitest)
npm run typecheck   # tsc
npm run build       # dist/mew-names-server.mjs
scripts/check-exports.sh   # install as a dependency and import every export
```

CI also builds the Docker image and starts it, checks the nginx and Caddy examples, and runs the systemd unit.

| Path | Contents |
| --- | --- |
| `src/main.ts` | Start command and the `dns-key` tool |
| `src/settings.ts` | Settings from the environment |
| `src/chain/` | Chain sources, registrar directory sync, name index |
| `src/dns/` | DNS zone answers, DNSSEC, CNAME target lookups, UDP/TCP server |
| `src/api/` | Resolver API routes and HTTP server |
| `src/names/` | Name rules and web-record format |
| `contracts/` | ErgoTrees of Registrar V6 and Name Record V3 |
| `docs/` | Nameserver, resolver API and wallet integration |
| `examples/` | Docker Compose, systemd, Caddy, nginx, Unbound |

## Security

See [SECURITY.md](SECURITY.md) to report a problem privately.

## License

MIT. See [LICENSE](LICENSE).
