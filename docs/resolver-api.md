# Resolver API

An HTTP API for wallets, explorers and apps that resolve Mew Names (`alice.erg`, `alice.ergo`). Every server answers from the chain, so two servers at the same height give the same answers.

- Every endpoint is a plain `GET` (or `HEAD`) and returns JSON. No API key and no custom request headers, so browsers send no CORS preflight. Responses carry `Access-Control-Allow-Origin: *` and `Cache-Control: no-store` (the ENRS manifest may be cached for 5 minutes).
- The server keeps every name in memory and re-reads the chain on each new block, so lookups take about a millisecond plus network time.
- A server is something you trust. A wallet that must not trust one can check every V6 answer against the chain (see [Checking an answer](#checking-an-answer)), or resolve on-chain itself with the algorithm in [wallet-integration.md](wallet-integration.md).

Paths below are as the server sees them. A proxy may mount them under a prefix, such as `https://example.com/api/v1/resolve`.

## Wallet standard (ENRS)

Wallets that support ENRS ([Nautilus RFC-0001](https://github.com/nautls/nautilus-wallet/discussions/431)) add a name service by its origin, for example `https://names.example.com`, and take its answers as given. These two paths belong at the origin's root, not under a prefix.

`GET /.well-known/enrs`

```json
{
  "versions": [1],
  "network": "mainnet",
  "name": "Mew Names",
  "capabilities": { "resolution": { "suffixes": [".erg", ".ergo"] } }
}
```

`GET /v1/names/resolve?name=alice.erg`

```json
{ "name": "alice.erg", "address": "9f…" }
```

`name` is the canonical form: lowercase, trimmed, without emoji variation selectors (`ALICE.ERG` comes back as `alice.erg`). Wallets show it next to the address. The manifest may be cached for 5 minutes; resolve answers and errors carry `Cache-Control: no-store`. Errors are `{ "error": { "code": "…", "message": "…" } }`:

| HTTP | `code` | When |
| --- | --- | --- |
| 400 | `invalid_name` | Not a `.erg` or `.ergo` name, a name with no web address (such as an `xn--` form), or no `name` |
| 404 | `not_registered` | The registrar never issued this name |
| 409 | `unresolvable` | Issued, but its record cannot be used (`invalid` below) |
| 405 | `method_not_allowed` | Not `GET` or `HEAD` |
| 410 | `expired` | The record's expiry height has passed |
| 500 | `internal_error` | Unexpected server error |
| 503 | `unavailable` | The index could not read the chain recently enough, or is behind it. Never an address, `not_registered` or `expired` then |

## Registry

| `registry` | Registry NFT id | Record contract |
| --- | --- | --- |
| `v6` | `741b10bf6847e4272f11326466273ac974fb1d36473ed86e747836e4893a553e` | Name Record V3 (`contracts/ergo-name-record-v3.json`) |

## Freshness and errors

Every answer comes from a snapshot of the chain. The snapshot is refreshed when a new block arrives (the server checks every 10 seconds by default) and at least once a minute. The chain height comes from the node.

The index starts from the registrar's directory and reads the box holding each issued name NFT by token id. After that it follows the transactions of each new block, and every 30 minutes, or after a reorganisation or a gap of more than 10 blocks, it reads every NFT again. It never lists the record contract's address, where anyone can create boxes, so junk boxes there cost the server nothing. A box index can still list a box after it was spent, so each box it lists is checked against the node's UTXO set (confirmed blocks); when the index lists only spent boxes for a name, or none while the node still holds the box last seen with its NFT, the read fails and lookups fail until the index catches up. The registrar box is checked the same way. The directory goes back to an older registrar box only after a reorganisation: with a node, when the node holds it; without one, only when it has the same registrations and is not in the history of the box already synced. A block replaced at the same height counts as a reorganisation.

- `height` in an answer is the block height the snapshot was read at. Expiry is checked against the newest height the server has seen, which is never lower.
- The server does not answer from a snapshot older than 5 minutes (`MEW_NAMES_API_MAX_STALE`) or more than 2 blocks behind the node (`MEW_NAMES_API_MAX_LAG`), and a refresh fails while the box index is more than 30 blocks behind the node. Lookups then fail with **502** (503 on `/v1/health` and the ENRS paths).

| Status | Meaning | What a wallet does |
| --- | --- | --- |
| 200 | Answer | Use it |
| 400 | The request is malformed (bad name, bad address, too many names, a `limit` or `offset` that is not a plain number) | Fix the input |
| 404 | The name does not resolve; `status` says why | Tell the user; send nothing |
| 502 | The server could not read the chain recently enough | Show an error; **never** treat it as "not registered" and never fall back to another address |
| 503 | Busy (batch lookups only) | Try again after `Retry-After` seconds |

Error bodies are `{ "error": "…" }`; a 404 from a name lookup adds `name` and `status`:

| `status` | Meaning |
| --- | --- |
| `invalid_name` | Not a name (400) |
| `not_registered` | The registrar never issued this name |
| `expired` | The record's expiry height has passed |
| `invalid` | Issued, but its record is missing, unreadable or not valid (for example a record with an impossible expiry) |

Every `not_registered`, `expired` and `invalid` 404 also carries `registry: "v6"`, `registrarBoxId` and `proof`, as on an [answer](#resolve-a-name). For `not_registered` the proof shows the name is absent from the registrar's tree. For `expired` and `invalid` it gives the name's `tokenId`, and the answer adds `tokenId` and `recordBoxId`, the unspent box holding the NFT (left out when no unspent box holds it). A wallet can then work out the status itself (see [Checking an answer](#checking-an-answer)):

```json
{
  "error": "This name has expired.",
  "name": "lapsed.erg",
  "status": "expired",
  "registry": "v6",
  "registrarBoxId": "…",
  "proof": "…",
  "tokenId": "…",
  "recordBoxId": "…"
}
```

## Endpoints

### Resolve a name

`GET /v1/resolve?name=alice.erg`

The name is trimmed and lowercased, and emoji variation selectors are dropped.

```json
{
  "name": "alice.erg",
  "address": "9f…",
  "controller": "9f…",
  "expiryHeight": 2191710,
  "tokenId": "…",
  "recordBoxId": "…",
  "registry": "v6",
  "registryNftId": "741b10bf6847e4272f11326466273ac974fb1d36473ed86e747836e4893a553e",
  "registrarBoxId": "…",
  "proof": "…",
  "height": 1929210
}
```

- `address`: where payments go (record R5).
- `controller`: who controls the name (record R4).
- `tokenId`: the name NFT the registrar issued; `recordBoxId`: the unspent box holding it.
- `registrarBoxId`: the registrar box (holding the registry NFT) the proof is built against: the newest one the server has read, at most a block or two old.
- `proof`: hex of an AVL lookup proof (`BatchAVLProver`, 32-byte keys and values) for the key `blake2b256(UTF-8 name)` against the tree in that box's R5. See [Checking an answer](#checking-an-answer).

### Resolve many names

`GET /v1/resolve/batch?names=alice.erg,alice.ergo,nobody.erg`

At most 50 distinct names per request. Malformed names come back as results, not as a request error.

```json
{
  "height": 1929210,
  "results": [
    { "name": "alice.erg", "found": true, "address": "9f…", "controller": "9f…", "expiryHeight": 2191710, "tokenId": "…", "recordBoxId": "…", "registry": "v6", "registryNftId": "741b…", "registrarBoxId": "…", "proof": "…", "height": 1929210 },
    { "name": "alice.ergo", "found": true, "…": "…" },
    { "name": "nobody.erg", "found": false, "status": "not_registered", "error": "This name is not registered.", "registry": "v6", "registrarBoxId": "…", "proof": "…" }
  ]
}
```

### Reverse lookup

`GET /v1/reverse?address=9f…`

Active names that resolve to the address or that the address controls, sorted by name (at most 500; `truncated` says if there were more). `address` is a mainnet address (base58, at most 120 characters); anything else is a 400.

```json
{
  "address": "9f…",
  "height": 1929210,
  "primaryName": "alice.erg",
  "names": [
    { "name": "alice.erg", "resolvesHere": true, "controlledHere": true, "expiryHeight": 2191710, "tokenId": "…", "recordBoxId": "…", "registry": "v6" }
  ],
  "truncated": false
}
```

**Primary name.** The contracts have no primary-name record. `primaryName` is the API's choice: among names the address both controls and resolves to, the shortest, then the first alphabetically; `null` when there is none. Anyone can point a name they control at any address, so names with `controlledHere: false` are never chosen. Show the primary name as a label next to the address, never instead of it.

### Search

`GET /v1/search?q=ali&limit=20`

- `q`: the start of a name (`a-z`, `0-9`, emoji, `-`, `.`), up to 70 characters.
- `limit`: 1 to 100, default 20, in digits.

```json
{
  "query": "ali",
  "height": 1929210,
  "registry": "v6",
  "availability": [
    { "name": "ali.erg", "available": true },
    { "name": "ali.ergo", "available": true }
  ],
  "matches": [
    { "name": "alice.erg", "registry": "v6", "status": "active", "expiryHeight": 2191710, "address": "9f…" }
  ],
  "truncated": false
}
```

- `matches`: registered names starting with `q`, in alphabetical order, with `status` `active`, `expired`, `invalid` or `invalid_name`. `address` is present for active names only.
- `availability`: for `q` without a dot, `q.erg` and `q.ergo`; for a full name, that name. A registered name becomes available again once its record has expired and the 64,800-block grace period has passed (`released: true`); until then `releaseHeight` says from which block. A name with no DNS form of its own (see [the nameserver](nameserver.md#what-it-answers)) is not offered. Availability is a hint: the contract checks the registration itself.

### List names

`GET /v1/names?offset=0&limit=100[&controller=9f…]`

Every readable name record, sorted by name: active, expired and not valid ones. `limit` is 1 to 500 (default 100) and `offset` from 0, in digits. `controller` keeps the names one address controls.

```json
{
  "height": 1929210,
  "total": 1,
  "offset": 0,
  "names": [
    {
      "name": "alice.erg",
      "registry": "v6",
      "status": "active",
      "address": "9f…",
      "controller": "9f…",
      "expiryHeight": 2191710,
      "creationHeight": 1929000,
      "tokenId": "…",
      "recordBoxId": "…",
      "listingPrice": "0",
      "listingFee": "0",
      "webRecords": []
    }
  ]
}
```

- `status`: `active`, `expired` or `invalid` (as in the table above).
- `listingPrice` / `listingFee`: the sale listing in nanoERG and fee units, as decimal strings; `"0"` when not listed.
- All pages of one read must have the same `height`. If it changes, the index moved to a new block: start again from offset 0.
- To build a transaction, read the record box itself (for example the node's `/utxo/byId/{recordBoxId}`); a 404 there means the name changed since it was listed.

### Web records

`GET /v1/web-records?name=alice.erg`

The DNS data a name carries (Name Record V3, R9), decoded as in `src/names/webRecords.ts`. The nameserver answers from the same records.

```json
{
  "name": "alice.erg",
  "registry": "v6",
  "recordBoxId": "…",
  "height": 1929210,
  "records": [
    { "host": "", "type": "A", "value": "192.0.2.7" },
    { "host": "www", "type": "CNAME", "value": "example.netlify.app" }
  ]
}
```

Returns 404 as `/v1/resolve` does when the name does not resolve.

### Health

`GET /v1/health`

200 with `status: "ok"` while lookups are being answered, otherwise 503 with `status` `starting` or `stale`.

```json
{
  "status": "ok",
  "height": 1929210,
  "tipHeight": 1929210,
  "ageSeconds": 4,
  "names": 85,
  "registries": { "v6": { "registryNftId": "741b…", "registrarBoxId": "…", "names": 85 } }
}
```

## Checking an answer

A wallet that reads the chain itself can confirm an answer in two requests to its own node or explorer:

1. Read the box holding `tokenId` (node: `/blockchain/box/unspent/byTokenId/{tokenId}`; explorer: `/boxes/unspent/byTokenId/{tokenId}`): it must be `recordBoxId`, its `ergoTree` must be Name Record V3 (SHA-256 `4765fa94ba09cb2b0da3b3a4e5dea413b68bb9781c6298d0020224c7f938b6a7`), it must hold exactly that one token, and R7 must decode to the name.
2. R5 must be the P2PK key of `address`, and R6 must be above the current height.

This confirms the record but not that the registrar issued `tokenId` for the name. Check that with the answer's lookup proof:

3. Read `registrarBoxId` from your node or explorer. It must be unspent and confirmed, its ErgoTree must be Registrar V6 (SHA-256 `6558ca9b3f56e3f000ba3881217a833ee801bd9499978a886b4bbfbaabd09b3b`), it must hold exactly one registry NFT (`741b10bf6847e4272f11326466273ac974fb1d36473ed86e747836e4893a553e`), and R5 must be `64` + a 33-byte digest + `03200120`.
4. Verify `proof` as a lookup of `blake2b256(UTF-8 name)` against that digest (for example `verifyAvlLookup(digest, proof, { keyLength: 32, valueLengthOpt: 32 }, key)` from `@ergots/avltree`). The value must be `tokenId`.

A 404 is checked the same way, so a server cannot hide a name:

- `not_registered`: steps 3 and 4 with no value (`{ value: null }`): the registrar never issued the name.
- `expired` or `invalid`: steps 3 and 4 give `tokenId`. Then read `recordBoxId` (step 1) to see why it does not resolve: an expiry (R6) at or below the current height, a box that is not a well-formed record, or an expiry further ahead than a record can have. Without `recordBoxId`, no unspent box holds the NFT, which a wallet cannot confirm from this answer alone.

If the registrar box was spent in between (it moves on whenever a name is issued), resolve the name again.
