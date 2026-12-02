# Wallet integration

How a wallet resolves Mew Names (`alice.erg`, `alice.ergo`) to addresses: through a resolver server, or on-chain on its own.

## Two ways to resolve

Wallets that follow ENRS ([Nautilus RFC-0001](https://github.com/nautls/nautilus-wallet/discussions/431)) need none of this: the user adds a name service by its origin, and the wallet calls the two paths in [resolver-api.md](resolver-api.md#wallet-standard-enrs).

| | Resolver API | On-chain |
| --- | --- | --- |
| How | `GET <server>/v1/resolve?name=alice.erg` | The algorithm below, against your own node or explorer |
| Speed | One request, answered from memory | Several requests (cacheable) |
| Trust | The server, or check its lookup proof (below) | Only the chain and the pinned contract values |

The resolver API applies exactly the rules below, refreshes on every block, and fails with 502 rather than answer from stale data. Its answers carry a lookup proof against the registrar's directory, so a wallet can check an answer against its own node without trusting the server ([Checking an answer](resolver-api.md#checking-an-answer)). The on-chain algorithm stays the reference.

## What the wallet does

1. The user types a name such as `alice.erg` in the recipient field.
2. The wallet resolves it to a P2PK address.
3. The wallet shows the name **and** the resolved address before signing, and sends to the address.

Each name is an NFT held in a name-record contract box. The record says which wallet controls the name (R4), where it resolves (R5) and when it expires (R6). Anyone can create a box at the record contract's address that *claims* any name, so a wallet must never trust a record box on its own. A name is only valid if its NFT was issued by the canonical registrar. The algorithm below enforces that.

## Pinned values

| | Value |
| --- | --- |
| Registry NFT id | `741b10bf6847e4272f11326466273ac974fb1d36473ed86e747836e4893a553e` |
| Registrar ErgoTree | `contracts/ergo-name-registrar-v6.json` → `ergoTree` (SHA-256 of the bytes: `6558ca9b3f56e3f000ba3881217a833ee801bd9499978a886b4bbfbaabd09b3b`) |
| Record ErgoTree | `contracts/ergo-name-record-v3.json` → `ergoTree` (SHA-256: `4765fa94ba09cb2b0da3b3a4e5dea413b68bb9781c6298d0020224c7f938b6a7`) |
| Labels | 1–63 characters: a-z, 0-9, inner hyphens and emoji (U+1F000–U+1FFFF except U+1F100–U+1F16F, U+1F190 and U+1FB00–U+1FBFF) |
| Expired names | released after a 64,800-block (~90 day) grace period, then anyone can register them |

## Recognising a name

- Trim and lowercase the input, and remove emoji variation selectors (U+FE0E, U+FE0F). Keyboards add them to some emoji; the name is the same without them.
- It is a name if it matches `^(?!-)(?:[a-z0-9-]|[\u{1F000}-\u{1F0FF}\u{1F170}-\u{1F18F}\u{1F191}-\u{1FAFF}\u{1FC00}-\u{1FFFF}]){1,63}(?<!-)\.(erg|ergo)$` with the `u` flag (JavaScript), so length counts characters and an emoji is one.
- `.erg` and `.ergo` are separate namespaces: `alice.erg` and `alice.ergo` can belong to different wallets.
- The only non-ASCII characters are emoji from U+1F000 to U+1FFFF, except two ranges of letter and digit look-alikes: U+1F100–U+1F16F and U+1F190 (digits with stops, parenthesized, circled and squared letters, which NFKC maps to letters or digits) and U+1FB00–U+1FBFF (Symbols for Legacy Computing, whose segmented digits look like 0–9). Letters from other scripts, accents, joined emoji (U+200D) and older symbols such as ❤ are refused, so a name cannot imitate another with look-alike letters.
- A name whose label starts with `xn--`, or that has no DNS form of its own, does not resolve: it would share a web address with another name.
- R7 holds the name as UTF-8 bytes, and the registry key is blake2b256 of those bytes.

`src/names/name.ts` implements these rules (`canonicalName`, `validV6Name`, `webName`).

## Resolution algorithm

Paths are shown for a node with `extraIndex = true`, with the explorer API v1 equivalents.

Two rules carry the security of the whole algorithm:

- **Find the registrar by its NFT id, never by its address.** Anyone can create a box at the registrar address. Only the box holding the pinned registry NFT, with the pinned registrar ErgoTree, is the registrar.
- **Trust a record only through the registry tree.** Anyone can create a record box claiming any name. A record counts only if its NFT is the one the canonical registrar's directory holds for that name (step 1) and the box passes step 2. Never list or trust boxes at the record address on their own.

### Step 1: build the directory of issued names

The directory maps each name to the record NFT id that the registrar issued for it.

1. Node `/blockchain/box/unspent/byTokenId/{registryNftId}` (explorer `/boxes/unspent/byTokenId/{registryNftId}`) returns the live registrar box. It must have `ergoTree == registrarErgoTree`.
2. Walk back through registrar history. Starting from that box, repeat:
   - Read the transaction that created the box: node `/blockchain/transaction/byId/{id}`, explorer `/transactions/{id}`. Start with the box's `transactionId`; for later steps use the creating transaction of the previous registrar input (node: the input's `transactionId`; explorer: its `outputTransactionId`).
   - `outputs[0]` must be the registrar box you came from and hold the registry NFT.
   - Find the input holding the registry NFT. If none exists, this is the genesis transaction: stop.
   - Otherwise this transaction is a registration, or a refresh that only recreates the registrar box. It is a registration only if **all** of these hold; otherwise skip it:
     - the registrar's R5 changed: `outputs[0]` R5 differs from R5 of the input holding the registry NFT (a refresh keeps it);
     - `outputs[1].ergoTree == recordErgoTree`;
     - `outputs[1].assets[0].tokenId == inputs[0].boxId` (the record NFT was minted in this transaction).
   - The name is `outputs[1]` R7, decoded as UTF-8.
   - Continue with the input that held the registry NFT.
3. **The newest registration of a name wins.** A released name can be registered again, and the newer NFT replaces the older one. When walking backwards, keep the first entry you meet for each name.
4. Optionally check the result: replay the registrations in chain order into an AVL+ tree (insert for a new name, update for a registered one, 32-byte keys and values) and compare its digest with each registrar box's R5. `src/chain/directory.ts` does this.

**Caching.** Store the directory with the registrar box id you synced to. Next time, walk back only until you reach that box id. If you reach genesis without meeting it (a chain reorganisation), rebuild from scratch.

### Step 2: resolve one name

1. Look the name up in the directory. If it is missing, the name is **not registered**.
2. Read the box holding its NFT (node `/blockchain/box/unspent/byTokenId/{tokenId}`, explorer `/boxes/unspent/byTokenId/{tokenId}`). Check it is unspent in your node's UTXO set (`/utxo/byId/{boxId}`): an index can list a spent box for a while. It must have `ergoTree == recordErgoTree`, hold exactly that one token, and its R7 must decode to the same name.
3. Take the current height from your node (`/info` → `fullHeight`). If `R6 <= height`, the name has **expired** and must not resolve.
   - If `R6 > box.creationHeight + 789840`, the record is **not valid** and must not resolve. Name Record V3 never allows an expiry that far past its box's creation. Only an Ergo storage-rent spend of an abandoned box can create one, and the registrar treats such a name as released.
4. R5 holds the wallet's 33-byte compressed public key (`08cd` + key). The address is the mainnet P2PK address for that key. The contracts only allow P2PK resolutions.

### Errors must stop the payment

Distinguish three outcomes:

- **Resolved:** an address.
- **Not resolvable:** the name is not registered or has expired. Tell the user plainly.
- **Could not check:** a request error, a timeout, or data that breaks a rule above. Show an error and **never fall back** to sending anywhere.

## User experience requirements

- Show the resolved address (at least the first and last characters) next to the name on the review screen.
- Resolve again right before signing. If the address changed since the user saw it, warn and ask again. Names can be transferred or sold at any time.
- Warn when a name expires within 21,600 blocks (~30 days); its wallet may lose it.
- Never put the name itself in a transaction or memo field in place of the address.
- Address book entries holding a name should store the name, not a frozen address, and resolve at send time.

## Reverse lookup (address → names)

The contracts have no "primary name" record.

- **Resolver API:** `GET /v1/reverse?address=…` lists the active names that resolve to the address or that it controls, and suggests a `primaryName`: a name the address both controls and resolves to, so nobody can attach a name to someone else's address. See [resolver-api.md](resolver-api.md#reverse-lookup).
- **On-chain:** for each NFT in the directory, read the box holding it (checked as in step 2), and keep the names whose R4 (controller) or R5 (resolved address) is that key. Do not list every box at the record address: anyone can create boxes there for a few nanoERG each, so that list can be made arbitrarily long.

Show a reverse-looked-up name as a label next to the address, never in place of it.
