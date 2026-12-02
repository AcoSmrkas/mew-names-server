# Security

## Reporting a problem

Please report security problems privately, not in a public issue. Use GitHub's private vulnerability reporting on this repository (Security → Report a vulnerability). Include what you found, how to reproduce it, and the version or commit.

We will confirm receipt, keep you informed, and credit you in the fix if you wish.

## What the server holds

- No wallet keys. The server only reads the chain and cannot sign or send transactions.
- The only secret is the optional DNSSEC signing key (`MEW_NAMES_DNS_KEY_FILE`). Keep it readable only by the server's user. Anyone with the key can sign answers for the zones it serves.
- The state directory holds a cache built from public chain data. It holds nothing secret.

## Scope

In scope: the DNS server (query parsing, answers, DNSSEC, rate limits), the resolver API, the chain sync and its checks, and the examples in this repository.

Out of scope: the Ergo node or explorer you point the server at, and the Handshake records of the `erg` and `ergo` TLDs.
