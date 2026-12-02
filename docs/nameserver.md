# Nameserver for `.erg` and `.ergo`

The nameserver is an authoritative DNS server for the Handshake TLDs `erg` and `ergo`. It answers from the web records that V6 names carry on chain (Name Record V3, register R9; the format is in `src/names/webRecords.ts`). Anyone can run one and get the same answers. The only secret is the optional DNSSEC signing key.

## What it answers

- `name.erg` and any host below it (`www.name.erg`, `_dnslink.name.erg`) come from the records of the V6 name `name.erg`.
- A, AAAA, CNAME, TXT and TLSA are answered authoritatively. A CNAME answers every type at its host, ANY included.
- An A or AAAA query at a CNAME whose target is outside `erg` and `ergo` also gets the target's addresses after the CNAME, unsigned. Some resolvers ask this server for the target and would otherwise be refused. The server looks the targets up in the background (`src/dns/targets.ts`): each address family on its own, every 30 seconds, and a second after a family's TTL runs out when that comes sooner (at most every 5 seconds). Answers carry the TTL that is left; expired addresses go out only while that family's lookups fail, with a 30-second TTL for at most an hour. Otherwise an expired family gets the CNAME alone until its next lookup. A query never triggers a lookup. Only public addresses are served: loopback, private, link-local, multicast, documentation and other reserved addresses are dropped, and so are IPv6 addresses that carry an IPv4 address inside (IPv4-mapped, NAT64, 6to4 and Teredo).
- A host with NS records is delegated: queries at or below it get a referral to those nameservers. DS at that host is answered here, so an owner can sign their own zone. A nameserver inside the delegated zone (`ns1.name.erg` for a delegated `name.erg`) needs A or AAAA records at its host (`ns1`); they go with each referral as glue, unsigned. Over UDP, a referral whose glue does not fit is truncated, so the resolver asks again over TCP.
- A name that is not registered, has expired, or whose record is not valid answers NXDOMAIN. A name that exists but has no record of the asked type answers NOERROR with no data. Both carry the zone's SOA. When the zones are signed, a query with the DO bit (every validating resolver sends it) gets NOERROR for a missing name too, with an NSEC that proves it is missing (see below).
- Emoji names are asked for in their ASCII form: `🐱.erg` is `xn--5o8h.erg`. A name with no DNS form of its own (an ASCII label starting `xn--`, an emoji that maps to other text, or a form longer than 63 characters) gets no DNS.
- The zone apex answers SOA and NS. The SOA serial is the chain height of the last sync. ANY at a name that exists without a CNAME gets one small record (RFC 8482). Other zones are refused, also before the first sync. Queries for RRSIG answer NOTIMP, for NXNAME FORMERR, and with an EDNS version other than 0 BADVERS.
- With a signing key the zones are signed (see below). Without one, answers are unsigned.

A name only resolves from the box holding the NFT that Registrar V6 issued for it. When a name is sold or transferred, its records are cleared on chain, and the server stops answering them at the next sync.

## How it keeps current

- It uses the same name index as the resolver API (`src/chain/nameIndex.ts`): it finds each record by its name NFT and refreshes on every new block. When both services run in one process, they share one sync.
- It keeps answering from the last good refresh for up to 15 minutes (`MEW_NAMES_DNS_MAX_STALE`), then answers SERVFAIL rather than serve old records. It also answers SERVFAIL while its snapshot is more than 2 blocks behind the node, and a refresh fails while the box index is more than 30 blocks behind the node.

## Limits

- UDP queries per client network (/24 or /56): 20 a second, burst 40 (`MEW_NAMES_DNS_RATE`), and twice that per IPv6 /48. The limits are kept in a fixed array of 65,536 buckets; a keyed hash (SipHash-2-4) with a random key per process picks a network's bucket. Nothing fills up, however many networks send, and nobody can aim at another network's bucket. Networks that share a bucket share its rate. UDP answers are capped at 1,232 bytes; larger answers are truncated so the client retries over TCP.
- UDP queries over the limit: every 2nd gets an empty truncated answer, just the header and the question with TC set and never larger than the query, and the rest get nothing (`MEW_NAMES_DNS_SLIP`, `0` for none). Someone spoofing a resolver's network can make its queries go over the limit, but the resolver still learns to retry over TCP.
- New signatures for all clients together: 500 a second over UDP and 500 a second over TCP (`MEW_NAMES_DNS_SIGN_RATE`). Signatures already in the cache are free. Past the budget, answers are truncated. Over UDP, clients then retry over TCP, which cannot be spoofed and has its own budget, so a UDP flood does not use it up. One client network (/24, or /48 for IPv6) gets at most a tenth of either budget.
- TCP: 8 connections per client network (/24 or /56), 16 per IPv6 /48 and 4,096 in all. When one of those is full, the least recently active idle connection in it is closed to make room; only when none is idle is a new one refused. 5 times the UDP rate per network and 10 times per IPv6 /48; 2 seconds to send the first query, and 2 seconds for each later query to arrive in full once it has begun; 100 queries and 30 seconds per connection, 10 seconds idle, queries up to 4,096 bytes. While an answer waits to be sent, no more queries are read, and the client has 2 seconds to take it. Socket buffers are 4 KiB each way, and a connection is closed past 16 KiB of unanswered queries or 32 KiB of answers the client has not taken.
- Query names with bytes other than letters, digits, `-` and `_`, or longer than 255 bytes, answer FORMERR.
- Errors a client can cause are logged at most once a minute for each kind (CNAME lookups, UDP queries, sockets).

## DNSSEC and DANE

With `MEW_NAMES_DNS_KEY_FILE` set, the server signs `erg` and `ergo` online with one ECDSA P-256 key (algorithm 13):

- queries with the DO bit get RRSIGs; the DNSKEY is served at each zone apex. Queries without DO get the same unsigned answers as before;
- a missing name or type is answered with compact denial (RFC 9824): NOERROR and one signed NSEC at the query name listing the types it has, with NXNAME when the name does not exist;
- at a delegation, the owner's DS records are signed, or a signed NSEC proves there are none (an unsigned child zone);
- a query for type NSEC gets that NSEC as its answer, with its RRSIG when DO is set;
- signatures run from an hour before the current hour for a day, so records of a name that changed hands cannot be replayed for longer than that. Recent signatures are cached; those for missing names are not. Recent answers for names that exist are cached too (up to 20,000), with the query's id and name case put back on each.

Set `MEW_NAMES_DNS_SIGNED=1` once the DS is published: the server then refuses to start without the key, instead of serving unsigned answers that every validating resolver would reject.

A TLSA record at `_443._tcp.<name>` lets a resolver that validates DNSSEC check the site's certificate with DANE. Use usage 3 (the site's own certificate or key): most DANE clients for Handshake check only that one. Usage 2 (a CA of your own) works only with clients that support it. Ordinary browsers do not check DANE.

Make the key and print the DS each TLD owner publishes:

```bash
node dist/mew-names-server.mjs dns-key /path/to/dns-signing-key.pem
```

A missing file is created (mode 0600); an existing one is only read. **Every nameserver listed for a zone must use the same key.** A server with another key signs answers that validating resolvers reject.

### Changing the key

`MEW_NAMES_DNS_STANDBY_KEY_FILE` names a second key that is published in the DNSKEY set but does not sign. Do each step on every nameserver, and for both TLDs:

1. Make the new key. Restart the servers with the old key as `MEW_NAMES_DNS_KEY_FILE` and the new one as `MEW_NAMES_DNS_STANDBY_KEY_FILE`. On Handshake, publish NS plus the old and the new DS (an update replaces all records).
2. Wait until the update is mined, then for the longer of one hour (the DNSKEY TTL) and the DS TTL that `dig erg DS` shows through a Handshake resolver. Caches then hold both keys and both DS.
3. Swap the two files: the new key signs, the old one is standby. Check that `dig +dnssec` through a validating resolver still shows the `ad` flag.
4. Wait one hour (the longest TTL served), so nothing signed by the old key is left in caches. Then remove the standby key, and publish NS plus the new DS only. Check again.

Skipping a wait, or switching keys before the new one has been published for a while, makes validating resolvers answer SERVFAIL until their caches expire.

## Who gets public traffic

The Handshake TLDs `erg` and `ergo` list their own nameservers. A server only gets public traffic if the TLD owner lists it there (an NS record on the TLD, plus a DS when the zone is signed). Anyone can still run one for their own resolver (see the README's stub zone example), or as a mirror.

For the TLD owner, adding a nameserver:

1. Give the server a host name with an A record, and list the same name in `MEW_NAMES_DNS_NAMESERVERS` on every server.
2. On Handshake, set the NS records on `erg` (and `ergo`), plus the DS record printed by the key tool when the zone is signed, and sign the update. An update replaces all of the TLD's records.
3. Check with a Handshake-aware resolver (hnsd, Fingertip or HNS DNS-over-HTTPS): `dig alice.erg A`.

Each nameserver runs this server against its own chain source.
