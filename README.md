# curvefall

[![Launch video](assets/launch.png)](assets/launch.mp4)

**On 15 March 2027 Chrome stops trusting certificate authorities whose keys are ECDSA P-256.
Google announced it on 3 December and gave no numbers. I scanned the Tranco top 100,000 the way
Chrome connects and built every certificate path Chrome could build. Today 29.6% of the
reachable sites with a valid certificate (24,377 of 82,402) can only reach a trusted root
through a P-256 CA key, and on the cutoff date they get a full-page warning. It is almost one
certificate: 96.0% of them hang off a single intermediate, Google Trust
Services WE1, and 90.2% are served from Cloudflare's network.
63% of the affected sites already hold a non-P-256 certificate (RSA or P-384) they
could serve instead, but Chrome asks for ECDSA first, so the P-256 chain is the one it gets.**

[![The census: headline number, per-rank shares and the CAs on the cliff](assets/headline.png)](https://thewingthewong.github.io/curvefall/)

**[Look up any top-100k site](https://thewingthewong.github.io/curvefall/)** ·
[every affected site (CSV)](site/data/affected.csv) · [per-CA table](site/data/cas.json) ·
[summary.json](site/data/summary.json)

curvefall is two things. It is a census: one Chrome-shaped TLS handshake per site, raw chains
stored, and an offline rule engine that decides which sites the new rule breaks and why. It is
also a checker, `curvefall check host`, which gives the same verdict for any endpoint you can
reach, including internal ones, and exits non-zero when it is affected. That makes it usable in
CI or monitoring.

```console
$ uv run curvefall check github.com discord.com wikipedia.org
github.com:443                   AFFECTED
  path Chrome builds: github.com [p256] <- Sectigo Public Server Authentication CA DV E36 [p256] <- Sectigo Public Server Authentication Root E46 [p384]
  P-256 CA key:       Sectigo Public Server Authentication CA DV E36 (Sectigo Limited), SPKI sha256 6526a0bc3ce396d2...
  the only path Chrome can build contains a P-256 CA key; from 2027-03-15 Chrome shows a full-page warning.
  this server also holds a chain without P-256 CAs: github.com [rsa4096] <- Sectigo Public Server Authentication CA DV R36 [rsa3072] <- Sectigo Public Server Authentication Root R46 [rsa4096]
  fix: stop serving the ECDSA certificate (Chrome prefers it), or reissue it from a non-P-256 intermediate.
discord.com:443                  AFFECTED
  path Chrome builds: discord.com [p256] <- WE1 [p256] <- GTS Root R4 [p384]
  P-256 CA key:       WE1 (Google Trust Services), SPKI sha256 908769e8d34477cc...
  all 2 paths Chrome can build contain a P-256 CA key; from 2027-03-15 Chrome shows a full-page warning.
  this server also holds a chain without P-256 CAs: discord.com [rsa2048] <- WR1 [rsa2048] <- GTS Root R1 [rsa4096]
  fix: stop serving the ECDSA certificate (Chrome prefers it), or reissue it from a non-P-256 intermediate.
wikipedia.org:443                SAFE
  path Chrome builds: *.wikipedia.org [p256] <- YE2 [p384] <- Root YE [p384] <- ISRG Root X2 [p384]
```

## What it found

| Outcome | Sites | Share |
|---|---:|---:|
| Tranco top domains scanned | 100,000 | |
| No TLS on 443 from here (dns 11,207, timeout 2,435, refused 654, tls 560, reset 320, unreachable 123, other 2) | 15,301 | 15.3% |
| Already untrusted today (name mismatch 1,590, leaf expired 619, no path 88) | 2,297 | 2.3% |
| **Valid chain to the Chrome Root Store today** (the denominator) | **82,402** | |
| **Every path runs through a P-256 CA key (affected)** | **24,377** | **29.6%** |
| ... of which served from Cloudflare IPs | 21,994 | 90.2% of affected |
| ... of which the server also holds a non-P-256 chain | 15,458 | 63.4% of affected |
| Lower bound (no alternative even among CCADB intermediates) | 24,377 | 29.6% |
| Upper bound (at least one path through P-256) | 24,377 | 29.6% |

| Tranco rank | Valid | Affected | Share |
|---|---:|---:|---:|
| Top 1,000 | 747 | 149 | 19.9% |
| 1,001 to 10,000 | 7,307 | 1,887 | 25.8% |
| 10,001 to 100,000 | 74,348 | 22,341 | 30.0% |

| P-256 CA key (nearest the leaf) | Organization | Affected sites | Share of affected | Server has a non-P-256 chain |
|---|---|---:|---:|---:|
| WE1 | Google Trust Services | 23,412 | 96.0% | 14,966 |
| WE2 | Google Trust Services | 358 | 1.5% | 330 |
| ZeroSSL ECC DV SSL CA 2 | ZeroSSL GmbH | 187 | 0.8% | 19 |
| Cloudflare TLS Issuing ECC CA 3 | SSL Corporation | 91 | 0.4% | 89 |
| Sectigo Public Server Authentication CA DV E36 | Sectigo Limited | 75 | 0.3% | 5 |
| Sectigo Public Server Authentication CA OV E36 | Sectigo Limited | 74 | 0.3% | 12 |
| Amazon ECDSA 256 M04 | Amazon | 50 | 0.2% | 3 |
| Amazon ECDSA 256 M01 | Amazon | 41 | 0.2% | 3 |
| 25 more CA keys | | 89 | 0.4% | 31 |

Key exchange: 65.8% of valid handshakes negotiated the hybrid X25519MLKEM768 when it was offered first; the other 34.2% used classical ECDH only.

What the numbers say:

- **It is mostly one intermediate.** WE1 is the Google Trust Services ECDSA intermediate, and in
  this census it is what Cloudflare's edge serves to Chrome: 23,412 affected sites hang off
  it, most of them on Cloudflare IPs. If the sites that get certificates from WE1 were moved to a
  non-P-256 issuer (GTS also runs RSA intermediates WR1 to WR4), 96.0% of the
  problem would go away without any site operator doing anything.
- **No path trick saves anyone.** On every affected site the P-256 key belongs to the CA that
  signed the leaf itself, so every possible path starts with it. Sending a different
  intermediate, AIA, cross-signs: none of it can help, only a certificate from another issuing key
  can. That is also why the lower bound, the Chrome model and the upper bound come out identical
  here. The bounds exist for P-256 keys higher up a chain, and this census found no such site.
- **The long tail is worse than the head.** 19.9% of the top 1,000 are affected, against 30.0% of
  ranks 10,001 to 100,000. My guess is that big sites more often choose their own CA, while small ones take the CDN
  default.
- **Most of them already have a way out, and Chrome will not take it.** 63.4% of affected
  servers also hold an RSA chain. Chrome lists `ecdsa_secp256r1_sha256` first, so they serve it the
  ECDSA one. An interstitial is shown, not a fallback.

## Quickstart

Needs Python 3.15 (its `ssl` module can set the signature-algorithm list and read the negotiated
group) and [uv](https://docs.astral.sh/uv/). One dependency: `cryptography`.

```sh
git clone https://github.com/TheWingTheWong/curvefall && cd curvefall
uv sync
uv run pytest -q                                 # 117 tests, ~10 s, no network
uv run curvefall check github.com example.com    # live verdicts, exit 2 if affected
```

Reproduce the census (about 75 minutes on a home connection, ~1 GB of raw data in `data/`):

```sh
sh scripts/fetch_data.sh                         # Tranco list, CCADB intermediates
uv run curvefall scan --top 100000               # raw handshakes -> data/scan/*.jsonl
uv run curvefall aia                             # fetch AIA issuers once, cached
uv run curvefall report                          # offline verdicts -> site/data/
uv run python experiments/validate.py            # independent cross-check
```

`report` never touches the network, so the rule engine can change and be re-run on the same raw
data. Pin the list with `TRANCO_ID=Q2Z24` to get the exact list used here.

## How it decides

The rule, in Google's words: "As of March 15, 2027, Chrome intends to stop trusting Certification
Authority (CA) keys using ECDSA P-256", and sites "whose certificates chain to a P-256 CA will need a
new certificate". No issuance-date cut-off is mentioned, so existing certificates are in scope, and
roots and intermediates are both CA keys. The leaf's own key does not matter.

Chrome does not validate "the chain the server sent". It builds paths. Starting at the leaf, it
tries every certificate it has whose subject matches the issuer and whose key verifies the
signature. It fetches missing issuers from the AIA URL, backtracks on failure, and stops at a key
in the Chrome Root Store. So the question is about the set of paths:

- **affected** (the headline): every valid path that can be built from the served certificates
  plus AIA-fetched issuers to the Chrome Root Store contains a CA certificate with a P-256 key.
- **upper bound**: at least one such path contains one.
- **lower bound**: every path contains one even when the builder may also use all
  2,471 intermediates disclosed to CCADB, i.e. no alternative exists anywhere in the WebPKI.

These three nest by construction (lower ⊆ affected ⊆ upper), and a randomized test checks that.

Details that change the answer:

- **Keys, not certificates.** Everything is keyed by the SubjectPublicKeyInfo hash. One P-256 key
  can appear in several certificates (an intermediate and its cross-signed twin), and a
  cross-signed copy of a trusted root ends the path, because Chrome trusts the key.
- **Curve by OID, not "ECDSA".** GTS Root R4 is P-384, but WE1 and WE2 under it are P-256, so
  Cloudflare and Google front ends are affected whatever their leaf key is. Sectigo's E36 sits under
  a P-384 root and is P-256. Amazon Root CA 3 is itself a P-256 root.
- **Which certificate the server picks.** Many large hosts hold an ECDSA and an RSA certificate and
  choose based on the ClientHello. The probe sends Chrome's cipher-suite, signature-algorithm
  (ECDSA P-256 first) and group order, with key shares for both X25519MLKEM768 and X25519 as Chrome sends them. A second handshake that offers only RSA, then only P-384,
  finds out whether the server has a way out. One trap: in a client context, Python's
  `set_server_sigalgs()` sets the ClientHello list. `set_client_sigalgs()` only covers client
  certificates and silently changes nothing.
- **Untrusted today is not counted.** Sites whose leaf is expired, does not name the host, or has no
  path to the Chrome Root Store are reported separately. The new rule changes nothing for them.

## How I know the verdicts are right

- **Brute-force oracle.** 40 random PKIs are built from real certificates (cross-signs, expired
  alternates, cycles, AIA-only issuers, CCADB-only alternatives) and compared with a naive path
  enumeration over the abstract graph. 20 more check order invariance and that adding certificates
  only ever adds paths.
- **An independent validator agrees.** This mostly guards against bugs in the path builder
  (name chaining, signatures, AIA handling, anchors), because every affected site here fails at
  the first hop. pyca/cryptography's Rust path builder
  (`PolicyBuilder.build_server_verifier`) gets the same roots and intermediates for a random 1,000
  of the valid sites. With the full store it finds a path for 1,000 of 1,000. With every P-256 key removed,
  "no path left" matches curvefall's "affected" on 1,000 of 1,000 (303 affected, 697 not)
  ([experiments/validation.json](experiments/validation.json)).
- **The probe sees what Chrome sees.** For a random 100 sites (60 affected, 40 not), a real
  headless Chrome loaded the page and reported what it received via DevTools. It matched the probe
  on 100 of 100 in the first full pass (rechecked against the final pass: 84 agree, 0 disagree, 16 were
  reached under the other host name): 49 on the full certificate chain, and 51, where a redirect had closed the
  connection before the chain could be read, on the leaf's issuer and validity window ([experiments/browser_sample.jsonl](experiments/browser_sample.jsonl)).
  That includes dual-certificate hosts like github.com, where an RSA-first probe would have got the
  wrong chain.
- **30 real chains, hand-checked.** Frozen from the census, with every path's key types read by hand:
  Google, Cloudflare, Sectigo E36 under P-384, Amazon Root CA 3, AIA-only intermediates.
  `tests/test_real_chains.py` replays them offline.
- **End-to-end against real servers.** `openssl s_server` instances with P-256, P-384 and
  dual ECDSA+RSA certificates check the CLI's handshake, verdict and "server has a way out" logic.

## The daily tracker

`.github/workflows/pages.yml` rescans one pinned top-10k list (Tranco Q2Z24) every day from a
GitHub runner and appends a point to `site/data/history.json`. The site plots it as its own series,
because it is a different list from a different vantage point. It keeps running until the
deadline. GitHub disables scheduled workflows after 60 days without repository activity, and the
tracker's own daily commits count as activity.

## Limitations

- **A snapshot.** CAs can move customers to other intermediates before March, and Google says it has
  talked to every affected CA. The number is "exposed today", not a forecast. The tracker shows
  how it moves.
- **One vantage point.** A home connection in Germany. CDNs can serve different chains by region,
  and some sites block or tarpit scanners. Unreachable sites (DNS failure, timeout, refused) are
  counted separately and are not in the denominator.
- **Apex, then www.** Each Tranco domain is tried at the apex, then at `www.`, and the first
  handshake whose certificate names the host is used. Other subdomains of a site can differ.
- **Chrome's path builder is modelled, not run.** Path building follows RFC 5280 name chaining,
  AKI/SKI, signatures, validity and CA flags. It ignores name constraints, policy constraints and
  Chrome Root Store per-root constraints. The cross-checks above find no disagreement on this data.
- **The assumption about renewal.** The verdict assumes a site renews from the same issuing CA.
  Tools like certbot pick the issuer for you, which is also how the situation was created.
- **Only Chrome.** Mozilla announced the same direction without a date. Safari has said nothing.

## Scanner etiquette

One TLS handshake per host (two or three for affected hosts), no HTTP requests, at most 80
connections in flight, SNI only. The scan ran once. The daily tracker touches 10k hosts once a
day. To be excluded, open an issue.

## Layout

```
src/curvefall/probe.py    Chrome-shaped ClientHello, one handshake, raw chain
src/curvefall/dns.py      async stub resolver (the macOS system resolver stalls at this load)
src/curvefall/pki.py      certificates keyed by SPKI, curve by OID, Chrome Root Store, CCADB
src/curvefall/paths.py    path builder and the three verdicts
src/curvefall/aia.py      caIssuers fetching (DER, PEM, PKCS#7), cached
src/curvefall/scan.py     census driver, resumable, raw JSONL
src/curvefall/report.py   offline judging, per-CA table, site data
src/curvefall/check.py    the CLI verdict for any endpoint
site/                     static site (no build step), data written by report
experiments/              validation against pyca's verifier and against headless Chrome
```

## References

- Google, [Keeping HTTPS connections safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/), 3 December 2026
- NSA/CISA/ONCD joint statement on the transition to post-quantum cryptography, 2 December 2026, and
  Filippo Valsorda, [What to Make of the NSA Advisory](https://words.filippo.io/nsa-advisory/)
- r/sysadmin, "Chrome stops trusting CA signed with ECDSA P-256 in March 2027" (4 December 2026),
  where people asked for a list of affected certificates
- [CCADB](https://www.ccadb.org/) intermediate certificate report; [Chrome Root Store](https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/)
- Le Pochat et al., [Tranco: A Research-Oriented Top Sites Ranking](https://tranco-list.eu/) (NDSS 2019)
- RFC 5280 (path validation), RFC 4158 (certification path building)

Data in `site/data` is CC BY 4.0. Code is MIT.
