# How accurate is it?

Two measurements, both in this repository and both repeatable with one command.

1. **A labeled corpus** (`bench/fixtures/corpus`): 33 small files written to look like application code, with every expected finding labeled. It measures both kinds of error: what the scanner misses (recall) and what it reports wrongly (precision).
2. **Public code** (`bench/real`): 14 public repositories at pinned commits, with every finding the scanner reports labeled by hand as right, wrong or debatable. It measures precision on code nobody wrote for the test.

Measured at the commit that added this page. Both runs must produce the same numbers on any machine; if they don't, that's a bug.

## The labeled corpus

```
npm run bench
```

| Family | Expected | Reported | Correct | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| RSA | 31 | 30 | 30 | 100% | 96.8% |
| Elliptic curve (ECDSA, EdDSA, ECDH, X25519) | 26 | 26 | 26 | 100% | 100% |
| Diffie-Hellman | 2 | 2 | 2 | 100% | 100% |
| DSA | 2 | 2 | 2 | 100% | 100% |
| Key exchange lists without ML-KEM (TLS, SSH) | 3 | 3 | 3 | 100% | 100% |
| MD5 | 5 | 5 | 5 | 100% | 100% |
| SHA-1 | 5 | 5 | 5 | 100% | 100% |
| DES and 3DES | 5 | 5 | 5 | 100% | 100% |
| RC4 | 2 | 2 | 2 | 100% | 100% |
| ECB mode | 3 | 3 | 3 | 100% | 100% |
| Old TLS versions | 4 | 4 | 4 | 100% | 100% |
| Weak TLS cipher suites | 2 | 2 | 2 | 100% | 100% |
| Keys and passwords | 6 | 6 | 6 | 100% | 100% |
| Exposed infrastructure settings | 8 | 7 | 7 | 100% | 87.5% |
| **All** | **104** | **102** | **102** | **100%** | **98.1%** |

**What's in it:** Python, TypeScript, JavaScript, Go, Java and Kotlin; nginx, sshd and YAML settings; Terraform, CloudFormation, Kubernetes and a Dockerfile; a certificate, a public key, SSH keys and a private key. Every unlabeled line is a negative, and many are written to catch a careless scanner: algorithm names in strings, comments, variable names and regular expressions; MD5 used only as a cache key; "ECB" the bank, "rc4" in a version number, "Des Moines"; AES-GCM, SHA-256 and HMAC-SHA256 next to the weak ones; ML-KEM hybrid groups next to classical ones.

**How labels work:** a trailing comment such as `# expect: RSA` marks a line. The scanner ignores trailing comments, and `npm run bench` proves it on every run by scanning each file a second time with the labels removed and failing if anything changes. Files that can't hold comments are labeled in `labels.json`.

**MD5 and SHA-1:** reported only where they protect something (passwords, tokens, signatures, sessions). A checksum, cache key or ETag protects nothing, so the corpus labels those as negatives. That is the scanner's documented rule, and a scanner that reports every MD5 call would score lower here by design.

**The two misses:** a Helm values file with `keyType: rsa` and `tls: enabled: false` under keys the chart invented. No fixed rule can know what a chart's own keys mean. They stay in the corpus as known misses.

### Be skeptical of these numbers

We wrote this corpus, so it measures the cases we thought of. Here is how it was built, so you can judge it:

- **The first 19 files** were written first, then revised once after the first run: the MD5 and SHA-1 lines were relabeled to follow the rule above, one label sat on the wrong line of a JSON file, and one label moved to the constant that names the algorithm. The scanner was not changed for them, except to read a YAML value that has a comment after it.
- **The 5 files in `hard/`** were written afterwards, to break the scanner: other libraries (PyCryptodome, pyOpenSSL, paramiko, node-forge, node-rsa, jose, tweetnacl, elliptic, BouncyCastle-style Kotlin), import aliases, key parsing, certificate templates, SSH settings and Helm values. On its first run the scanner found **17 of 32** (53% recall) with one false positive (94% precision). The gaps were fixed in the scanner, not in the labels, and it now finds **30 of 32** with none wrong.

- **The 9 files in `flow/`** were written last, to test tracing: a constant set in one file and used in another through imports (Python, JavaScript and Java), a value passed into a function from another file or the same one, and three look-alikes that must not count: MD5 passed only to a file checksum, AES passed into the same function as 3DES, and a test file that calls the hash function with SHA-1. Before tracing was added the scanner found **0 of 4**, and it now finds all 4 with none wrong. They are our own test of a feature we built, so they show it works on the cases we wrote, not how often those cases come up.

The baseline in `bench/baseline.json` fails the build if precision or recall drops.

## Public code

```
npm run bench:real
```

This clones each repository at the commit below (it needs git and network access), scans it, and compares every finding with `bench/real/labels.json`. A finding with no label makes the run fail, so the numbers can't drift quietly.

| Repository | Commit | Findings | Right | Wrong | Debatable |
|---|---|---:|---:|---:|---:|
| auth0/node-jsonwebtoken | b924272f2919 | 11 | 11 | 0 | 0 |
| paramiko/paramiko | 0e9ccb91e0f9 | 15 | 14 | 1 | 0 |
| mpdavis/python-jose | 018b310ddb8b | 24 | 24 | 0 | 0 |
| jwtk/jjwt | fb71496164c7 | 38 | 38 | 0 | 0 |
| golang-jwt/jwt | f411663679b8 | 20 | 20 | 0 | 0 |
| psf/requests | 3c7baaa05ab4 | 0 | 0 | 0 | 0 |
| expressjs/express | 43fca52d28a4 | 0 | 0 | 0 | 0 |
| gin-gonic/gin | 0f09c3a9b462 | 0 | 0 | 0 | 0 |
| spring-projects/spring-petclinic | 3aae6ccdd355 | 0 | 0 | 0 | 0 |
| pallets/flask | 49943b5a9441 | 0 | 0 | 0 | 0 |
| juice-shop/juice-shop | c9f99228d9d5 | 21 | 17 | 3 | 1 |
| WebGoat/WebGoat | 4e98f1cbbf89 | 25 | 23 | 2 | 0 |
| nextauthjs/next-auth | a1a16a5a7780 | 4 | 1 | 3 | 0 |
| authelia/authelia | c1c01b7cfc2a | 59 | 58 | 0 | 1 |
| **All** | | **217** | **206** | **9** | **2** |

**Precision: 94.9%** counting the debatable findings as wrong, 95.9% counting them as right.

**14 more right findings since 0.7.0.** Java `KeyFactory.getInstance("RSA" | "EC" | "Ed25519")` (WebGoat, jjwt), signature names handed back or stored for later such as `return "SHA256withECDSA"` (WebGoat, jjwt), and a private key pasted into one string with escaped Windows line breaks (`\r\n`, Juice Shop). None of the 203 earlier findings changed.

**Right** means shipping code or config uses, offers or configures that family; or a real key or password is stored; or a setting really is weak or exposed. A JWT library's table of the algorithms it supports counts as right: those are the algorithms the library will sign with. Juice Shop and WebGoat are vulnerable on purpose, so their stored passwords count as right.

**The 9 wrong findings:**

- 3 in Juice Shop challenge text (`data/static/codefixes/*.tf`): Terraform shown to players as answer choices, not deployed.
- 2 password salts in WebGoat, reported as passwords.
- 2 database passwords in a next-auth adapter's local test `docker-compose.yml`.
- 1 type alias in paramiko and 1 TypeScript type in next-auth that name an algorithm without running anything.

**The 2 debatable:** HMAC-SHA1 for Juice Shop's challenge flags (HMAC-SHA1 is not broken, but SHA-1 is retired), and Authelia's container health check, which turns certificate checks off against itself.

**Tracing across files and functions changed nothing here.** The same findings come back, with the same labels. On these repositories the algorithms are named where they're used, so there was nothing extra to trace.

**A spot check on 9 more repositories** (lepture/authlib c451e6d12386, Azure/azure-sdk-for-go 4686f33f63ff, certbot/certbot a1062397866f, smallstep/certificates 41fe0e9aecd2, panva/jose f4457b3e3c5a, latchset/jwcrypto 1f2d802fe92d, mitmproxy/mitmproxy 046618526875, spring-projects/spring-security-samples e82286b5dba7, hashicorp/vault-client-go a0f17ccb9250) compared every finding before and after tracing. Tracing changed 2 findings, both in authlib and both right: one new RSA signature from a default `RS256`, and a key size (2048, from a default argument) on an RSA finding that had none. It first added one wrong one too, from an example call inside a docstring that matched a class of the same name in another library; docstrings are now skipped and a Python class must be imported to be followed, with a test for each. These 9 are not labeled in full, so they are not in the table.

### What measuring this changed

Before we started measuring, the scanner reported 300 findings on these repositories and 168 were right: **56.0% precision**. Labeling them showed why, and each fix below has a test:

- Integration test folders named `suites/` (Authelia, 29 wrong findings) and shared test resource folders (Authelia, 82) are test code.
- Plain settings in Kubernetes Secret data (host, port, database name) are not secrets (Spring Petclinic, 3).
- Database table names that look like tokens are not secrets (Authelia, 2).
- `Account.create(...)` in an ORM is not an Ethereum account (next-auth, 1).
- A public contract address is not a key (Juice Shop, 1).
- Import lines are not uses (paramiko, 3).

The rules the corpus called for (key parsing, certificate templates, SSH settings, two algorithms on one line) added 24 right findings along the way, from 168 to 192. Every finding was labeled by the rule above, not by whether a later version still reports it, and labels for findings no longer reported stay in the file so older versions can be measured the same way.

### Be skeptical of these numbers too

- **Precision only.** Nobody has listed every use of encryption in these 14 repositories, so this can't measure what's missed. The corpus is the only recall measurement.
- **The sample leans toward encryption.** Eight of the fourteen are authentication or token libraries, where findings are dense and mostly right. The five general web frameworks report nothing, which is the right answer for them but says little about precision.
- **One reviewer.** One person labeled every finding against the rule above. The labels file gives the reason for each wrong or debatable one, so you can disagree line by line.
- **Family, not exact algorithm.** A finding counts as right when its family is right (RSA, elliptic curve, MD5). "RSA signature" versus "RSA encryption" on the same line isn't scored.

## Not covered yet

The built-in rules read Python, JavaScript and TypeScript, Go, and Java, Kotlin and Scala. Tracing across files and into functions works in those languages and in C#, but neither measurement covers C# yet. C, C++, C#, Rust, Ruby, PHP and Swift have only a handful of community rules, and neither measurement tests them. Keys, certificates, secrets and settings are found in any file. Java archives inside container images aren't opened yet. Both numbers above cover only what the scanner reads.

## Run it yourself

```
git clone https://github.com/Hard-Keel/quantum-scan-cli
cd quantum-scan-cli
npm ci
npm run bench        # the corpus, offline, a second or two
npm run bench:real   # the 14 repositories, needs network, a few minutes
```

Add `--json` to either for machine-readable output. To add a case, put a file under `bench/fixtures/corpus` with its labels, run `npm run bench`, and send the result whatever it is.
