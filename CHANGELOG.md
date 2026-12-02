# Changelog

## Unreleased

- **The smallest lattice parameter sets are worth a look.** ML-KEM-512 and ML-DSA-44, and Kyber512 and Dilithium2 under their standard names, in code, config or a PEM key, are listed under "Worth a look" with ML-KEM-768 or ML-KEM-1024, and ML-DSA-65 or ML-DSA-87, as the sets to move to. They stay post-quantum in the CBOM, with a `hardkeel:caution` note beside them.
- **How much post-quantum encryption rests on lattices alone.** The text summary, `--format json` (`pqcReliance`) and the CBOM (`hardkeel:pqcPlaces`, `hardkeel:pqcLatticeOnly` and `hardkeel:agility` in the metadata) count the places post-quantum encryption is used and how many rest on lattice math alone. Where key exchange is ML-KEM with no hybrid, or every post-quantum signature is lattice-based, a short note suggests X25519MLKEM768 or SLH-DSA for keys that must last, and keeping the algorithm choice in one place. ML-KEM and ML-DSA stay the recommended standards.
- Neither changes the grade, adds a finding or fails a build. A baseline from 0.8.0 doesn't count them as new.
- **Keys stay out of every output.** A found key or password is shown only by its public prefix (`AKIA`, `ghp_`, `sk_live_`), never its first characters. Every key on a line is found and masked, not just the first, and a key is removed from any line printed for another reason, such as weak encryption on the same line, in text, JSON, SARIF, the CBOM and the report. A private key pasted on one line shows only its header.
- **More leaked keys are found.** Unquoted values in `.env` files, shell scripts and ini or properties files; AWS secret access keys; passwords of 12 characters or more; names like `DEPLOY_REPO_TOKEN`; tokens on lines over 2,000 characters; and a real key next to a placeholder. A provider token in a folder like `src/integration/` counts when it looks live.
- **Fewer false alarms that fail CI.** IAM user, role and group ids (`AIDA`, `AROA`, `AGPA`) aren't reported as keys, certificates in a Kubernetes Secret (`tls.crt`, `ca.crt`) aren't reported as secrets, and a Java `initialize(800, 600)` isn't read as an RSA key size.
- **The ignore file can't hide much without saying so.** A folder entry no longer hides leaked keys; only an exact file entry does. Every output says how many findings the ignore file hid. `--no-repo-config` leaves out the ignore file and policy in the scanned folder, `--ignore-file` uses a trusted one, and an image scan never uses an ignore file found inside the image. The GitHub Action has `repo-config` and `ignore-file` inputs.
- **Mistyped options stop the scan.** An unknown `--fail-on` name, an unknown option, a missing value or an unknown `--format` exits with 2 instead of passing silently. `quantum-scan tls` checks its `--format` too.
- **Safer reports.** File and repository names are escaped in the Markdown report and pull request comments, control characters are removed from terminal output, and SARIF paths with `#` or `?` point at the right file.
- **The GitHub Action scans once,** writes SARIF, CBOM and report from that run, and fails with the scanner's exit code even when no report was written.

## 0.8.0

- **New license: the PolyForm Shield License 1.0.0.** The source stays public and free to use on your own code and systems, commercially included. Using the scanner, or something built from it, to compete with Hard Keel isn't allowed. 0.7.0 and earlier stay under Apache 2.0.
- **`quantum-scan image` pulls straight from a registry.** Give it an image name, like `nginx:1.27-alpine` or `ghcr.io/acme/api@sha256:…`, and it reads the image over the registry API with no Docker or Podman daemon. It only reads. It uses the login already on the machine: Podman's auth file, then Docker's `config.json` and its credential helpers. Credentials go only to an https registry, or to one on this machine. `--platform` picks one platform of a multi-platform image. Every manifest and layer is checked against its digest.
- **Encryption built into programs.** Programs and shared libraries the application brought along (in `/usr/local`, `/opt` and its own folders) are read for statically linked OpenSSL, LibreSSL, BoringSSL, AWS-LC, Mbed TLS, wolfSSL, Libgcrypt, libsodium, liboqs and Rust's ring, with versions where the build records one. A program that links to the system's OpenSSL isn't counted as a copy of its own, even though it carries the version text.
- **Java keystores.** JKS and JCEKS keystores are read for their entries without a password: how many hold private or secret keys, and the type and size of each stored certificate. PKCS #12 files are recognized and counted. The JVM's own trust store is still skipped.
- **Package signing keys.** The distribution's signing keys (Alpine's, and the OpenPGP keyrings apt and rpm use) are counted by type and size in the summary, including post-quantum ones such as ML-DSA-87+Ed448, rather than listed one by one.
- **Layers are cached by digest.** A layer read once isn't read again by the same version of the scanner, so a second scan of an image, or of one that shares its base, only reads what changed. The cache lives in the user's cache folder; `--no-cache` skips it, and `QUANTUM_SCAN_CACHE` moves it.
- **Java key factories and signature names.** `KeyFactory.getInstance("RSA" | "EC" | "Ed25519" | ...)` is reported as a key of that type (`SecretKeyFactory` stays out). A signature or key name handed back or stored for later, like `return "SHA256withECDSA"` or `"Ed25519"`, is reported with the hash it fixes.
- **Private keys pasted with escaped Windows line breaks.** A key in one string with `\r\n` or `\r` between its lines is found, like one with `\n`.
- **Fuller CBOM.** Parameters an algorithm's name already fixes are written out: the curve for Ed25519, Ed448, X25519 and X448, the digest size for MD5 and SHA-1, the key size for DES and 3DES, the parameter set for ML-KEM, ML-DSA and SLH-DSA, and the curve for JOSE `ES256`, `ES384`, `ES512` and `ES256K`. Nothing is guessed: RSA, ECDSA and AES without a size in the code stay without one.
- Accuracy on 14 public repositories: 206 of 217 findings right (94.9%), up from 192 of 203.

## 0.7.0

- **Nothing is sent from CI pipelines unless you turn it on.** When `CI` or `GITHUB_ACTIONS` is set, the scan makes no outbound call. Set `QUANTUM_SCAN_SHARING=on` to share from a pipeline. Runs on a workstation are unchanged.
- **`quantum-scan diff` lines up CBOMs from different tools.** Assets are matched on their OID plus parameter set or curve, so the same algorithm under two names (`ML-DSA-65` and `ML-DSA (FIPS 204)`) is one asset. Names are compared only when an asset has no OID, and only where one asset fits. Between two tools, a field only one of them writes isn't counted as a change. A matched asset with another name shows the earlier one.
- **ECDSA signature OIDs.** An ECDSA signature whose hash the code fixes (JOSE `ES256`, Java `SHA256withECDSA`) is listed in the CBOM with its signature OID, such as `ecdsa-with-SHA256`, and the finding carries the hash. Where the hash isn't known, the key type OID stays, since guessing SHA-256 would be wrong for P-384 and P-521.
- **Text that names an algorithm no longer counts as using it.** Translation catalogs (locale folders, files named for a language such as `en.json` or `de-DE.yml`, `.arb` and `.resx` files, and data files that are mostly sentences) and sentences inside strings are left out of findings, the inventory and post-quantum credit. So are detection rules and finding records that rate an algorithm, like `{ id: "ecdh", name: "ECDH", severity: "high" }`, so a scanner's own rule tables don't read as encryption in use. Accuracy on the labeled corpus and the 14 public repositories is unchanged.

## 0.6.0

- **Traces values across files and into functions.** A constant set in one file and imported into another is followed to where it's used, in Python, JavaScript and TypeScript, Go, Java, Kotlin, Scala and C#. A value passed into a function is followed to the call inside it, up to three calls deep, including default arguments. Calls from tests, examples and docs don't count. Each traced finding lists the lines it came through, in the text report, as SARIF related locations and code flows, and as SonarQube secondary locations.
- **Your own policy.** A `.quantum-scan.yml` file, or `--policy <file>`, sets denied algorithms, minimum key sizes, exceptions with a reason and an expiry date, and severity overrides. `--fail-on policy` (or `fail: true`) fails CI on a break. Expired and unused exceptions are reported. Never changes the grade.
- **`quantum-scan diff`.** Compares two CycloneDX CBOMs and lists what was added, removed or changed. `--fail-on new-risk` fails only when something weak or quantum-breakable was added or got worse.
- **SonarQube output.** `--format sonar` writes SonarQube's generic external issue format, for `sonar.externalIssuesReportPaths`.
- **`quantum-scan image`.** Scans a container image saved with `docker save` or `podman save`, an OCI layout, or an unpacked root filesystem, offline. Lists system encryption packages (OpenSSL, OpenSSH, Java, Go and others) with whether they can do post-quantum key exchange, reads the Go version and modules of Go programs in the image, checks sshd, OpenSSL and web server settings, and finds keys and passwords in any layer and in `ENV` build history.
- **Reads code structure.** Constants are followed to where they're used, calls spread over several lines are read as one, Python import aliases are followed, and one line that names two algorithms reports both. Import lines, type names and regular expression literals no longer count as uses.
- **More rules.** Go key parsing and x509 signature choices, SSH host key and key exchange lists in Go, weak Go TLS cipher suites, old TLS versions requested in Java and Kotlin, node-rsa, pyOpenSSL, and SHA-1 through Web Crypto. Certificate checks turned off in application code (`InsecureSkipVerify`, `rejectUnauthorized: false`, `verify=False`, trust-all host name verifiers) are flagged, unless the line carries a `nosec`-style marker.
- **Fewer false positives on real code.** Integration test `suites/` folders and shared test resource folders are test code; plain settings in Kubernetes Secret data, database table names, contract addresses and ORM `Account.create()` calls are no longer reported. A Go TLS curve list without ML-KEM is now reported as a key exchange setting, like the same list in nginx or Java.
- **Published accuracy.** `npm run bench` scores a labeled corpus of 104 findings (100% precision, 98.1% recall); `npm run bench:real` checks every finding on 14 public repositories at pinned commits against hand labels (94.6% precision). Method and caveats in `docs/ACCURACY.md`.
- **Signed releases.** The package, an SBOM and the built Action files get Sigstore build provenance on every release, alongside npm provenance, and the release checks the committed `dist/` matches a fresh build. How to check them: `docs/VERIFYING.md`.

- **Reads keys and certificates.** PEM certificates, certificate requests and public keys in your files (also inside JSON, code strings and JWKS `x5c`) are read for their real algorithm, curve and key size. A certificate signed with SHA-1 or MD5 is flagged as weak now. Private keys are still treated as leaked secrets and never parsed.
- **JSON Web Keys and Ethereum signatures.** Finds JWKs in JSON and config with their curve, JOSE algorithm settings, and EIP-712, EIP-2612 permit, EIP-3009 and `ecrecover` signing in JavaScript, Python, Java, Go and Solidity, all on secp256k1. Lists that deny an algorithm no longer count as using it.
- **TLS key exchange settings.** Group and curve lists without ML-KEM in nginx, Apache, HAProxy, Caddy, OpenSSL, Envoy, Traefik, Node and Java, and AWS load balancer policies without `-PQ-`, are flagged with the setting to use.
- **`quantum-scan tls`.** A quick check of hosts you name: whether TLS agrees hybrid ML-KEM key exchange, and what key the certificate has. `--require-pq` for CI.
- **LMS and XMSS parameter sets.** Sets that SP 800-208 doesn't approve, and SHA-256 sets where SHAKE256 gives more margin, are listed as worth a look. They don't change the grade.
- **Richer CBOM.** Certificates and public keys are their own assets with subject, issuer, dates and signature algorithm. Curves and classical security levels are listed.
- **`--baseline` and `--fail-on increase`.** Compare with an earlier CBOM or JSON run and fail CI only when quantum-breakable use goes up.
- UTF-16 files are read. CycloneDX and SARIF files in the repository are no longer scanned as code.
- New community rules: Solidity `ecrecover` and EIP-712, OpenSSL X25519 and DH in C, PHP sodium, Rust `k256` and `p256`.
- **Encryption libraries from package manifests.** npm, PyPI, Go, Maven and Gradle, Cargo, RubyGems, Composer and NuGet manifests are read for JWT, JOSE, TLS, SSH, wallet and post-quantum libraries. Each is listed with what it offers, in the text summary, `--format json` and the CBOM (as library components with package URLs). Never changes the grade.
- **Trailing comments are left out.** `# was RS256` after code no longer counts as RSA, and a comment that mentions ML-KEM no longer counts as post-quantum use in the score.
- **Wallet addresses** in code and settings are listed in the inventory to check, not as findings.
- **SSH in the quick check.** `quantum-scan tls ssh://host` reads what an SSH server offers before login and says whether it has a quantum-safe key exchange.
- **CNSA 2.0 profile.** `--profile cnsa2` lists what the suite rules out (AES-128, SHA-256, ML-KEM-512/768, ML-DSA-44/65, SLH-DSA, XMSS^MT, ChaCha20). `--fail-on profile` for CI.
- Every CI run now checks the CBOM against the official CycloneDX 1.6 schema.

## 0.5.0

- **Live cloud account checks.** `quantum-scan cloud --provider aws` reads your AWS account's encryption settings: KMS key types, ACM certificates, Application, Network and Classic Load Balancer TLS policies (including whether key exchange is post-quantum) and CloudFront minimum TLS versions. `--provider azure` reads Key Vault keys and certificates, and `--provider gcp` reads Cloud KMS keys. It runs through the provider's own command line tool and the sign-in already on your machine, makes only list, describe, get and show calls from a fixed list, and never changes anything, uses a key, reads secrets or handles credentials. Writes the same findings, CBOM, SARIF and migration plan as `map`. The read-only permissions it needs are in the README.
- **AWS services beyond keys and load balancers:** API Gateway (including the post-quantum TLS policy), OpenSearch, Transfer Family SFTP and FTP servers (including post-quantum SSH key exchange), Private CA, uploaded IAM certificates, encryption in transit and at rest for ElastiCache, RDS, Aurora, Redshift, EFS and MSK, RDS certificate authorities that have expired or expire soon, default EBS encryption, SSH key pairs, S3 buckets without a TLS rule, plain HTTP on load balancers and CloudFront, and CloudFront origins on old TLS.
- **Azure:** storage accounts that accept plain HTTP, App Service and Functions apps (HTTPS only, minimum TLS, plain FTP), and Redis caches with the unencrypted port open. **Google Cloud:** load balancer SSL policies and certificates, and Cloud SQL encryption and certificate expiry.
- A service AWS doesn't offer in a region is listed once, with the regions, instead of as an error for each.
- `quantum-scan map` can now include cloud accounts, asking first like every other area, and scope files accept a `cloud` section.
- The anonymized summary for cloud checks holds only rule ids and algorithm names, never account ids, ARNs, resource names or regions.

## 0.4.0

- **Find forgotten hostnames.** `quantum-scan hosts example.com` lists the names under a domain from public certificate logs (crt.sh), so old APIs, staging sites and vendor portals on your domain don't get missed. One request to the public log; none of the hosts are contacted. Respects offline mode.
- **Fairer grade on older Node.js.** If your Node.js can't offer ML-KEM (it needs OpenSSL 3.5 or later), a TLS 1.3 website is no longer marked down for "no quantum-safe option". The map lists it as not tested instead.
- **Full encryption inventory.** The CBOM (`--cbom`, and `map.cbom.json` from `map`) now lists every algorithm in use, not only the ones to fix: AES with key size and mode, ChaCha20-Poly1305, SHA-2, SHA-3, HMAC, PBKDF2, scrypt, Argon2, bcrypt and HKDF, plus ML-KEM, ML-DSA and SLH-DSA with their NIST security level. Each entry says what it's used for (encrypt, digest, sign and so on). `--format json` includes it as `inventory`, and the text summary names the top ones. It never changes the grade.
- **Sign-in signing check.** For proved websites, `map` reads the OpenID Connect discovery document (and its signing keys) or listed SAML metadata, and reports the algorithm sign-in tokens and assertions are signed with. RSA and ECDSA are quantum-breakable; unsigned tokens, RSA under 2048 bits and SHA-1 signatures are broken now. Only domains you proved are read.
- **High, medium and low ratings.** Every `map` finding now carries a plain rating, shown in the terminal, as a label in `map.html`, and as `rating` and `ratings` in `map.json`. Internet-facing systems and long-lived keys rank first. The tiers and the grade are unchanged.
- **SARIF and CycloneDX everywhere.** `map` now also writes `map.sarif.json`, its findings in SARIF 2.1.0 with the rating, tier and area on each, for security tools that read SARIF. Code findings point at their file and line; websites, network and machine findings name the place they were found. `--format cyclonedx` prints the encryption inventory, the same CBOM as `--cbom`. For GitHub code scanning, upload the code scan's `--format sarif` output, since GitHub only shows results tied to a file.
- The website check now accepts either hybrid ML-KEM key exchange, X25519MLKEM768 or SecP256r1MLKEM768, in the same single handshake.
- **Better results in GitHub code scanning.** Encryption quantum computers will break is now scored Medium or lower, so it lands in the plan rather than ahead of what is broken now. Rules have help text with the fix and a link. Paths start at the repository root when you scan a subfolder, so code scanning can place them. Rule ids for exposed settings no longer change with the ports found (for example `exposed/open-to-the-internet`), so those alerts keep their history from this version on. A sample workflow is in `docs/examples/code-scanning.yml`.
- **A more accurate encryption inventory.** SSH findings are now SSH protocol assets instead of TLS 1.0/1.1, certificate problems (expired, wrong name) are no longer listed as encryption methods, and common algorithms carry their object identifier.
- "SSH key exchange" no longer reads "SSH key exchange key exchange" in reports.

## 0.3.2

- **Finds encryption in signing and token libraries.** Recognizes JWT and JOSE algorithm names (RS256, ES256, EdDSA, RSA-OAEP, ECDH-ES and the rest) in JavaScript, TypeScript, Python, Go and Java; Node's RSA and ECDSA signing names; RSA public-key encryption; JWK key types and curves; elliptic, @noble/curves and tweetnacl; golang-jwt signing methods; Java JWT constants; and python-rsa and paramiko key generation. On 259 popular npm packages that handle encryption or tokens, the scanner finds quantum-breakable encryption in 52.
- Type declaration files (`.d.ts`) and comment lines no longer count as encryption in use.
- Shorter, plainer wording for the anonymized sharing notice, with "files" added to what is never sent.
- Fewer false leaked-key alarms: constants whose value is their own name (like a header name), and long names made only of words (like `urn:ietf:params:oauth:grant-type:token-exchange`), no longer count.

## 0.3.1

- **A report you can hand to someone.** `map.html` is now a clean, branded report: the grade up top, a short "Start here" list, findings ranked by what breaks first with how to fix each one, and the same problem in many places shown once with its list of places. It prints well, with page numbers, so your browser's Save as PDF gives a ready PDF. Still one file, with no web fonts or scripts from anywhere else, so it works offline.
- At the end of `quantum-scan map`, the tool prints where the report is and, in a terminal, offers to open it.

## 0.3.0

New in `quantum-scan map`:

- **Network and connected equipment.** Looks at routers, switches, printers, cameras, storage boxes and smart devices on your own private network: about 30 common ports, the title of any web page they serve, the certificate on secure admin pages, and the router's list of automatic port forwards (UPnP). Flags Telnet and plain FTP, open remote desktop, VNC and remote support tools, devices still on their setup page, admin pages without encryption or with the factory certificate, open print ports, camera and recorder ports, unencrypted MQTT, open databases, the Docker API, and router forwards from the internet. It never logs in, tries a password or changes a setting.
- **Who can read your cloud data.** Notes cloud storage, databases, disks and backups in Terraform and CloudFormation whose encryption keys the provider holds, and how to keep the keys yourself. Advice only; it doesn't change the score.
- **People and process.** 18 optional yes/no questions about what no scan can see, from phishing training and call-back checks to backups and a breach plan. Scored on their own, kept on your machine and never shared.

Code scan:

- Finds Go TLS settings that list curves without the hybrid ML-KEM group, which turns off Go's post-quantum key exchange.
- Far fewer false leaked-key alarms. Translated "password" labels, editor token names, keys and fake tokens in test code, CI databases on localhost, `.env.example` files, API spec examples, secret-store references and public client keys no longer count, so they no longer pull the grade down. Real token formats and private keys in shipped code still do.

## 0.2.0

First public release: code and infrastructure config scan, encryption inventory (CycloneDX CBOM), SARIF, migration report, readiness score and badge, and `quantum-scan map` for code, websites and this machine, with one readiness grade across areas, accepted leftovers in `.quantum-scan-ignore`, a public resolver fallback for the ownership record, and an HTML report that reads in light and dark mode and prints cleanly.
