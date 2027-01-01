# Hard Keel Benthic

A free post-quantum readiness scanner. It finds encryption that quantum computers will break (RSA, elliptic curve and Diffie-Hellman), weak encryption, exposed infrastructure settings, and leaked keys or passwords in your code and infrastructure config, and with `map` and `cloud`, on your own websites, network equipment, cloud accounts and the machine you run it on.

It grades readiness from A+ to F and writes an encryption inventory (a CycloneDX cryptography bill of materials, or CBOM), SARIF for code scanning, and a plan for moving to post-quantum (PQC) methods on NIST's timeline. Use it from the command line or as a GitHub Action.

Free to use and source available under the [PolyForm Shield License](#license). No account and no dependencies. Your code and results stay on your machine; see [Anonymized sharing](#anonymized-sharing) for the one small summary it sends, and how to turn it off.

Benthic was called Quantum Scan before 1.0. The `quantum-scan` command, `.quantum-scan-ignore`, `.quantum-scan.yml` and the `QUANTUM_SCAN_` settings still work.

## Run it

```sh
npx @hardkeel/benthic
```

Scans the current folder and prints what to fix now and what to plan for:

```
Hard Keel Benthic · 4 files scanned

Quantum readiness: C (75/100, Hard Keel method v2). Pulled down most by RSA-1024 key in 1 place and ECB mode in 1 place, plus 1 smaller problem. Weak encryption or exposed settings hold the grade at C or lower until they are fixed.

Found 2 uses of weak encryption and 1 use of encryption quantum computers will break.

Fix now
  payments.py:6  RSA-1024 key
    Use 3072-bit keys or larger now, then plan the move to post-quantum methods.
  payments.py:10  ECB mode
    Switch to AES-256-GCM.

Plan the move
  Quantum computers will be able to break these. NIST ends P-256, Ed25519 and other curves under 384 bits after 2027, and plans to end RSA, Diffie-Hellman and the larger curves after 2032.
  auth.ts:6  ECDH key exchange
    Move key exchange to ML-KEM (FIPS 203), or hybrid X25519 + ML-KEM-768 for TLS.
```

## Options

| Option | What it does |
| --- | --- |
| `--cbom <file>` | Write the encryption inventory as a CycloneDX 1.6 CBOM |
| `--report <file>` | Write the migration report, in the order to fix things |
| `--badge <file>` | Write a quantum readiness badge (SVG) to put on your README |
| `--format text\|json\|sarif\|cyclonedx\|sonar` | What to print. SARIF works with GitHub code scanning; `cyclonedx` prints the encryption inventory (CBOM); `sonar` writes SonarQube external issues |
| `--output <file>` | Write that output to a file |
| `--fail-on <list>` | Exit with 1 on `secret`, `weak-now`, `exposed`, `quantum-vulnerable`, `increase`, `policy`, `profile`, or `none`. Default `secret,weak-now,exposed`. A name it doesn't know stops the scan with exit 2, as does any option it doesn't know |
| `--policy <file>` | Check results against your own policy file. Without it, `.benthic.yml` at the top of the scanned folder is used if there is one |
| `--profile cnsa2` | Also list what NSA's CNSA 2.0 suite doesn't allow, like AES-128, SHA-256, ML-KEM-768 or SLH-DSA. With `--fail-on profile`, exit with 1 if there is any. Doesn't change the grade |
| `--baseline <file>` | Compare with an earlier run (a CBOM from `--cbom`, or `--format json` output) and show what went up or down. With `--fail-on increase`, exit with 1 if anything quantum-breakable went up |
| `--ignore-file <file>` | Use this ignore file instead of the one in the scanned folder |
| `--no-repo-config` | Don't read `.benthic-ignore` or `.benthic.yml` from the scanned folder. Use it for changes from people you don't know, so a change can't hide its own findings |
| `--quiet` | Leave out the closing line about the Benthic app |
| `--offline` | Send nothing to Hard Keel |

## Quantum readiness score

Every scan ends with a grade from A+ to F and a score out of 100. The method is open and versioned: [how the score works](https://hardkeel.com/learn/quantum-readiness-score/).

- **A+:** nothing to fix, and post-quantum encryption (ML-KEM, ML-DSA, SLH-DSA) is already in use.
- **A:** nothing to fix now. At most, what's left is RSA or P-384 signatures, due by the end of 2032, or code that only checks signatures.
- **B:** signing with P-256, Ed25519 or another curve under 384 bits, which NIST ends for new signatures after 2027, or key exchange with RSA, Diffie-Hellman or a larger curve.
- **C:** weak encryption or exposed settings to fix now, or key exchange on X25519 or P-256 with no post-quantum half. What is recorded today can be opened later.
- **D:** a leaked key or password, or a hole that hands over the machine.
- **F:** a program a stranger planted, or many serious problems.

Put the grade on your README with `--badge quantum-readiness.svg`.

## What it looks for

- **Encryption quantum computers will break:** RSA, elliptic-curve (ECDSA, ECDH, Ed25519, X25519) and Diffie-Hellman.
- **Weak encryption:** MD5, SHA-1, DES, 3DES, RC4, ECB mode, DSA, RSA under 2048 bits, Diffie-Hellman groups 22 to 24, SIKE and SIDH, TLS 1.0 and 1.1. Old TLS versions are found where code sets them too: Python's `ssl` module, Node's TLS options, Go's `tls.Config` and Java.
- **MD5 and SHA-1, every use:** one that protects a password, token, signature or session is a problem to fix. A checksum or cache key is listed in the inventory as a checksum. One with nothing nearby to say what it is for is listed under "Worth a look". Only the first kind changes the grade.
- **Exposed infrastructure settings:** storage or databases open to the public, admin and database ports open to the whole internet, encryption at rest turned off, unencrypted traffic allowed, and certificate checks turned off, in config and in application code (`InsecureSkipVerify`, `rejectUnauthorized: false`, `verify=False`).
- **Files planted for AI coding assistants:** worms now hide a start-up command in the settings that Claude Code, Gemini CLI, Cursor and VS Code read when a folder is opened. Benthic finds the files reported from the AI Hulud and Shai-Hulud campaigns, start-up commands that run a script hidden in a settings folder or fetch a program and run it, and invisible text in files assistants read as instructions. An ordinary start-up command isn't reported.
- **Poisoned AI packages:** 20 attacks in which a release of an AI package carried a program that steals keys or worse, LiteLLM, PyMilvus, AdalFlow, Microsoft's Agent Framework and Mastra among them. Benthic looks for those exact releases in npm, yarn, pnpm, bun, uv, Poetry, PDM and Pipenv lock files, in requirements and install commands, in the settings that start AI tool servers, and in container image tags. A range such as `^1.42.0` isn't judged, because it depends on the day it was installed.
- **Old Vite open to the network:** a project that starts Vite's development server so other computers can reach it (`--host`, or `server.host` in its configuration), at a release without the fix of November 9, 2026 (CVE-2026-140097). The release comes from npm, yarn, pnpm or bun lock files, or from `package.json` where it leaves no doubt. An old Vite that answers only its own computer isn't reported.
- **Leaked keys and passwords:** private keys, cloud and API tokens, database passwords in URLs and in `key=value` connection strings, and passwords in `.env` files, settings files, compose files and code. Stand-ins such as `changeme` are left out. Every value is masked in all output.
- **Old Keycloak versions:** settings that set a Keycloak release without the fix of December 15, 2026 (CVE-2026-127227), rated higher when the project also sets up sign-in through an outside provider. Tags like `latest` and Red Hat's own image tags aren't judged.
- **Old WP Rocket copies:** a WordPress site's files that hold the WP Rocket plugin at 3.15 up to 3.24.1, without the fix of November 19, 2026 (CVE-2026-125812).
- **Old Adminer, PaperCut and Samba:** copies of Adminer before 6.3.4 under any name, setup files that install PaperCut NG or MF before 26.0.8 or 25.0.15, Samba before the fix for CVE-2026-126983, and settings that sign file sharing with AES-GMAC.
- **WordPress break-ins:** old copies of eight plugins attackers use to plant files (Ninja Forms File Uploads, Forminator, Elementor Pro and others), WordPress itself before the fix of September 22, 2026 (CVE-2026-87902), program files in the uploads folder, and an `.htaccess` file that lets that folder run them.
- **Old Movable Type copies:** a site's files that hold Movable Type before 9.3.3, 9.0.13 or 8.8.9, or its setup page `mt-wizard.cgi`, which should be deleted once a site is set up.
- **AI tool servers open to the network:** the `@agent-infra/mcp-server-commands`, `-filesystem` and `-browser` packages from ByteDance's UI-TARS project, started with `--port` and without `--host 127.0.0.1` (CVE-2026-81735), in scripts, container files, code and AI tool settings. A `package.json` that installs one, or `mcp-http-server`, gets a milder finding, because npm has no fixed version. Your own code that starts `mcp-http-server` isn't read for the address it uses.
- **Old GLPI and its GenericObject add-on:** copies of the add-on before 2.14.16 and of GLPI before 9.5.2, and setup files that name them (CVE-2026-52728, CVE-2020-15175).
- **Old Livewire:** a Laravel project whose `composer.lock` holds Livewire 4.3.2 to 4.4.13, which lets a visitor run code on the server (GHSA-cj62-77f8-5j8p). Rated critical when the project has paged lists of its own.
- **Old mailcow and SOGo:** a mailcow compose file from before release 2026-12b of December 28, 2026, unless its `mailcow.conf` turns the webmail off, and setup files that install SOGo before 5.12.13 (CVE-2026-160954).
- **anacron with a back door:** Debian-family packages from 2.3-46 to 2.3-53 (CVE-2026-159651), installed in a container image or on the machine `map` runs on, or pinned in setup files.
- **Weak TLS in config:** old TLS versions and weak cipher suites in nginx, Apache, HAProxy, load balancer and CDN settings.
- **Keys and certificates in files:** PEM certificates, certificate requests and public keys, read for their real algorithm, curve and size (including ones pasted into JSON or code strings and JWKS `x5c` entries). JSON Web Keys, JOSE algorithm settings, and Ethereum signatures (EIP-712, EIP-2612 permit, EIP-3009, `ecrecover`) on secp256k1. TLS key exchange group settings without ML-KEM in nginx, Apache, HAProxy, Caddy, OpenSSL, Envoy, Traefik and Java, and AWS load balancer policies that aren't post-quantum.
- **Encryption libraries you depend on:** package.json, requirements.txt, pyproject.toml, go.mod, pom.xml, build.gradle, Cargo.toml, Gemfile, composer.json and .csproj are read for JWT, JOSE, TLS, SSH, wallet and post-quantum libraries, with what each one offers. Only runtime dependencies count. They're listed in the inventory and the CBOM (with package URLs) and never change the grade.
- **Wallet addresses:** Ethereum account addresses in code and settings are listed to check, since an account someone holds a key for is controlled by secp256k1.
- **Hash-based signature parameters:** LMS and XMSS parameter sets that SP 800-208 doesn't approve, or that use SHA-256 where a SHAKE256 set gives more margin, are listed as worth a look. They never change the grade.
- **SIKE and SIDH:** a post-quantum method that was broken in 2022, reported as weak today and never counted as post-quantum. Paired with a classical curve, it is reported as open to quantum computers, since only the curve still protects it. In C, C++, Rust, C# and Swift it is listed as worth a look. Found by its parameter sets (SIKEp434 and the like), the calls of the Java, Go and JavaScript libraries, and the packages that carry it. The bare word is left alone, and so is CSIDH, a different method.
- **SQIsign and MIKE:** two post-quantum methods that are not standards, listed as worth a look with the standard to use instead. They never change the grade.
- **Lattice parameter sets and agility:** ML-KEM-512 and ML-DSA-44 (Kyber512 and Dilithium2), the smallest sets, are listed as worth a look with the larger set to move to. The summary and the CBOM also say how much of the post-quantum encryption found rests on lattice math alone, and suggest a hybrid key exchange or a hash-based signature where none is in use. ML-KEM and ML-DSA stay the recommended standards. None of this changes the grade or fails a build.
- **Leaked keys and passwords:** private keys, cloud and API tokens, passwords in connection strings, Terraform, CloudFormation, Dockerfiles and Kubernetes Secrets. They are masked in all output: only a public prefix like `AKIA` or `ghp_` is shown, never any part of the key itself, and a key is removed from every line printed, including lines reported for something else. ASP.NET machine keys in `web.config` count as leaked keys.
- **Planted pages:** a script page (ASP.NET, classic ASP, PHP or JSP) that hands a visitor's request straight to the part of the language that runs code or starts programs, which is what an attacker leaves on a web server to come back through. On a server, list the web folder as a job in [`benthic.watch.yml`](#scheduled-audits-and-watch) and a new one is reported when it appears.

A comment after code on the same line is left out, so `# was RS256` doesn't count as RSA and `# TODO: ML-KEM` doesn't count as post-quantum work.

It reads code the way it's written, not one line at a time. A key size or algorithm held in a constant is read where it's used (`key_size=KEY_BITS`), a call spread over several lines is read as one, Python import aliases are followed (`RSA as PyRSA`), and import lines, type names and regular expressions that only mention an algorithm don't count.

It reads Python, JavaScript and TypeScript, Go, Java, plus Rust, C#, PHP, Ruby, Swift and C or C++ with OpenSSL through community rules, and Terraform and OpenTofu, CloudFormation, Kubernetes manifests, Dockerfiles, and nginx, Apache and HAProxy configs. A plain scan looks at files only. To check live websites and this machine too, use `benthic map`. To check your AWS, Azure, Google Cloud or Oracle Cloud account, use `benthic cloud`.

## Container images

```sh
npx @hardkeel/benthic image ghcr.io/shop/api:1.4
```

Pulls the image straight from its registry, read-only, using the `docker login` or `podman login` already on your machine (credential helpers included). No Docker daemon is needed and nothing in the image is run. Every manifest and layer is checked against its digest, and what each layer gave is cached by that digest, so a second image on the same base only reads its own layers (`--no-cache` turns that off). Multi-platform images default to `linux/amd64`; pick another with `--platform linux/arm64`.

A saved image works too, offline: `docker save` or `podman save` archives, OCI layouts, and unpacked root filesystems, with gzip or zstd layers (zstd needs Node 22.15 or later).

```sh
docker save shop/api:1.4 -o api.tar
npx @hardkeel/benthic image api.tar
```

It applies the layers in order (deleted files stay deleted) and reports:

- **System encryption packages** from the Debian, Ubuntu or Alpine package list: OpenSSL, OpenSSH, Java, Go, GnuTLS, NSS and others, with whether that version can do post-quantum key exchange.
- **Encryption built into programs** that no package list shows: OpenSSL compiled in statically or shipped as the app's own `libssl.so`, BoringSSL, AWS-LC, LibreSSL, Mbed TLS, wolfSSL, Libgcrypt, libsodium, liboqs and Rust's ring, found by the version text each library compiles in. A program that links to the system's OpenSSL isn't counted twice.
- **Go programs** built into the image, read for the Go version and modules they were built with. Go 1.24 and later use hybrid ML-KEM by default.
- **Java keystores** (JKS, JCEKS and PKCS #12) left in the image: which entries hold private keys, and the key type and size of the certificates stored with them. No password is ever tried.
- **Settings** in the image: sshd and OpenSSL config, nginx, Apache and HAProxy, host keys and certificates.
- **Package signing keys** the distribution ships (Alpine's keys and the OpenPGP keyrings apt and rpm use), counted by type and size, post-quantum ones included.
- **Your application code and keys or passwords** left in any layer, and secrets set with `ENV` in the image's build history.

It takes the same options as a folder scan, so `--cbom`, `--format sarif` and `--fail-on` work the same way.

## How accurate it is

Measured, and repeatable with one command. On a labeled corpus of 148 findings with many look-alike negatives, it reports 146 of them and nothing wrong. On 14 public repositories at pinned commits, 207 of the 216 findings it reports are right (95.8%), each one labeled by hand. The method, the caveats and every wrong finding are in [docs/ACCURACY.md](docs/ACCURACY.md); run it yourself with `npm run bench` and `npm run bench:real`.

## Checking a release

Every release is built and signed by this repository's release workflow, with npm provenance and Sigstore build attestations for the package, its SBOM and the built Action files. No long-lived signing keys exist. To check one:

```sh
npm audit signatures
gh attestation verify hardkeel-benthic-<version>.tgz --repo Hard-Keel/benthic
```

More in [docs/VERIFYING.md](docs/VERIFYING.md).

## Encryption map

```sh
npx @hardkeel/benthic map
```

Checks more than code, one area at a time, and asks before each one. For every area it says what it will touch, what it reads and what it never does. The answer is no unless you type yes.

- **Code and config:** the same checks as a plain scan.
- **Websites and public services:** the encryption your sites, APIs and SSH servers offer, from about six normal connections each, a quarter second apart. It never logs in or sends attack traffic. It checks only domains you've proved are yours, with one DNS record that covers the domain and everything under it:

  ```sh
  npx @hardkeel/benthic prove example.com
  ```

  Just want to know whether a site offers quantum-safe TLS? `benthic tls example.com api.example.com:8443` makes two ordinary handshakes with each host you name (up to 20) and reports whether hybrid ML-KEM key exchange was agreed, plus the certificate's key. For SSH, name `ssh://git.example.com`: it reads the key exchange and host key methods the server announces before any login, and sends nothing but a client banner. Add `--require-pq` to exit with 1 if any host doesn't offer it, or `--cbom <file>` for the result as a CBOM. It contacts only the hosts you list and sends nothing to Hard Keel.

  Both `benthic map` and `benthic tls` read every certificate a site sends and name any authority in the chain whose own key is ECDSA P-256. Chrome, Edge, Firefox and Apple's devices stop trusting those on March 15, 2027, and a site under one gets a full-page warning from that day. A P-256 key on the site's own certificate isn't the trigger, and neither is a private authority you run yourself.

  `--profile cnsa2` also checks each host against NSA's CNSA 2.0 suite, as NSA's December 2026 advisory asks: TLS 1.3, ML-KEM-1024 key exchange (the SecP384r1MLKEM1024 hybrid), the AES-256 suite, and a certificate key CNSA accepts (RSA-3072 or larger, or P-384, until ML-DSA-87 certificates are available). On TLS 1.3 servers it makes two more handshakes for this. X25519MLKEM768 still counts as post-quantum; it just isn't CNSA 2.0. For SSH it looks for `mlkem1024nistp384-sha384`. It doesn't change any finding.

  Not sure which hostnames you have? `benthic hosts example.com` lists the names under your domain from public certificate logs (crt.sh), including old APIs and staging sites people forget. It reads the public log only and contacts none of the hosts; paste the list into `map` to check them. Add `--all` for names seen only on certificates that expired in the last year, or `--json`.

  For each proved website that answers, `map` also reads its sign-in setup, if it has one, and reports how its tokens are signed: the OpenID Connect discovery document at `/.well-known/openid-configuration` and its signing keys, or SAML metadata if you list the metadata URL (for example `https://adfs.example.com/FederationMetadata/2007-06/FederationMetadata.xml`). RSA and ECDSA signatures are quantum-breakable, and SAML signing certificates tend to live for years, so they rank high. Unsigned tokens (`none`), RSA keys under 2048 bits and SHA-1 signatures are flagged as broken now. Keys hosted on a domain you haven't proved are not fetched.

- **Network and connected equipment:** routers, switches, printers, cameras, storage boxes and smart devices on your own network. For each address it checks whether about 35 common ports answer, reads the title and first words of any web page they serve and the certificate on secure admin pages, and reads the router's list of automatic port forwards (UPnP) if it publishes one. It flags Telnet and plain FTP, open remote desktop, VNC and remote support tools, devices still on their setup page, admin pages without encryption or with the factory certificate, open print ports, camera and recorder ports, unencrypted MQTT, open databases and Docker, AI servers that answer with no sign-in (Ollama, LM Studio, ComfyUI and MLflow), and router forwards from the internet.

  Printers, storage boxes and file servers get a closer look (beta feature: shown in full, and it doesn't lower a grade yet), because they are a way to an office's documents. Benthic asks what they tell any stranger before a sign-in: whether file sharing still accepts SMB 1 or unsigned connections, which folders NFS and rsync list and for whom, a printer's model and firmware, and a QNAP box's firmware date. On a printer's or storage box's front page it follows up to three links to address books, scan-to-folder settings or stored jobs, to see whether they open without a sign-in, and never a link that does something. It reports firmware more than a year and a half old, storage boxes that are under attack and will never be fixed, and ones the router lets the internet reach.

  It never logs in, not even as a guest, tries a password, opens a shared folder, tells equipment to do anything or changes a setting. So it can't say whether a Windows share lets in guests, what a printer's drive still holds or which passwords are saved inside, and the report says so. The Benthic desktop app's network check goes one step further: where a device asks for a password, it tries that model's factory default, once a day at most, and its screen says so before you start.

  Only private address ranges this computer is on (or other segments of your own network that you confirm), at most 1,024 addresses, one connection at a time per device. List fragile equipment, like older industrial or medical controllers, under `exclude` and it's never touched:

  ```json
  "network": { "ranges": ["192.168.1.0/24"], "routed": ["192.168.20.0/24"], "exclude": ["192.168.1.250"] }
  ```

- **This machine, missing security updates:** every installed package on Debian, Ubuntu, Red Hat Enterprise Linux, AlmaLinux, Rocky Linux, SUSE, openSUSE and Alpine is compared with that distribution's own security data, which says exactly which package version carries each fix. Distributions carry fixes back without raising a program's version number, so a tool that compares version numbers calls many updated machines open. On Windows it compares the build with Microsoft's fixed builds, reads what Windows Update already knows is missing (from its own record, without contacting anything), and checks about 20 programs attackers go for, such as browsers, archivers, file transfer servers and backup software.

  Flaws on [CISA's list of known exploited vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) come first. Each finding has the command that installs the fix. It also reports a fixed kernel that waits for a restart, programs still running the old copy of an updated library, and systems that no longer get security fixes. A flaw with no fix yet is counted, and becomes a finding only when attackers use it.

  The list of what is installed never leaves the machine. Benthic downloads one signed list for your release and CISA's list (under 1 MB together) and compares them here, so the download shows only which release was asked for. `--offline` uses the lists from the last run, and `--patch-data <folder>` uses ones you carried over by hand.

  This machine gets a security grade of its own, apart from quantum readiness: F for signs of a break-in, D for a flaw under attack with a fix waiting or a system without fixes, C for other serious problems, B for smaller ones, and A only when nothing was found and every check ran in full. Without the patch lists it gets no grade. The report lists what wasn't judged and why: packages from other makers' repositories, a kernel that didn't come from a package, distributions with no usable list (Amazon Linux, Oracle Linux, Fedora and CentOS Stream), and lists that are out of date.
- **This machine, ways in:** whether people can sign in over SSH or Remote Desktop with only a password, whether root can, and whether a second step is asked. Administrator accounts nobody has used in six months, second root accounts, blank passwords, and groups such as `docker` that amount to root. Which services wait for other machines, and whether the firewall lets them through (`nftables`, `iptables`, `ufw`, `firewalld` and Windows Firewall), including containers that Docker publishes past the firewall. Backup folders and shares that a break-in here could wipe. On Windows also SMB 1, unsigned file sharing, shared folders open to everyone, account lockout and the Guest account.
- **This machine, signs of a break-in:** programs that run with no file behind them, from temporary folders or dressed up as part of the kernel. Scheduled jobs, services and start-up entries that fetch a script unseen, hide what they run or hand a command line to another computer. Libraries loaded into every program, sign-in programs that aren't the ones the system installed, and, on Windows, hidden WMI entries and places Defender was told to skip. Only what honest software never does is called certain. A clean result is no proof, because an intruder with full rights can hide from any program on the same machine, and the report says so.
- **Attack paths:** findings joined into the route an intruder would take, such as "this leaked key signs in to this server, where that account may delete the backups". Two findings are joined only when both name the same key, port, account or folder. A step that depends on something Benthic can't see is marked maybe, and a maybe never changes the grade. The report shows at most three, each with the one change that breaks it. To compare keys, Benthic works out a private key's public half in memory and drops it; no report holds the key or its fingerprint. An AWS key found in your code is asked about in your own AWS account, by its id alone, and is never used to sign in.

### After you fix something

Every security finding gives the exact fix, what it may interrupt and how to undo it. Benthic changes nothing itself. Once you've made a change, run:

```sh
benthic recheck
```

It looks again only where the last `benthic map` run found something, and sorts each finding into one of four:

- **Fixed:** gone, and the check behind it ran as well as it did the first time, with the source that showed the problem.
- **Installed, not running yet:** the update is in, but a program or the kernel still runs the old copy until it restarts.
- **Still open.**
- **Couldn't look again:** a printer that is switched off, a check that needs root or a patch list that couldn't be read isn't counted as fixed.

`--format json` prints it for other tools, and `--fail-on open` ends with an error while anything is left.


  It reads settings, account files and permissions. It never tries a password or writes a file to see whether it could. Run it as root or administrator for the whole picture; without that it says what it couldn't read.
- **This machine, encryption settings:** SSH server settings and host keys, OpenSSL settings, certificates on disk, on Debian-family Linux whether the installed anacron package carried a back door, and on Windows the TLS settings and machine certificate store. Read only. It changes nothing and never reads private key files.

  On a machine that runs a web server, it also looks for what attackers have used and left behind in the break-ins under way since December 9, 2026. On Windows with IIS: whether Microsoft's December 2026 fixes for the .NET Framework (CVE-2026-142748) and IIS (CVE-2026-105519) are installed and the server has restarted, whether it runs a version of Windows Server that gets no fix, scheduled tasks named in published reports of these break-ins, and web folders Microsoft Defender is told to skip. In the web folders of IIS, nginx and Apache: script pages that run whatever a visitor sends them, script pages that look out of place, and database backups, known by how the file begins and not by its name. In `web.config`: machine keys written into the settings, and made-up file endings set to run as ASP.NET pages. Run it as administrator on Windows so it can read which folders IIS serves; without that it says what it couldn't look at. A clean result means none of these signs were found, not that nobody has been in.

Two more parts of the report aren't scans:

- **Who can read your cloud data:** where your Terraform or CloudFormation stores data in cloud storage, databases, disks or backups with keys the provider holds, or with your key in the provider's key service. Those keys protect against a stolen disk, not against the provider, someone working there, or a legal demand made to them. For data no third party should be able to read, it recommends encrypting before upload or keeping the keys in an external key store you hold. Listed as advice, not scored.
- **People and process:** 18 optional yes/no questions about what no scan can see: phishing and social-engineering training, call-back checks on payment and password requests, multi-factor sign-in, admin accounts, leavers, vendor access, default passwords, firmware, printer job storage, guest and payment network separation, containment, sandboxing, cloud keys, backups, a breach plan and logs. Your answers get their own score next to the technical findings. They're saved in `benthic-map/people.json`, kept out of the scope file, and never sent anywhere.

Results get the same readiness grade as a code scan, and are ranked by when to act: broken now, at risk from data recorded now and read later, long-lived signatures, then the rest. Each finding is also rated high, medium or low: internet-facing systems and keys that must stay trusted for years come first, short-lived signatures inside your own systems last. The map is written to `benthic-map/` as `map.html` (a report you can open in any browser and save as a PDF), `map.json`, a CycloneDX CBOM (`map.cbom.json`), the findings as SARIF (`map.sarif.json`, for security tools that read SARIF; code findings point at their file and line) and `activity.log`, which lists every connection and every file read, with the time and the reason. Nothing leaves your machine except the summary below.

For pipelines, save your answers to `benthic.scope.json` when asked, then run `benthic map --scope benthic.scope.json`. It checks only what the file lists. Add `--fail-on broken` to fail the build when anything is broken now.

## Cloud accounts

```sh
npx @hardkeel/benthic cloud --provider aws
```

Reads the encryption settings of your AWS, Azure, Google Cloud or Oracle Cloud account through the provider's own command line tool (`aws`, `az`, `gcloud` or `oci`) and the sign-in already on your machine, including profiles and single sign-on. It makes only list, describe, get and show calls, from a fixed list built into the tool. It never creates, changes or deletes anything, never uses a key, never reads secrets or private keys, and never asks for, stores or sends credentials.

- **AWS:** KMS keys (RSA and elliptic-curve signing and encryption keys, ML-DSA keys), ACM and uploaded IAM certificates (key type, size, expired certificates still in use), and Private CA certificate authorities (including ML-DSA). TLS on Application, Network and Classic Load Balancers (old TLS versions, weak ciphers, plain HTTP with no redirect, and whether key exchange is post-quantum with `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`), API Gateway custom domains and REST APIs (including the post-quantum `SecurityPolicy_TLS13_1_2_PQ_2025_09`), CloudFront (minimum TLS, plain HTTP to viewers or origins), OpenSearch domains and Transfer Family SFTP and FTP servers (SSH algorithms, and post-quantum key exchange with `TransferSecurityPolicy-2025-03`). Encryption in transit and at rest for ElastiCache, RDS, Aurora, Redshift, EFS and MSK, RDS certificate authorities that have expired or expire soon, default EBS encryption, SSH key pair types, and S3 buckets that accept requests without TLS. CloudFront already offers hybrid ML-KEM to browsers, so that's listed as a strength. Who can sign in: whether the root account has a second step or access keys, and which IAM users have a console password with no second step, or one nobody has used in six months. Names and dates only, never a password.
- **Azure:** Key Vault keys and certificates in every vault you can read, storage accounts that accept plain HTTP, App Service and Functions apps (HTTPS only, minimum TLS version, plain FTP for deployments), and Azure Cache for Redis with its unencrypted port open. Settings Azure now enforces itself, like TLS 1.2 on Storage and SQL, aren't reported.
- **Google Cloud:** Cloud KMS keys in every location and key ring, including post-quantum ML-DSA, SLH-DSA and ML-KEM keys, load balancer SSL policies (including front ends left on Google's default policy, which accepts TLS 1.0), load balancer certificates, and Cloud SQL databases that accept unencrypted connections or whose server certificate authority is expiring.
- **Oracle Cloud:** Vault keys in every subscribed region and compartment (RSA and ECDSA keys with their sizes, including keys in an external key manager), Certificates service certificates and certificate authorities (key type, signing algorithm, expired certificates, and imported certificates close to expiry), load balancer listeners that accept TLS 1.0 or 1.1, cipher suites with weak or deprecated ciphers, public listeners on plain HTTP with no redirect, load balancer certificates, and instances whose disk traffic isn't encrypted in transit. Object Storage and block volumes are always encrypted by Oracle, so they aren't reported.

A full AWS account or Oracle Cloud tenancy takes a few minutes, because each region (and, for Oracle Cloud, each compartment) is read separately. Use `--region` to check fewer, and `--compartment` for Oracle Cloud.

```sh
benthic cloud --provider aws --profile prod --region us-east-1,us-west-2
benthic cloud --provider aws,azure,gcp --cbom cloud.cbom.json --report cloud-report.md --html cloud.html
benthic cloud --provider gcp --project my-project --format sarif --output cloud.sarif.json
benthic cloud --provider oci --profile audit --region us-ashburn-1,eu-frankfurt-1
```

| Option | What it does |
| --- | --- |
| `--provider aws,azure,gcp,oci` | Which accounts to read. Required |
| `--profile <name>` | AWS or Oracle Cloud profile. Default: your default profile |
| `--region <list>` | AWS or Oracle Cloud regions. Default: every region enabled for the account |
| `--subscription <list>` | Azure subscriptions. Default: the current one |
| `--project <list>` | Google Cloud projects. Default: the current one |
| `--location <list>` | Google Cloud KMS locations. Default: all |
| `--tenancy <ocid>` | Oracle Cloud tenancy. Default: the `tenancy` line of the profile in your OCI config file, the only line read |
| `--compartment <list>` | Oracle Cloud compartments. Default: the root and every active one below it |
| `--html <file>` | Write the report as HTML, ready to save as a PDF |

`--cbom`, `--report`, `--format`, `--output`, `--fail-on broken` and `--offline` work as they do for a code scan. Results get the same tiers and high, medium and low ratings as `map`. You can also add cloud accounts to `benthic map`, which asks first, or to a scope file:

```json
"cloud": { "aws": { "profile": "prod", "regions": ["us-east-1"] }, "azure": { "subscriptions": ["..."] }, "gcp": { "projects": ["my-project"] }, "oci": { "profile": "audit", "regions": ["us-ashburn-1"] } }
```

`--profile` and `--region` go to AWS or Oracle Cloud, so check the two in separate runs when you set either one. For an Oracle Cloud sign-in made with `oci session authenticate`, set `OCI_CLI_AUTH=security_token` first.

Nothing about your account leaves your machine. The anonymized summary holds only rule ids and algorithm names, never account ids, ARNs, resource names or regions.

### Read-only permissions

AWS: attach this policy to the role or user you sign in with. The AWS-managed `ReadOnlyAccess` policy also covers it. Checking who you're signed in as needs no permission. A KMS key whose key policy doesn't allow IAM access is listed as not checked. Reading an uploaded certificate returns only the public certificate, never its private key.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "BenthicReadOnly",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeRegions",
        "ec2:GetEbsEncryptionByDefault",
        "ec2:DescribeKeyPairs",
        "kms:ListKeys",
        "kms:ListAliases",
        "kms:DescribeKey",
        "acm:ListCertificates",
        "acm-pca:ListCertificateAuthorities",
        "iam:GetAccountSummary",
        "iam:ListUsers",
        "iam:GetLoginProfile",
        "iam:ListMFADevices",
        "iam:GetAccessKeyLastUsed",
        "iam:ListAccessKeys",
        "iam:ListAttachedUserPolicies",
        "iam:ListGroupsForUser",
        "iam:ListAttachedGroupPolicies",
        "iam:ListServerCertificates",
        "iam:GetServerCertificate",
        "elasticloadbalancing:DescribeLoadBalancers",
        "elasticloadbalancing:DescribeListeners",
        "elasticloadbalancing:DescribeSSLPolicies",
        "elasticloadbalancing:DescribeLoadBalancerPolicies",
        "cloudfront:ListDistributions",
        "apigateway:GET",
        "es:ListDomainNames",
        "es:DescribeDomains",
        "elasticache:DescribeReplicationGroups",
        "elasticache:DescribeCacheClusters",
        "rds:DescribeDBInstances",
        "rds:DescribeDBClusters",
        "redshift:DescribeClusters",
        "elasticfilesystem:DescribeFileSystems",
        "kafka:ListClustersV2",
        "transfer:ListServers",
        "transfer:DescribeServer",
        "transfer:DescribeSecurityPolicy",
        "s3:ListAllMyBuckets",
        "s3:GetBucketPolicy"
      ],
      "Resource": "*"
    }
  ]
}
```

`apigateway:GET` covers only reads. API Gateway has no narrower read permission.

Azure: `Reader` on the subscription and `Key Vault Reader` on the vaults (or, for vaults using access policies, Get and List on keys and certificates). Reader can't see app settings or connection strings, and the tool doesn't ask for them.

Google Cloud: `roles/cloudkms.viewer`, `roles/compute.viewer` and `roles/cloudsql.viewer` on the project.

Oracle Cloud: a group with these policy statements, or the single statement `Allow group BenthicReaders to read all-resources in tenancy`:

```
Allow group BenthicReaders to inspect tenancies in tenancy
Allow group BenthicReaders to inspect compartments in tenancy
Allow group BenthicReaders to read vaults in tenancy
Allow group BenthicReaders to read keys in tenancy
Allow group BenthicReaders to read leaf-certificate-family in tenancy
Allow group BenthicReaders to read certificate-authority-family in tenancy
Allow group BenthicReaders to read load-balancers in tenancy
Allow group BenthicReaders to inspect instances in tenancy
```

`read keys` shows each key's algorithm and size. It doesn't allow using a key or exporting it.

If a permission is missing, that service is listed as not checked and the rest still runs.

## Leaving out findings you've reviewed

Add a `.benthic-ignore` file to the scanned folder:

```
# a check everywhere
rule:py-weak-hash
# a folder or a file
legacy/
tools/migrate.py
# one check in one file
src/hash.py:py-weak-hash
```

A leaked key or password can only be left out by naming its file, never by check or folder alone.

The ignore file arrives with the code, so the scan says how many findings it hid, and how many of those were leaked keys, in the text output, `--format json` (`suppressed`), SARIF (`runs[0].properties.suppressed`) and the migration report. Review changes to `.benthic-ignore` the way you review code. To scan changes from people you don't know, add `--no-repo-config`, and keep your own ignore file outside the code with `--ignore-file`.

A file or folder the scan can't read, such as one with no read permission, is skipped and the rest is still scanned. The scan says how many it skipped and names them: at the end of the text output, on stderr for other formats, in `--format json` (`skipped`), in SARIF as warnings on the run (`runs[0].invocations[0].toolExecutionNotifications`), and in the migration report. `benthic evidence` lists them in the pack.

For `benthic map`, the same file in the folder you run it from can accept a known leftover on a website or this machine, for example a setting your host won't let you change:

```
# one check on one site
example.com:443:web-tls-static-rsa
# everything on one site, any port
legacy.example.com
```

Accepted items still appear in the report, in their own section, but don't count toward the score.

## Your own policy

Put a `.benthic.yml` at the top of the repository, or pass `--policy <file>`:

```yaml
name: Acme encryption policy
deny: [SHA-1, 3DES, RSA-1024]   # not allowed anywhere, in findings or the inventory
min-key-size:
  RSA: 3072
  AES: 256
allow:                          # agreed exceptions, each with a reason
  - path: legacy/**
    algorithm: RSA
    reason: The payments partner only takes RSA until its 2027 upgrade
    expires: 2027-06-30
severity:                       # by algorithm or rule id
  MD5: critical
fail: true                      # same as --fail-on policy
```

Each break of the policy is listed with its file and line. An exception past its `expires` date stops counting and is reported, and so is an exception that no longer matches anything. A policy changes severities in the report, SARIF, SonarQube and JSON output, but never the grade, which is the same for everyone. A mistake in the file stops the run with exit code 2 and the line it's on.

## Evidence for a compliance review

```
benthic evidence . --scope scope.yml --out crypto-inventory
```

Writes a cryptographic inventory for a review such as PCI DSS 12.3.3: every protocol version, cipher suite and encryption method in use, the strong ones too, not only the problems. Each row has its system, whether that system handles cardholder data, a purpose, where it was seen (file and line, live host or cloud account), and how it holds up today and against a quantum computer, with the source for that rating (NIST SP 800-52r2, RFC 8996 and the like). There's no grade.

- **Cipher suites are expanded.** An OpenSSL cipher string like `HIGH:!aNULL:!MD5` is turned into the suites it actually enables, and so is a named cloud policy, like `ELBSecurityPolicy-TLS13-1-2-2021-06` or `AppGwSslPolicy20220101`. Settings are read from nginx, Apache, HAProxy, sshd and ssh config, Terraform and CloudFormation, Kubernetes ingress annotations, and Node, Go, Java and Python code.
- **Live checks.** For each host the scope names, it makes read-only handshakes, one at a time, to list every TLS version and suite the server accepts and its certificate's issuer and expiry. An `ssh://` host, or port 22, lists every SSH algorithm offered. `--no-live` skips them. A saved `benthic cloud --format json` result can be added with `--cloud`.
- **The scope is yours.** `--scope` names which folders, hosts and cloud accounts make up each system. It's never read from the scanned folder by itself, and `.benthic-ignore` isn't read either, so nothing in the code can quietly hide a finding. What's found outside the scope goes in an appendix, not the inventory.
- **Ready for review.** The pack has a review record (reviewer, role, date, a decision for each weak or legacy item, next review due and a signature line), a plan for when an algorithm breaks, a table of how it lines up with 12.3.3 and notes on 4.2.1, 4.2.1.1 and 3.6/3.7. Pass last year's `crypto-inventory.json` with `--baseline` to list what changed. Leaked keys go in their own appendix, masked.
- **Proof of what was scanned.** The commit, whether it had uncommitted changes, the rules version and date, the hash of the scope file, and a `manifest.sha256` of the three files written.

It writes `crypto-inventory.md`, `.csv` and `.json`. `--fail-on weak` exits with 1 when anything in scope is rated weak. Nothing is sent to Hard Keel. The pack is input to your own review; it is not an assessment by a QSA or a Report on Compliance. Run `benthic evidence --help` for a scope file example.

## Scheduled audits and watch

```
benthic audit                 # run the jobs in benthic.watch.yml once
benthic watch                 # stay idle and re-run a job when its files change
benthic audit schedule        # a systemd timer or cron line for benthic audit
```

`benthic.watch.yml` lists what to check on a server: folders, live hosts, container images and evidence packs. Each run is kept in a dated folder, signed by a key made on this machine, and lists what's new and gone since the last run. `benthic audit verify <run folder>` checks that nothing in it changed since. Both run on your machine with no account and send nothing but the anonymized summary you can turn off. Run `benthic audit --help` for an example config.

With a license key from the [paid plan](https://hardkeel.com/benthic) saved (`benthic license key <key>`), Hard Keel adds its own signature on each run, keeps your history encrypted with a key only your license unlocks, and fills the Benthic inbox (`benthic alerts`) with what changed, new advisories that match the server and each month's signed statement. For that, Benthic sends the run's manifest hash, counts by risk and one-way hashes, never paths, code, keys or readable names. Advisories are matched on the server itself; Hard Keel learns only which advisory matched and how many items.

## Comparing two inventories

```
benthic diff before.cbom.json after.cbom.json
```

Lists the encryption methods and libraries added, removed and changed (risk, version, properties or where they're used) between two CycloneDX CBOMs, from this tool or any other. Assets are matched on their OID plus parameter set or curve, so two tools that name the same algorithm differently (`ML-DSA-65` and `ML-DSA (FIPS 204)`) still line up; names are only compared when an asset has no OID. Between two tools, a field only one of them writes isn't counted as a change. Add `--format json` for the full result, and `--fail-on added,removed,changed,new-risk` to fail CI. `new-risk` fails only when something weak or quantum-breakable was added or got worse.

## How findings are traced

A constant is followed from where it's set to where it's used, in the same file or in another file that imports it. A value passed into a function is followed to the call inside it, up to three calls deep, and a default value counts when a caller leaves the argument out. Calls from tests, examples and docs don't count. A traced finding shows the lines it came through:

```
  python/digest.py:5  MD5 hash
    from python/accounts.py:3  LEGACY_HASH = "md5"
    from python/accounts.py:7  password_digest() is called with algo = "md5"
```

In SARIF the same lines are related locations and a code flow, and in SonarQube they're secondary locations. This is not full data-flow analysis: values built at run time, kept in objects, or reached through dynamic dispatch are not followed.

## Anonymized sharing

We share anonymized, aggregated usage stats about how our checks perform and what kinds of encryption they find, to improve our products. It never includes your code, keys, files, server names, IP addresses or company name. You can turn this off at any time, or run fully offline.

**In CI pipelines nothing is sent.** When `CI` or `GITHUB_ACTIONS` is set, the scan makes no outbound call unless you turn sharing on with `BENTHIC_SHARING=on`. A build that must not call out to anything it hasn't approved can run the scan as is.

Everything is rounded into bands and tied to a random ID that links to nothing. Industry and company size are optional, and asked once. To see exactly what a run sends, run `benthic config show-shared`. Details: [hardkeel.com/privacy](https://hardkeel.com/privacy/).

| Command | What it does |
| --- | --- |
| `benthic config show-shared` | Shows exactly what the last run sent, or would have sent |
| `benthic config sharing off` | Turns sharing off (or set `BENTHIC_SHARING=off`) |
| `BENTHIC_SHARING=on` | Turns sharing on in a CI pipeline, where it is off by default |
| `--offline` | Sends nothing at all (or set `BENTHIC_OFFLINE=1`, or `benthic config offline on`) |
| `BENTHIC_NO_UPDATE_CHECK=1` | Turns off the new-version note |

`DO_NOT_TRACK=1` is respected too.

### New-version note

At most once a day, while a scan runs at your terminal, Benthic asks the npm registry which version of `@hardkeel/benthic` is newest. If a newer one is out, it prints one line at the end saying so and how to update. The request is a plain read of the registry's public page for the package and carries nothing about you, your machine or your code. It's skipped in CI, offline, for `--format` output other than text, when output isn't going to a terminal, and when `BENTHIC_NO_UPDATE_CHECK=1` is set. It never waits more than a quarter of a second at the end of a run.

## SARIF and CycloneDX

Results drop into the security tools you already use.

**SARIF 2.1.0** (`--format sarif`) for GitHub code scanning and any tool that reads SARIF.

- One rule per kind of problem, with ids that stay the same from run to run, like `weak-now/md5-hash`, `quantum-vulnerable/rsa-key` or `secret/aws-access-key`.
- Each rule carries a `security-severity` score, so code scanning sorts alerts into Critical, High, Medium and Low. Anything to fix now (weak encryption, exposed settings, leaked keys) is an error. Encryption quantum computers will break is a warning, scored Medium or lower, so it lands in the plan rather than ahead of what is broken today.
- Rules have help text with the fix. Paths are relative to the repository root, even when you scan a subfolder, and each result has a fingerprint that survives lines moving.
- `benthic map` also writes `map.sarif.json`. Code findings point to files and lines; findings on websites, network equipment and this machine name the site, address or setting instead. GitHub code scanning only shows results tied to a file, so upload the code scan's output there.

**CycloneDX 1.6 CBOM** (`--cbom <file>`, or `--format cyclonedx` to print it) for Dependency-Track and other CycloneDX tools.

- Every encryption method in use is a cryptographic asset, not only the ones to fix, with its primitive, key size or parameter set, what it's used for, its object identifier where one applies, its NIST quantum security level (0 means no protection against a quantum attacker), and every file and line or host where it was seen.
- Every TLS version in use is a protocol asset with the cipher suites it allows, by name and code, and SSH is one asset with its key exchange, cipher, MAC and host key algorithms. TLS and SSH findings are protocol assets of the right type. Certificate problems, like an expired certificate, are findings, not encryption methods, so they stay out of the inventory.
- Certificates and public keys found in files or on websites are their own assets, with subject, issuer, validity dates, signature algorithm and key, linked to the algorithm they use. Curves and classical security levels are listed too.
- Post-quantum encryption already in use (ML-KEM, ML-DSA, SLH-DSA and hybrids) is marked `quantum-safe`, so the inventory shows progress as well as problems.

**SonarQube** (`--format sonar`) in SonarQube's generic external issue format, read by SonarQube Server 10.3 and later and SonarQube Cloud. Point `sonar.externalIssuesReportPaths` at the file:

```
benthic . --offline --format sonar --output benthic.sonar.json
sonar-scanner -Dsonar.externalIssuesReportPaths=benthic.sonar.json
```

Each kind of problem is its own rule, with severity and impact set from ours (critical is Blocker, high is High, and so on), an effort estimate, and traced lines as secondary locations. This uses SonarQube's own import, so there's no plugin to install.

SARIF and CycloneDX output are checked against the official SARIF 2.1.0 and CycloneDX 1.6 schemas.

## In GitHub Actions

```yaml
- uses: actions/checkout@v4
- uses: Hard-Keel/benthic@v1
  id: scan
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: ${{ steps.scan.outputs.sarif }}
```

The migration report goes to the job summary. The scan runs once and the step fails with the scanner's own exit code. For pull requests from forks, set `repo-config: false` so the ignore file and policy in the change aren't used, and `ignore-file:` to point at a trusted one. Code scanning results need a public repository or GitHub Advanced Security, and the job needs `security-events: write`. A complete workflow, with a weekly scan and the encryption inventory saved as an artifact, is in [docs/examples/code-scanning.yml](docs/examples/code-scanning.yml). Nothing is sent from a pipeline unless you set `BENTHIC_SHARING: on` in the job's `env`.

## Contributing

Bug reports, false positives, rule requests and ideas are welcome as [issues](https://github.com/Hard-Keel/benthic/issues/new/choose). Hard Keel writes every line of the scanner, so pull requests from outside the team aren't accepted. See [CONTRIBUTING.md](CONTRIBUTING.md).

## On every pull request

The [Benthic app for Windows](https://hardkeel.com/benthic/) runs the same checks on pull requests. Sign in to GitHub from the app, pick your repositories, and it posts one comment and a pass or fail mark on each change. Pressing Check now is free on any repository. Automatic checks are free for public repositories under an OSI-approved open source license; other repositories get a 14-day free trial, then need [Benthic monitoring](https://hardkeel.com/benthic/#pricing).

Built by [Hard Keel](https://hardkeel.com). Questions: contact@hardkeel.com. Security reports: security@hardkeel.com.

## License

Source available under the PolyForm Shield License 1.0.0 ([PolyForm-Shield-1.0.0](LICENSE)). You can read, build and audit every line, and use the scanner on your own code and systems, at work too. The one thing it rules out is using it, or something built from it, to compete with Hard Keel: offering a product that competes with the scanner or with anything Hard Keel offers using it.

What the scanner makes for you (reports, CBOMs, SARIF files, badges and plans) is yours to use however you want. The license covers the scanner's code only.

Versions 0.7.0 and earlier were released under the Apache License 2.0 and stay under it.

Copyright 2026 Hard Keel ([hardkeel.com](https://hardkeel.com)).
