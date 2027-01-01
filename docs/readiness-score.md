# Hard Keel quantum readiness score

Method version 2. Published by Hard Keel under CC BY 4.0, so anyone may use, cite or adapt it with credit.

The score answers one question about a code repository: how much of its encryption is ready for the move to post-quantum methods, and what is left to do first. It gives a grade from A+ to F and a score from 0 to 100. The code that computes it is `src/score.ts`, source available under the PolyForm Shield License (PolyForm-Shield-1.0.0), so anyone can check a grade by running the free command-line scanner.

## What it measures

The scanner reads source code and infrastructure config in the repository. It finds four kinds of problem, and notes post-quantum encryption that is already in use.

| Category | What counts | Why |
| --- | --- | --- |
| Leaked keys and passwords | Private keys, cloud and API tokens, passwords in code and config | Usable by anyone who reads the repository, today |
| Weak encryption | MD5, SHA-1, DES, 3DES, RC4, ECB mode, DSA, RSA under 2048 bits, Diffie-Hellman groups 22 to 24, pairing-based curves such as BLS12-381 and BN254, SIKE, TLS 1.0 and 1.1, weak cipher suites | Already broken or no longer approved |
| Exposed settings | Public storage, open admin or database ports, encryption at rest off, unencrypted traffic, certificate checks off | Exposes data without any quantum computer |
| Quantum-breakable key exchange | RSA encryption, ECDH, X25519, X448, Diffie-Hellman | Traffic recorded today can be decrypted once a large quantum computer exists |
| Quantum-breakable signatures | RSA signatures, ECDSA, Ed25519, Ed448 | Can be forged once a large quantum computer exists, but not in hindsight |

An RSA or elliptic-curve key whose use the scanner can't tell from the line counts in the stricter of the two: RSA keys as key exchange, elliptic-curve keys as signatures.

Test code, test vectors, fixtures, examples and documentation are left out of the score, the same way they are left out of pull request checks. What counts is the code that ships.

## The dates behind it

[NIST's transition timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines) of December 30, 2026 end elliptic curves under 384 bits, such as P-256 and Ed25519, for new use after 2027. RSA, Diffie-Hellman and the larger curves are deprecated after 2028 and planned to end after 2032. That page replaces the 2030 and 2035 dates of IR 8547. US federal policy asks for post-quantum key establishment on high-value systems by the end of 2030 and signatures by the end of 2031.

The score turns that into three due dates:

- **Now:** leaked keys, weak encryption and exposed settings.
- **By the end of 2027:** P-256, Ed25519, X25519 and other elliptic curves under 384 bits, for key exchange and signatures.
- **By the end of 2032:** RSA, Diffie-Hellman, P-384 and larger curves.

Within each date, key exchange comes first, because of "record now, decrypt later". X25519 isn't on NIST's page, since it was never one of NIST's approved curves. The method counts it with P-256. A hybrid such as X25519MLKEM768 isn't on either date: NIST lets an old method stay as one half of a pair when the other half is approved.

## How the score is computed

1. **Group.** Findings are grouped by category and algorithm (or setting). Ten files that all use ECDH are one group, not ten problems.
2. **Base points.** Each group takes points off a starting score of 100.

   | Category | Points per group |
   | --- | --- |
   | Leaked key or password | 25 |
   | Weak encryption | 10 if high severity (DES, RC4, ECB, DSA, short RSA, old Diffie-Hellman groups, pairing-based curves, SIKE, old TLS), 6 otherwise (MD5, SHA-1) |
   | Exposed setting | 12 critical, 8 high, 5 medium, 2 low |
   | Quantum-breakable key exchange | 5 |
   | Quantum-breakable signature | 2 |

3. **Use multiplier.** A group used in more places counts more, but not without limit: points × (1 + 0.25 × log2(uses)), at most double. One use counts once, 4 uses count 1.5 times, 16 or more count twice.
4. **Migration credit.** If the repository already uses post-quantum key exchange (ML-KEM, or a hybrid such as X25519 + ML-KEM-768), quantum-breakable key exchange counts half. The same applies to signatures when ML-DSA, SLH-DSA or FN-DSA is in use. NIST allows hybrids, so moving to one is real progress.
5. **Category caps.** No category can take off more than its cap, so one area cannot hide every other.

   | Category | Cap |
   | --- | --- |
   | Leaked keys and passwords | 50 |
   | Weak encryption | 30 |
   | Exposed settings | 30 |
   | Quantum-breakable key exchange | 20 |
   | Quantum-breakable signatures | 8 |

6. **Score.** 100 minus the capped total, rounded to a whole number, never below 0.

## How the grade is set

The grade comes from the score, then is held down by the most serious problem left.

| Score | Grade from score |
| --- | --- |
| 90 to 100 | A |
| 75 to 89 | B |
| 60 to 74 | C |
| 40 to 59 | D |
| 0 to 39 | F |

| While there is any... | Best grade | Why |
| --- | --- | --- |
| Program a stranger planted, or page that runs what strangers send | F | Somebody else may already be in |
| Leaked key or password | D | Usable by anyone who reads it |
| Hole that hands over the machine or its keys, poisoned packages included | D | One step from a stranger having everything |
| Weak encryption or exposed setting | C | Breakable or reachable today |
| Key exchange on a curve under 384 bits (X25519, P-256) with no post-quantum half | C | Recorded today, opened later. Nothing can take the recording back |
| Certificate authority of your own on a curve under 384 bits | C | What it signs is trusted for years |
| Key exchange or encryption with RSA, Diffie-Hellman or a larger curve | B | Recordable too, but as far as is publicly known only a quantum computer opens it |
| Certificate authority of your own on RSA or a larger curve | B | Often trusted past 2032 |
| Signing on a curve under 384 bits, certificates included | B | A forgery only works from the day somebody can make one |
| Any other quantum-breakable signature | A | Due by the end of 2032 |

**A+** is for repositories with nothing left to fix that already use post-quantum encryption.

So TLS with X25519 alone is a C, and the hybrid X25519MLKEM768 lifts it. P-256 or Ed25519 signatures then hold it at B until they move to ML-DSA. P-384 or RSA of 3072 bits is a stopgap that lifts them to A until 2032.

Some uses of those small curves don't hold the grade:

- **Checking signatures.** NIST keeps allowing it for signatures already made, and the fix starts with whoever signs. Until they move, a forged signature could fool the code that checks it too.
- **One half of a pair.** An old method and a post-quantum one in the same file. For signing, that keeps the A. For key exchange, it lifts the C to a B, because older clients may still use the old half alone.
- **An SSH host key kept beside a post-quantum one,** while older clients catch up.

An expired certificate lying in a file costs points and holds nothing either, because it opens nothing by itself. One that a live server still sends counts as weak.

A line that names a signing method without saying whether it signs counts as signing, unless everything else in the project only checks. The scanner can't see how long a signature has to be trusted. If yours is on software, contracts or devices that last for years, treat a B as a C.

## What the grades assume, and what nobody knows yet

Two threats set these grades, and neither has a date. This is what was public on December 31, 2026.

- **Quantum computers.** None can break this encryption today. One [forecast from June 2026](https://arxiv.org/abs/2606.14484) gives about a 1 in 6 chance by 2035, somewhere between 8 and 24 in 100, and about 3 in 10 by 2040. Its authors call it a forecast, not a prediction. Estimates of the machine needed keep shrinking.
- **New mathematics from AI labs.** On [December 30, 2026](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography) US agencies said discoveries by AI labs put some of today's public-key encryption at risk. They asked for DSA, old Diffie-Hellman groups and pairing-based curves to be replaced at once, and for curves other than P-384 and P-521 to move quickly. They had also said it was no immediate and widespread threat. The work isn't published, so nobody outside knows how much weaker these curves are, what an attack costs, or whether anyone else can repeat it. No public attack on a 256-bit curve exists. [Mozilla](https://blog.mozilla.org/en/mozilla/post-quantum-transition/) plans as if well-funded states could now reach at least one widely used method.

That is why recordable key exchange on small curves is a C and not an F: the risk is real, its size is unknown, and the fix is available now. Signing on them is a B because a forgery can't reach back in time.

These grades will move with the evidence. A published attack on 256-bit curves would lower them, and a new method version would say so. Evidence that the risk is smaller would raise them.

## Worked example

A repository with RSA-1024 in one file, AES in ECB mode in one file, and ECDH on P-384 in one file:

| Group | Points |
| --- | --- |
| RSA-1024 (weak, high) | 10 |
| ECB mode (weak, high) | 10 |
| ECDH on P-384 (key exchange) | 5 |
| **Total** | **25** |

Score 75, which is a B from the score, held to **C** by the weak encryption. Replace the short RSA key and ECB mode and it becomes a B at 95.

## The badge

The free command-line scanner writes the badge as a file: `npx @hardkeel/benthic --badge quantum-readiness.svg`.

Commit that file to show the grade in your README, and refresh it with a scheduled job if you want it current. The badge shows only the grade and score.

## What the score does not cover

- Compiled dependencies, running services, certificates in use and hardware. A library the code calls may still negotiate quantum-breakable key exchange.
- Whether a use is reachable or matters. The scanner matches patterns line by line; it does not follow data flow.
- Intent. Libraries that implement legacy algorithms on purpose, for compatibility, score low. The score describes what the code contains.

A self-run score is a self-assessment. Pattern matching can be gamed by anyone who controls the code, so treat a badge as the owner's own claim.

## Versioning

Every score names its method version. Weights, caps and thresholds change only in a new version, published here with a changelog, and old versions stay available so a past score can always be reproduced.

### Changelog

- **v2 (January 2027):** grades follow what an attacker can do and when. Key exchange on a curve under 384 bits with no post-quantum half holds the grade at C, signing on one at B, and an authority of your own at C or B. A hole that hands over the machine holds it at D, and a planted program at F. Pairing-based curves count as weak. Points, category caps and thresholds are unchanged. Scanner 1.4.0 and earlier compute v1.
- **December 30, 2026:** NIST's new dates put in, and Diffie-Hellman groups 22 to 24 counted as weak. Weights, caps and thresholds are unchanged, so the method is still v1.
- **v1 (November 2026):** first version, aligned with the final NIST IR 8547.
