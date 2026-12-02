# Checking that a release is ours

Every release from 0.6.0 on is built and signed by the release workflow in this repository, from the tagged commit, with no long-lived keys. You can check that what you downloaded or installed came from that workflow and that nothing changed it on the way.

Signing uses [Sigstore](https://www.sigstore.dev/) through GitHub's build attestations: each signature is made with a short-lived certificate tied to the workflow run, and recorded in a public transparency log. There is no signing key for anyone to steal.

What is signed, for each version:

| File | Where you get it | Signed with |
|---|---|---|
| `hardkeel-quantum-scan-<version>.tgz` | npm, and the GitHub release | npm provenance, and build provenance |
| `sbom.cdx.json` (CycloneDX SBOM of the package) | the GitHub release | build provenance, and bound to the package as an SBOM attestation |
| `SHA256SUMS` | the GitHub release | lists the SHA-256 of the two files above |
| `dist/*.js` (what the GitHub Action runs) | this repository at the tag | build provenance |

## From npm

```
npm install @hardkeel/quantum-scan
npm audit signatures
```

`npm audit signatures` checks the registry signature and the provenance statement of every installed package. For this one it confirms the package was built by `release.yml` in `Hard-Keel/quantum-scan-cli` from the tagged commit. The npm page for the package shows the same under "Provenance".

## From the GitHub release

You need the GitHub CLI (`gh`), signed in to any account.

```
gh release download v0.6.0 --repo Hard-Keel/quantum-scan-cli
sha256sum -c SHA256SUMS
gh attestation verify hardkeel-quantum-scan-0.6.0.tgz --repo Hard-Keel/quantum-scan-cli \
  --signer-workflow Hard-Keel/quantum-scan-cli/.github/workflows/release.yml
gh attestation verify hardkeel-quantum-scan-0.6.0.tgz --repo Hard-Keel/quantum-scan-cli \
  --predicate-type https://cyclonedx.org/bom
```

The first `verify` checks the build provenance: which repository, workflow, commit and tag built the file. The second checks that the SBOM attached to the release is the one signed for that package. Use the version you downloaded in place of `0.6.0`.

## The GitHub Action

The Action runs the built files in `dist/`, which are committed with the source. The release workflow rebuilds them from source and stops if they differ from what is committed, then signs them. To check the copy your workflow runs:

```
git clone --depth 1 --branch v0.6.0 https://github.com/Hard-Keel/quantum-scan-cli
gh attestation verify quantum-scan-cli/dist/cli.js --repo Hard-Keel/quantum-scan-cli
```

To be sure your workflows run exactly the signed code, pin the Action to the commit of a release tag rather than the tag itself:

```yaml
- uses: Hard-Keel/quantum-scan-cli@<full commit SHA of the tag> # v0.6.0
```

## Without the GitHub CLI

The attestations are standard Sigstore bundles, listed on the repository's Attestations page and downloadable with `gh attestation download`. Any Sigstore client can check them. The certificate must be issued by `https://token.actions.githubusercontent.com` to the workflow `Hard-Keel/quantum-scan-cli/.github/workflows/release.yml` running on a `refs/tags/v…` ref.

## When a release was made

Each release page carries `SHA256SUMS.ots`, an [OpenTimestamps](https://opentimestamps.org/) proof that `SHA256SUMS`, and so every file it lists, existed on the day it was released. The proof is anchored in the Bitcoin blockchain, so it doesn't depend on GitHub or on Hard Keel. To check it:

```
pip install opentimestamps-client
ots verify SHA256SUMS.ots -f SHA256SUMS
```

The source itself is stamped the same way on every change to `main`, with the proofs kept on the repository's `timestamps` branch.

## If a check fails

Don't use the file. Email security@hardkeel.com with the file name, where you got it, and the command's output.
