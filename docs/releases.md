# Releases and verification

jita publishes immutable, attested releases with multi-architecture container images and `jita` CLI binaries.

## Release artifacts

Each release includes:

- **Container image:** `ghcr.io/axolotlcloud/jita:X.Y.Z` (also tagged `X.Y` when it is the highest release in that series) for `linux/amd64` and `linux/arm64`. The image holds both `jita-controller` and `jita-web`. Pin `ghcr.io/axolotlcloud/jita@sha256:...` using the digest from the release notes for an immutable reference.
- **CLI binaries:** `jita-<os>-<arch>` for Linux and macOS on `amd64` and `arm64`, with SHA-256 checksums in `checksums.txt`, attached to the [GitHub release](https://github.com/axolotlcloud/jita/releases).

### Installing the CLI

```sh
curl -fsSLO https://github.com/axolotlcloud/jita/releases/latest/download/jita-linux-amd64
curl -fsSLO https://github.com/axolotlcloud/jita/releases/latest/download/checksums.txt
sha256sum --check --ignore-missing checksums.txt
install -m 0755 jita-linux-amd64 ~/.local/bin/jita
```

You can also build the CLI from source with Go (`go build ./cmd/jita`) or Nix (`nix build .#jita`).

### Building the container image

`docker-bake.hcl` defines the multi-architecture container image holding `jita-controller` and `jita-web`, and the release workflow builds from the same file. Build for `linux/amd64` and `linux/arm64` with [Docker Buildx Bake](https://docs.docker.com/build/bake/) (with no output set, the result stays in the build cache):

```sh
docker buildx bake
```

Load a single-platform image into the local Docker image store:

```sh
docker buildx bake --set default.platform=linux/amd64 --set default.tags=jita:dev --load
```

## Verifying releases

Release artifacts are built and attested by the shared workflows in [`axolotlcloud/workflows`](https://github.com/axolotlcloud/workflows) using [GitHub Artifact Attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations). Each release publishes SLSA build provenance for the multi-arch container image, CLI binaries, and `checksums.txt`, plus an SPDX SBOM attestation for the container image.

Verify the container image (pinned by the digest from the release notes) and its SPDX SBOM with the [GitHub CLI](https://cli.github.com/):

```sh
gh attestation verify oci://ghcr.io/axolotlcloud/jita@sha256:<digest> \
  --repo axolotlcloud/jita \
  --signer-workflow axolotlcloud/workflows/.github/workflows/container-image.yaml

gh attestation verify oci://ghcr.io/axolotlcloud/jita@sha256:<digest> \
  --repo axolotlcloud/jita \
  --signer-workflow axolotlcloud/workflows/.github/workflows/container-image.yaml \
  --predicate-type https://spdx.dev/Document/v2.3
```

Verify a downloaded CLI binary or `checksums.txt`:

```sh
gh attestation verify jita-linux-amd64 \
  --repo axolotlcloud/jita \
  --signer-workflow axolotlcloud/workflows/.github/workflows/go-binaries.yaml
```

GitHub also attests each immutable release: the tag, its commit, and the attached assets. Verify that a downloaded file belongs to a release:

```sh
gh release verify-asset vX.Y.Z jita-linux-amd64 --repo axolotlcloud/jita
```

## Release process

[axolotlcloud/releases](https://github.com/axolotlcloud/releases) runs [release-please](https://github.com/googleapis/release-please) for jita from the Conventional Commits on `main`, using `release-please-config.json` and `.release-please-manifest.json`. After each push to `main`, the `request-release` job in `.github/workflows/ci.yaml` asks it to open or update a release pull request that bumps the version, updates `CHANGELOG.md`, updates the version in `flake.nix`, and updates the image tags in `deploy/controller/kustomization.yaml` and `deploy/web/kustomization.yaml`, and the release refs in `README.md`.

While jita is below `1.0.0`, `feat` commits bump the minor version and `fix` commits bump the patch version. Once the release pull request is merged, the next `release-please` run creates the `vX.Y.Z` tag and a draft GitHub release. Nobody tags releases by hand.

Releases are immutable: once published, their tag and assets cannot change. The tag push triggers `.github/workflows/release.yaml`, which builds from the tag's commit, attaches the assets to the draft, and publishes it only if it is still a draft and its assets match the files that run built.

Releases build one at a time. If a run fails, the release stays a draft until a re-run succeeds, and every `axolotlcloud/releases` run fails jita's job once a draft is more than two hours past creation. Re-run the failed workflow, or run `release.yaml` manually with the tag if none started; do not delete the draft, because `release-please` will not create it again.
