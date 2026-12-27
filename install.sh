#!/usr/bin/env bash
set -euo pipefail

repo="${AMMIT_REPOSITORY:-SNellerz/Ammit}"
install_dir="${AMMIT_INSTALL_DIR:-$HOME/.local/bin}"
requested_version="${AMMIT_VERSION:-latest}"

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) echo "unsupported operating system: $(uname -s)" >&2; exit 1 ;;
esac

case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  arm64|aarch64) arch=arm64 ;;
  *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

download() {
  curl --fail --location --silent --show-error "$1" --output "$2"
}

if [[ "$requested_version" == "latest" ]]; then
  metadata="$(curl --fail --location --silent --show-error "https://api.github.com/repos/$repo/releases/latest")"
  version="$(printf '%s' "$metadata" | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
else
  version="$requested_version"
  [[ "$version" == v* ]] || version="v$version"
fi
[[ -n "$version" ]] || { echo "could not determine the latest ammit release" >&2; exit 1; }

base="https://github.com/$repo/releases/download/$version"
binary="ammit_${version}_${os}_${arch}"
workdir="$PWD/.ammit-install-$version-$$"
mkdir -p "$workdir"
trap 'rm -rf "$workdir"' EXIT

download "$base/$binary" "$workdir/$binary"
download "$base/SHA256SUMS" "$workdir/SHA256SUMS"
(
  cd "$workdir"
  expected="$(awk -v file="$binary" '$2 == file { print $1 }' SHA256SUMS)"
  [[ -n "$expected" ]] || { echo "binary is absent from SHA256SUMS" >&2; exit 1; }
  if command -v sha256sum >/dev/null 2>&1; then
    printf '%s  %s\n' "$expected" "$binary" | sha256sum --check --status
  else
    actual="$(shasum -a 256 "$binary" | awk '{ print $1 }')"
    [[ "$actual" == "$expected" ]] || { echo "checksum verification failed" >&2; exit 1; }
  fi
)

if [[ "${AMMIT_VERIFY_SIGNATURE:-0}" == "1" ]]; then
  command -v cosign >/dev/null 2>&1 || { echo "cosign is required when AMMIT_VERIFY_SIGNATURE=1" >&2; exit 1; }
  download "$base/$binary.sig" "$workdir/$binary.sig"
  download "$base/$binary.pem" "$workdir/$binary.pem"
  identity="https://github.com/$repo/.github/workflows/release.yml@refs/tags/$version"
  cosign verify-blob \
    --certificate "$workdir/$binary.pem" \
    --signature "$workdir/$binary.sig" \
    --certificate-identity "$identity" \
    --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
    "$workdir/$binary"
fi

mkdir -p "$install_dir"
install -m 0755 "$workdir/$binary" "$install_dir/ammit"
echo "installed ammit $version to $install_dir/ammit"
