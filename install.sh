#!/bin/sh
set -eu

# Checksum-verified installer for badmachines/bmf.
#
# Environment overrides:
#   BMF_VERSION     Release tag to install (default: latest release)
#   BMF_INSTALL_DIR Target directory for the `bmf` binary (default: ~/.local/bin)

REPO="badmachines/bmf"

die() {
  printf 'bmf-install: %s\n' "$*" >&2
  exit 1
}

need() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

resolve_install_dir() {
  if [ -n "${BMF_INSTALL_DIR:-}" ]; then
    printf '%s' "${BMF_INSTALL_DIR}"
    return
  fi
  [ -n "${HOME:-}" ] || die "HOME is not set; set BMF_INSTALL_DIR explicitly"
  printf '%s/.local/bin' "${HOME}"
}

detect_asset() {
  os=$(uname -s)
  arch=$(uname -m)
  case "${os}:${arch}" in
    Linux:x86_64|Linux:amd64)    printf 'bmf-linux-x64' ;;
    Linux:aarch64|Linux:arm64)   printf 'bmf-linux-arm64' ;;
    Darwin:arm64|Darwin:aarch64) printf 'bmf-darwin-arm64' ;;
    Darwin:x86_64)               printf 'bmf-darwin-x64' ;;
    *) die "unsupported platform: ${os}/${arch}" ;;
  esac
}

validate_version() {
  case "$1" in
    *[!0-9A-Za-z._+-]*|""|*/*|*..*)
      die "invalid BMF_VERSION: $1"
      ;;
  esac
  printf '%s' "$1" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$' || \
    die "invalid BMF_VERSION (expected semver tag like v2.37.0): $1"
}

resolve_version() {
  if [ -n "${BMF_VERSION:-}" ]; then
    case "${BMF_VERSION}" in
      v*) tag="${BMF_VERSION}" ;;
      *)  tag="v${BMF_VERSION}" ;;
    esac
    validate_version "${tag}"
    printf '%s' "${tag}"
    return
  fi

  effective_url=$(curl -fsSLI --proto '=https' --proto-redir '=https' --tlsv1.2 -o /dev/null -w '%{url_effective}' \
    "https://github.com/${REPO}/releases/latest")
  case "${effective_url}" in
    "https://github.com/${REPO}/releases/tag/"*)
      tag="${effective_url##*/releases/tag/}"
      ;;
    *)
      die "could not resolve latest release tag from ${effective_url}"
      ;;
  esac
  validate_version "${tag}"
  printf '%s' "${tag}"
}

lookup_checksum() {
  sums_file=$1
  asset=$2
  digest=$(awk -v f="${asset}" '
    {
      gsub(/\r$/, "", $0)
      name = $2
      sub(/^\*/, "", name)
      sub(/^\.\//, "", name)
      if (name == f) {
        print $1
        exit
      }
    }
  ' "${sums_file}")
  [ -n "${digest}" ] || return 0
  printf '%s' "${digest}" | grep -Eq '^[0-9a-fA-F]{64}$' || \
    die "invalid SHA-256 digest format for ${asset} in SHA256SUMS"
  printf '%s' "${digest}" | tr '[:upper:]' '[:lower:]'
}

verify_sha256() {
  expected=$1
  file=$2
  if command -v sha256sum >/dev/null 2>&1; then
    actual=$(sha256sum "${file}" | awk '{print $1}')
  elif command -v shasum >/dev/null 2>&1; then
    actual=$(shasum -a 256 "${file}" | awk '{print $1}')
  else
    die "neither sha256sum nor shasum is available for checksum verification"
  fi
  [ "${actual}" = "${expected}" ] || \
    die "checksum mismatch for ${file}: expected ${expected}, got ${actual}"
}

main() {
  need curl
  need awk
  need grep

  install_dir=$(resolve_install_dir)
  asset=$(detect_asset)
  version=$(resolve_version)
  base_url="https://github.com/${REPO}/releases/download/${version}"

  tmpdir=$(mktemp -d)
  staged=""
  cleanup() {
    if [ -n "${staged:-}" ] && [ -e "${staged}" ]; then
      rm -f -- "${staged}"
    fi
    if [ -n "${tmpdir:-}" ] && [ -d "${tmpdir}" ]; then
      rm -rf -- "${tmpdir}"
    fi
  }
  trap cleanup EXIT
  trap 'cleanup; trap - INT; kill -INT $$' INT
  trap 'cleanup; trap - TERM; kill -TERM $$' TERM

  curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 "${base_url}/SHA256SUMS" -o "${tmpdir}/SHA256SUMS"

  expected=$(lookup_checksum "${tmpdir}/SHA256SUMS" "${asset}")
  [ -n "${expected}" ] || die "checksum entry missing for ${asset} in SHA256SUMS"

  printf 'Downloading bmf %s (%s)...\n' "${version}" "${asset}" >&2
  curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 "${base_url}/${asset}" -o "${tmpdir}/${asset}"
  verify_sha256 "${expected}" "${tmpdir}/${asset}"

  mkdir -p "${install_dir}"

  staged=$(mktemp "${install_dir}/.bmf.install.XXXXXX")
  cp "${tmpdir}/${asset}" "${staged}"
  chmod 0755 "${staged}"
  mv -f -- "${staged}" "${install_dir}/bmf"
  staged=""

  printf 'Installed bmf %s to %s/bmf\n' "${version}" "${install_dir}" >&2
  case ":${PATH}:" in
    *":${install_dir}:"*) ;;
    *) printf 'Note: add %s to your PATH to invoke bmf directly.\n' "${install_dir}" >&2 ;;
  esac
}

main "$@"
