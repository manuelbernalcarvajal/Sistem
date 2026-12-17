#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-0.1.0}"
VERSION="${VERSION#v}"
OUT_DIR="${OUT_DIR:-build/debs}"
ARCHS=("amd64" "arm64")

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

build_pkg() {
  local pkg="$1"
  local arch="$2"
  local desc="$3"
  local deps="$4"

  local stage="build/stage/${pkg}_${VERSION}_${arch}"
  rm -rf "$stage"
  mkdir -p "${stage}/DEBIAN" "${stage}/usr/bin" "${stage}/lib/systemd/system"

  echo "Building ${pkg} (${arch}) v${VERSION}..."
  CGO_ENABLED=0 GOOS=linux GOARCH="${arch}" go build \
    -trimpath \
    -ldflags="-s -w -X main.Version=${VERSION}" \
    -o "${stage}/usr/bin/${pkg}" \
    "./cmd/${pkg}"
  chmod 0755 "${stage}/usr/bin/${pkg}"

  cp "packaging/systemd/${pkg}.service" "${stage}/lib/systemd/system/${pkg}.service"
  chmod 0644 "${stage}/lib/systemd/system/${pkg}.service"

  cp "packaging/debian/${pkg}/postinst" "${stage}/DEBIAN/postinst"
  cp "packaging/debian/${pkg}/prerm" "${stage}/DEBIAN/prerm"
  chmod 0755 "${stage}/DEBIAN/postinst" "${stage}/DEBIAN/prerm"

  cat > "${stage}/DEBIAN/control" <<EOF
Package: ${pkg}
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: ${arch}
Maintainer: Manuel Bernal Carvajal <manuel@codigosmonarquicos.dev>
Depends: ${deps}
Description: ${desc}
EOF

  dpkg-deb --build --root-owner-group "$stage" "${OUT_DIR}/${pkg}_${VERSION}_${arch}.deb"
}

for arch in "${ARCHS[@]}"; do
  build_pkg "sistem-agent" "$arch" \
    "Unattended nighttime APT updater and signed telemetry client for Incus hosts and containers" \
    "apt, ca-certificates"
  build_pkg "sistem-panel" "$arch" \
    "Status dashboard and signed telemetry receiver for Sistem nodes" \
    "ca-certificates"
done

echo "Built .deb packages in ${OUT_DIR}:"
ls -lh "${OUT_DIR}"
