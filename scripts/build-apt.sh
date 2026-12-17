#!/usr/bin/env bash
set -euo pipefail

DEB_DIR="${DEB_DIR:-build/debs}"
DIST_DIR="${DIST_DIR:-dist}"
APT_ROOT="${DIST_DIR}/apt"

rm -rf "$DIST_DIR"
mkdir -p "${APT_ROOT}/pool/main/s/sistem-agent" "${APT_ROOT}/pool/main/s/sistem-panel"

for deb in "${DEB_DIR}"/sistem-agent_*.deb; do
  [ -e "$deb" ] && cp "$deb" "${APT_ROOT}/pool/main/s/sistem-agent/"
done
for deb in "${DEB_DIR}"/sistem-panel_*.deb; do
  [ -e "$deb" ] && cp "$deb" "${APT_ROOT}/pool/main/s/sistem-panel/"
done

for arch in amd64 arm64; do
  bin_dir="${APT_ROOT}/dists/stable/main/binary-${arch}"
  mkdir -p "$bin_dir"
  (
    cd "$APT_ROOT"
    apt-ftparchive --arch "$arch" packages pool/main > "dists/stable/main/binary-${arch}/Packages"
    gzip -k -f -9 "dists/stable/main/binary-${arch}/Packages"
  )
done

cat > "${APT_ROOT}/apt-release.conf" <<EOF
APT::FTPArchive::Release::Origin "Sistem";
APT::FTPArchive::Release::Label "Sistem APT Repository";
APT::FTPArchive::Release::Suite "stable";
APT::FTPArchive::Release::Codename "stable";
APT::FTPArchive::Release::Architectures "amd64 arm64";
APT::FTPArchive::Release::Components "main";
APT::FTPArchive::Release::Description "APT repository for sistem-agent and sistem-panel";
EOF

(
  cd "$APT_ROOT"
  apt-ftparchive -c apt-release.conf release dists/stable > dists/stable/Release
)
rm -f "${APT_ROOT}/apt-release.conf"

# Sign Release if a GPG secret key is available in the keyring
if gpg --list-secret-keys --with-colons 2>/dev/null | grep -q '^sec:'; then
  GPG_ARGS=(--batch --yes --pinentry-mode loopback)
  if [ -n "${APT_GPG_PASSPHRASE:-}" ]; then
    GPG_ARGS+=(--passphrase "${APT_GPG_PASSPHRASE}")
  fi
  if [ -n "${APT_GPG_KEY_ID:-}" ]; then
    GPG_ARGS+=(-u "${APT_GPG_KEY_ID}")
  fi

  gpg "${GPG_ARGS[@]}" --armor --detach-sign -o "${APT_ROOT}/dists/stable/Release.gpg" "${APT_ROOT}/dists/stable/Release"
  gpg "${GPG_ARGS[@]}" --clearsign -o "${APT_ROOT}/dists/stable/InRelease" "${APT_ROOT}/dists/stable/Release"
  gpg --export --armor ${APT_GPG_KEY_ID:+"$APT_GPG_KEY_ID"} > "${APT_ROOT}/pubkey.gpg"
  echo "Signed APT Release and exported pubkey.gpg"
else
  echo "WARNING: No GPG secret key found; APT repository generated unsigned."
fi

# Copy Cloudflare Pages / static assets (only APT + install.sh + index.html + Cloudflare config)
cp pages/index.html "${DIST_DIR}/index.html"
cp pages/install.sh "${DIST_DIR}/install.sh"
cp pages/_headers "${DIST_DIR}/_headers"
cp pages/_redirects "${DIST_DIR}/_redirects"
chmod +x "${DIST_DIR}/install.sh"

echo "APT repository and static site ready in ${DIST_DIR}/"
