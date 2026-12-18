#!/usr/bin/env bash
set -euo pipefail

APT_BASE_URL="https://adminserver.codigosmonarquicos.workers.dev/apt"
TARGET="${1:-agent}"

case "$TARGET" in
  agent|sistem-agent)
    PKG="sistem-agent"
    ;;
  panel|sistem-panel)
    PKG="sistem-panel"
    ;;
  *)
    echo "Uso: $0 [agent|panel]" >&2
    exit 1
    ;;
esac

if [ "$(id -u)" -ne 0 ]; then
  echo "Por favor ejecuta este instalador como root (ej. sudo bash)." >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive

echo "==> Instalando dependencias previas (ca-certificates, curl, gnupg)..."
apt-get update -qq
apt-get install -y -qq ca-certificates curl gnupg

echo "==> Añadiendo clave GPG del repositorio Sistem..."
mkdir -p /etc/apt/keyrings
curl -fsSL "${APT_BASE_URL}/pubkey.gpg" | gpg --dearmor --yes -o /etc/apt/keyrings/sistem-archive-keyring.gpg
chmod 0644 /etc/apt/keyrings/sistem-archive-keyring.gpg

echo "==> Configurando repositorio APT..."
cat > /etc/apt/sources.list.d/sistem.list <<EOF
deb [signed-by=/etc/apt/keyrings/sistem-archive-keyring.gpg] ${APT_BASE_URL} stable main
EOF

echo "==> Instalando ${PKG}..."
apt-get update -qq
apt-get install -y "${PKG}"

echo ""
echo "Instalación completada: ${PKG}"
if [ "$PKG" = "sistem-agent" ]; then
  echo "Comandos útiles:"
  echo "  sistem-agent status"
  echo "  sudo sistem-agent link --domain <tu-dominio-panel> --token <token>"
  echo "  sudo sistem-agent auto-reboot disable   # Desactivar reinicios automáticos (sábados)"
  echo "  sudo sistem-agent auto-reboot enable    # Reactivar reinicios automáticos"
  echo ""
  echo "Modo Hipervisor Incus (opcional, solo en el host físico Incus):"
  echo "  sudo sistem-agent incus-host enable     # Instala/arma Incus + Web UI + KVM + firewall aislado"
  echo "  sudo sistem-agent incus-host status     # Diagnóstico completo (ip_forward, dnsmasq, leases, firewall)"
  echo "  sudo sistem-agent incus-host repair     # Repara INPUT (DHCP/DNS) y FORWARD bloqueados"
  echo "  sudo sistem-agent incus-host net-physical [iface]  # Perfil opcional macvlan (aviso VPS)"
  echo "  sudo sistem-agent incus-host disable"
else
  echo "Comandos útiles:"
  echo "  sudo sistem-panel token create --name <nombre-nodo> --domain <tu-dominio-panel>"
  echo "  sudo sistem-panel token list"
  echo "  sudo sistem-panel token delete <key_id_o_nombre>"
  echo ""
  echo "Menú Administrador (desactivado de fábrica):"
  echo "  sudo sistem-panel admin enable          # Activar pestaña Admin con contraseña"
  echo "  sudo sistem-panel admin status"
  echo "  sudo sistem-panel admin disable"
  echo ""
  echo "Bot de Telegram opcional:"
  echo "  sudo sistem-panel telegram enable --token <BOT_TOKEN>"
  echo "  sudo sistem-panel telegram status"
  echo "  sudo sistem-panel telegram disable"
fi
