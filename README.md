# Sistem

Sistema 100% automático en **Go** para hosts **Incus** y sus contenedores/VMs Debian/Ubuntu, distribuido como paquetes `.deb` (`amd64` y `arm64`) mediante un repositorio **APT** servido en Cloudflare (`https://adminserver.codigosmonarquicos.workers.dev`).

## Paquetes incluidos

1. **`sistem-agent`** (para el host Incus y contenedores/VMs):
   - Detecta automáticamente la región física por IP (con respaldo en zona del sistema) para calcular la hora nocturna real.
   - Coordina con el panel ventanas de actualización separadas 30 minutos (repartiendo equitativamente si hay muchos nodos).
   - Actualizaciones que requieren reinicio se reservan para la **madrugada del sábado** (con aviso desde el lunes); configurable por nodo con `sistem-agent auto-reboot <enable|disable|status>`.
   - Se auto-actualiza cuando hay una nueva versión en el repositorio APT y reinicia su servicio `systemd` (sellado con sandboxing y capacidades acotadas).
   - Modo **Hipervisor Incus** opcional (`sistem-agent incus-host enable`): instala/arma Incus completo (Web UI `:8443`, KVM/UEFI/TPM, ZFS/Btrfs/LVM, `sysctl` de producción, firewall `nftables` aislado VM→Host), vigila `incus.service` y apaga/reactiva instancias limpiamente con `incus admin shutdown` antes de reiniciar.
   - Envía cada minuto métricas firmadas con **HMAC-SHA256** por HTTPS a `https://<tu-dominio>/api-v1/report` y detecta parones > 2 min.

2. **`sistem-panel`** (para el 2º contenedor):
   - Gestiona tokens de inicialización por CLI (`create`, `list`, `delete`).
   - Panel web de solo lectura con 2 pestañas (**Estado actual** e **Histórico 30 días** con gráfica de RAM/CPU/Disco y parones), ocultando tamaños reales.
   - Menú **Admin** opcional (desactivado de fábrica, `sistem-panel admin enable`) protegido por contraseña para ver los datos técnicos completos.
   - Bot de Telegram opcional (`sistem-panel telegram enable --token <BOT_TOKEN>`): mantiene un mensaje de estado editado en vivo (`editMessageText`) y envía avisos 4h antes sin solapar el estado.

## Instalación rápida

En clientes (`sistem-agent`):
```bash
curl -fsSL https://adminserver.codigosmonarquicos.workers.dev/install.sh | sudo bash
```

En el panel (`sistem-panel`):
```bash
curl -fsSL https://adminserver.codigosmonarquicos.workers.dev/install.sh | sudo bash -s -- panel
```

## Desarrollo local

```bash
go test ./...
bash scripts/build-debs.sh 0.1.0
bash scripts/build-apt.sh
```