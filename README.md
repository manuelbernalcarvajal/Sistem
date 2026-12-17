# Sistem

Sistema 100% automático en **Go** para hosts **Incus** y sus contenedores/VMs Debian/Ubuntu, distribuido como paquetes `.deb` (`amd64` y `arm64`) mediante un repositorio **APT** servido en Cloudflare (`https://adminserver.codigosmonarquicos.workers.dev`).

## Paquetes incluidos

1. **`sistem-agent`** (para el host Incus y contenedores/VMs):
   - Detecta automáticamente la región temporal (sistema o geolocalización IP si está en UTC).
   - Comprueba actualizaciones pendientes y ejecuta `apt-get dist-upgrade` desatendidamente a altas horas de la noche (`02:00–04:30` hora local).
   - Se auto-actualiza cuando hay una nueva versión en el repositorio APT y reinicia su servicio `systemd`.
   - Envía cada minuto métricas firmadas con **HMAC-SHA256** (RAM usable, disco usable, uso de CPU/load, uptime y próxima actualización) por HTTPS a `https://api.<tu-dominio>/v1/report`.

2. **`sistem-panel`** (para el 2º contenedor):
   - Gestiona tokens de inicialización por CLI (`create`, `list`, `delete`).
   - Enruta por cabecera `Host` / ruta `/api-v1/report`:
     - `<tu-dominio>` → Panel de estado web (solo lectura, auto-refresco, sin datos sensibles).
     - `POST /api-v1/report` → Endpoint firmado HMAC-SHA256 que solo acepta peticiones de tokens activos.
   - Bot de Telegram opcional (`sistem-panel telegram enable --token <BOT_TOKEN>`): mantiene un mensaje de estado editado en vivo (`editMessageText`) y envía avisos 4h antes de las actualizaciones sin solapar el estado.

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