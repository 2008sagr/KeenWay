#!/bin/sh
# Установка/обновление KeenWay на роутер с Entware:
#   curl -sfL https://github.com/2008sagr/KeenWay/releases/latest/download/install.sh | sh
set -e
REPO="${REPO:-2008sagr/KeenWay}"
URL="https://github.com/$REPO/releases/latest/download"

case "$(opkg print-architecture 2>/dev/null)" in
  *aarch64*) ARCH=aarch64 ;;
  *mipsel*)  ARCH=mipsel ;;
  *mips*)    ARCH=mips ;;
  *armv7*)   ARCH=armv7 ;;
  *) echo "Не удалось определить архитектуру (нужен Entware)"; exit 1 ;;
esac

echo "Архитектура: $ARCH, скачиваю…"
curl -sfL -o /opt/sbin/keenway.new "$URL/keenway-$ARCH"
[ -f /opt/etc/init.d/S99keenway ] || curl -sfL -o /opt/etc/init.d/S99keenway "$URL/S99keenway"
chmod +x /opt/sbin/keenway.new /opt/etc/init.d/S99keenway
/opt/etc/init.d/S99keenway stop >/dev/null 2>&1 || true
mv /opt/sbin/keenway.new /opt/sbin/keenway
/opt/etc/init.d/S99keenway start
IP=$(ip -4 a s br0 2>/dev/null | sed -n 's/.*inet \([0-9.]*\).*/\1/p')
echo "Готово: http://${IP:-IP_роутера}:2000"
