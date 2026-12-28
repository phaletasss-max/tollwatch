#!/bin/sh
# Linux, macOS, BSD, Android (Termux) y WSL. Uso: ./soc.sh [--red | --sin-proxy | --update-iocs | --check-rules | test]
cd "$(dirname "$(readlink -f "$0" 2>/dev/null || echo "$0")")" || exit 1
export PYTHONDONTWRITEBYTECODE=1
# Con HTTPS-activar.cmd, WSL hereda el proxy del SOC: sus propias descargas no tienen que pasar por ahí.
case "$WSL_PAC_URL" in http://127.0.0.1:*/proxy.pac) unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ;; esac
py=python3
[ -x .venv/bin/python ] && py=.venv/bin/python
if ! "$py" -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null; then
  echo "Hace falta Python 3.9 o posterior (comando python3). En Android: pkg install python"
  exit 1
fi
if ! "$py" -c 'import yaml' 2>/dev/null; then
  echo "Falta PyYAML. Instalando en .venv..."
  if ! { python3 -m venv .venv && .venv/bin/python -m pip install -q -r requirements.txt; }; then
    rm -rf .venv
    echo "No se pudo. Instalalo con el gestor de paquetes (python3-yaml, py3-yaml) o con: pip install --user pyyaml"
    exit 1
  fi
  py=.venv/bin/python
fi
if [ "$1" = test ]; then exec "$py" -m unittest discover -s tests; fi
exec "$py" -m soc_l1 "$@"
