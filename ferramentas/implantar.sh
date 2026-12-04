#!/usr/bin/env bash
# Implanta a versão do branch atual (ATUALIZAR do app.conf do srv): git pull, imagem radar:<sha>, compose up.
# Voltar a uma versão anterior: RADAR_BUILD=<sha antigo> no .env e `sudo docker compose up -d` (a imagem fica).
set -euo pipefail
cd "$(dirname "$0")/.."
git pull --ff-only
sha=$(git rev-parse --short HEAD)
sed -i "s/^RADAR_BUILD=.*/RADAR_BUILD=$sha/" .env
sudo docker compose up -d --build
echo "radar:$sha no ar"
