#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Haris ONE v5.0.0 — Automated GitHub Topics & Release Publisher
set -euo pipefail

REPO="${1:-youssef-m-zayed/haris-heliox}"
TAG="v5.0.0"

echo "[1/4] Verifying core, integration, and CLI test suites..."
python3 -m unittest discover -s core/tests -p "test_*.py"
python3 -m unittest discover -s integrations/tests -p "test_*.py"
python3 -m unittest discover -s cli/tests -p "test_*.py"

echo "[2/4] Refreshing CycloneDX 1.6 zero-dependency SBOM..."
python3 cli/haris_cli.py sbom --repo-root . -o sbom.cdx.json

echo "[3/4] Setting GitHub discovery topics on ${REPO}..."
gh repo edit "${REPO}" \
  --add-topic ai-agents \
  --add-topic computer-use \
  --add-topic ai-security \
  --add-topic prompt-injection \
  --add-topic mcp \
  --add-topic merkle-tree \
  --add-topic python \
  --add-topic zero-dependencies

echo "[4/4] Creating GitHub Release ${TAG} with CycloneDX 1.6 SBOM..."
gh release create "${TAG}" sbom.cdx.json \
  --repo "${REPO}" \
  --title "Haris ONE v5.0.0 (MIT) — the guardian above any AI agent" \
  --notes-file docs/RELEASE-NOTES-v5.0.0.md

echo "Done! Release ${TAG} published on https://github.com/${REPO}/releases/tag/${TAG}"
