"""Generates the single-use bash installation script served by GET /install."""

def generate_installer_bash_script(
    customer_email: str,
    token_id: str,
    license_key: str = "aa_lic_business_499",
    download_url: str = "",
) -> str:
    """Generate dynamic bash installation script for verified customer."""
    key_lower = str(license_key).lower()
    if "enterprise" in key_lower:
        tier_header = "Enterprise ($9,999/month / Unlimited AI Agents / Unlimited Monthly Actions)"
        tier_short = "Enterprise ($9,999/month)"
        quota_line = "Unlimited distinct autonomous AI agents"
    elif "pro" in key_lower:
        tier_header = "Pro ($79/month / Max 3 AI Agents / 100,000 Monthly Actions)"
        tier_short = "Pro ($79/month)"
        quota_line = "Up to 3 distinct autonomous AI agents"
    elif "community" in key_lower:
        tier_header = "Community (Free) ($0/month / Max 1 AI Agent / 5,000 Monthly Actions)"
        tier_short = "Community (Free) ($0/month)"
        quota_line = "1 active autonomous AI agent"
    else:
        tier_header = "Business ($499/month / Max 15 AI Agents / 1,000,000 Monthly Actions)"
        tier_short = "Business ($499/month)"
        quota_line = "Up to 15 distinct autonomous AI agents"
    pkg_download_block = ""
    if download_url:
        pkg_download_block = f"""
echo -e "${{YELLOW}}[3/4] Downloading authenticated distribution package from licensing server...${{NC}}"
TEMP_PKG_DIR=$(mktemp -d)
trap 'rm -rf "$TEMP_PKG_DIR"' EXIT
curl -fsSL "{download_url}" -o "$TEMP_PKG_DIR/agentaction-gateway.tar.gz"
pip install "$TEMP_PKG_DIR/agentaction-gateway.tar.gz" --quiet
"""
    else:
        pkg_download_block = f"""
echo -e "${{YELLOW}}[3/4] Installing agentaction-gateway into virtual environment...${{NC}}"
if [ -f "pyproject.toml" ] && grep -q "agentaction-gateway" pyproject.toml 2>/dev/null; then
    echo -e "  Installing local project in editable mode..."
    pip install -e . --quiet
else
    pip install agentaction-gateway --quiet || pip install -e . --quiet
fi
"""

    return f"""#!/usr/bin/env bash
# ==============================================================================
# AgentAction Gateway - Authorized Automated Installer
# Customer:    {customer_email}
# Token:       {token_id}
# License Key: {license_key}
# Tier:        {tier_header}
# ==============================================================================

set -euo pipefail

# ANSI Color codes
RED='\\033[0;31m'
GREEN='\\033[0;32m'
CYAN='\\033[0;36m'
YELLOW='\\033[1;33m'
BOLD='\\033[1m'
NC='\\033[0m' # No Color

echo -e "${{CYAN}}${{BOLD}}==================================================================${{NC}}"
echo -e "${{CYAN}}${{BOLD}}   AgentAction Gateway - Single-Use Automated Setup               ${{NC}}"
echo -e "${{CYAN}}${{BOLD}}==================================================================${{NC}}"
echo -e "Licensed Customer: ${{GREEN}}{customer_email}${{NC}}"
echo -e "Commercial Tier:   ${{GREEN}}{tier_header}${{NC}}"
echo -e "License Key:       ${{YELLOW}}{license_key}${{NC}}"
echo -e "Authentication:    ${{GREEN}}Single-Use Token Verified & Burned${{NC}}"
echo ""

# 1. Check Python installation
echo -e "${{YELLOW}}[1/4] Checking Python environment...${{NC}}"
if ! command -v python3 &>/dev/null; then
    echo -e "${{RED}}Error: Python 3 is not installed or not in your PATH.${{NC}}"
    echo "Please install Python 3.11 or newer to continue."
    exit 1
fi

PY_VERSION=$(python3 -c 'import sys; print(f"{{sys.version_info.major}}.{{sys.version_info.minor}}")')
PY_MAJOR=$(python3 -c 'import sys; print(sys.version_info.major)')
PY_MINOR=$(python3 -c 'import sys; print(sys.version_info.minor)')

if [ "$PY_MAJOR" -lt 3 ] || ([ "$PY_MAJOR" -eq 3 ] && [ "$PY_MINOR" -lt 11 ]); then
    echo -e "${{RED}}Error: Python 3.11 or newer is required. Found Python ${{PY_VERSION}}.${{NC}}"
    exit 1
fi
echo -e "  Found Python ${{GREEN}}${{PY_VERSION}}${{NC}}"

# 2. Setup Virtual Environment
VENV_DIR=".venv"
echo -e "${{YELLOW}}[2/4] Setting up dedicated virtual environment in ./${{VENV_DIR}}...${{NC}}"
if [ ! -d "$VENV_DIR" ]; then
    python3 -m venv "$VENV_DIR"
    echo -e "  Virtual environment created."
else
    echo -e "  Reusing existing virtual environment in ./${{VENV_DIR}}."
fi

# Activate virtual environment
# shellcheck source=/dev/null
source "${{VENV_DIR}}/bin/activate"
pip install --upgrade pip --quiet

# 3. Install Package
{pkg_download_block}

# 4. Initialize Configuration with Licensed Key
echo -e "${{YELLOW}}[4/4] Initializing gateway configuration with commercial license...${{NC}}"
if command -v agentaction &>/dev/null; then
    agentaction init --license-key "{license_key}" --force
else
    python3 -m agentaction_gateway.cli init --license-key "{license_key}" --force
fi

echo ""
echo -e "${{GREEN}}${{BOLD}}==================================================================${{NC}}"
echo -e "${{GREEN}}${{BOLD}}   AgentAction Gateway Installation Completed Successfully!       ${{NC}}"
echo -e "${{GREEN}}${{BOLD}}==================================================================${{NC}}"
echo ""
echo -e "Licensed Features Active:"
echo -e "  • Commercial Tier:  ${{CYAN}}{tier_short}${{NC}}"
echo -e "  • Agent Quota:      ${{CYAN}}{quota_line}${{NC}}"
echo -e "  • License Key:      ${{YELLOW}}{license_key}${{NC}}"
echo ""
echo -e "To activate your environment and test the gateway:"
echo -e "  ${{CYAN}}source ./${{VENV_DIR}}/bin/activate${{NC}}"
echo -e "  ${{CYAN}}agentaction license${{NC}}    # Inspect active commercial tier & agent quota"
echo -e "  ${{CYAN}}agentaction simulate${{NC}}   # Run end-to-end policy verification"
echo -e "  ${{CYAN}}agentaction start${{NC}}      # Launch the PEP gateway on 127.0.0.1:8000"
echo ""
"""
