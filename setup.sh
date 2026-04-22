#!/bin/bash
# setup.sh — Quick setup script for PhishGuard AI
# Usage: bash setup.sh

set -e

echo ""
echo "╔══════════════════════════════════════════╗"
echo "║     PHISHGUARD AI — SETUP SCRIPT         ║"
echo "╚══════════════════════════════════════════╝"
echo ""

# 1. Python version check
python_version=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
echo "[✓] Python $python_version detected"

# 2. Virtual environment
if [ ! -d "venv" ]; then
  echo "[→] Creating virtual environment..."
  python3 -m venv venv
fi

source venv/bin/activate 2>/dev/null || source venv/Scripts/activate
echo "[✓] Virtual environment activated"

# 3. Install dependencies
echo "[→] Installing dependencies..."
pip install -q -r requirements.txt
echo "[✓] Dependencies installed"

# 4. NLTK downloads
echo "[→] Downloading NLTK data..."
python3 -c "import nltk; nltk.download('stopwords', quiet=True); nltk.download('punkt', quiet=True)"
echo "[✓] NLTK data ready"

# 5. Train model
echo "[→] Training ML model (this takes ~30 seconds)..."
python3 train_model.py
echo "[✓] Model trained and saved"

# 6. Done
echo ""
echo "╔══════════════════════════════════════════╗"
echo "║     SETUP COMPLETE!                      ║"
echo "║                                          ║"
echo "║  Start the app:                          ║"
echo "║    cd backend && python app.py           ║"
echo "║                                          ║"
echo "║  Then open: http://localhost:5000        ║"
echo "╚══════════════════════════════════════════╝"
echo ""
