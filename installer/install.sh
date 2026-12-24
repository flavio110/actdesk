#!/bin/sh
# Install ActDesk Agent on Linux — run as your regular user.
# Creates ~/.local/share/actdesk (venv + agent + token file, mode 600),
# binds to 127.0.0.1:8877 by default. For remote access, set ACTDESK_HOST
# to your Tailscale IP in the generated start script — never expose
# ActDesk directly to the public internet.
set -e
BASE="$HOME/.local/share/actdesk"
PKG="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$BASE"
cp "$PKG/core/actdesk_agent.py" "$PKG/core/requirements.txt" "$BASE/"
python3 -m venv "$BASE/.venv"
"$BASE/.venv/bin/pip" install -q -r "$BASE/requirements.txt"
if [ ! -f "$BASE/token.txt" ]; then
    python3 -c "import secrets,base64;print(base64.b64encode(secrets.token_bytes(32)).decode())" > "$BASE/token.txt"
    chmod 600 "$BASE/token.txt"
    echo "Token generated in $BASE/token.txt (mode 600). Save a copy in your password manager."
fi
cat > "$BASE/start-actdesk.sh" <<EOF
#!/bin/sh
export ACTDESK_TOKEN=\$(cat "$BASE/token.txt")
export ACTDESK_TRANSPORT=streamable-http
export ACTDESK_HOST=127.0.0.1
export ACTDESK_PORT=8877
export ACTDESK_ROOTS="$HOME"
export ACTDESK_AUDIT_LOG="$BASE/audit.log"
exec "$BASE/.venv/bin/python" "$BASE/actdesk_agent.py"
EOF
chmod +x "$BASE/start-actdesk.sh"
echo "Installed. Start with: $BASE/start-actdesk.sh"
echo "Endpoint: http://127.0.0.1:8877/mcp  (token in $BASE/token.txt)"
