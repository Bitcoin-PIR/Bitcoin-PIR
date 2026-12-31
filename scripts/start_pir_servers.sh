#!/bin/bash
# Start the local OnionPIR WebSocket server for UTXO lookups.
#
# Development only: it serves the databases in --data-dir / --config, whose
# proofs do not match the production clients' pins (nodes for real clients:
# docs/OPERATOR_GUIDE.md).
#
# Usage:
#   ./scripts/start_pir_servers.sh [--data-dir /path/to/data] [--config /path/to/databases.toml]

set -e

PRIMARY_PORT=8091
DATA_DIR="/Volumes/Bitcoin/data"
CONFIG_PATH=""

while [[ $# -gt 0 ]]; do
    case $1 in
        --data-dir|-d)
            DATA_DIR="$2"
            shift 2
            ;;
        --config|-c)
            CONFIG_PATH="$2"
            shift 2
            ;;
        *)
            shift
            ;;
    esac
done

if [[ -z "$CONFIG_PATH" && -f "$DATA_DIR/databases.toml" ]]; then
    CONFIG_PATH="$DATA_DIR/databases.toml"
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

cd "$PROJECT_DIR"

echo "Building unified PIR server..."
cargo build --release -p runtime --bin unified_server

echo ""
echo "========================================"
echo "PIR WebSocket Server Startup"
echo "========================================"
echo ""
if [[ -n "$CONFIG_PATH" ]]; then
    echo "Config:         $CONFIG_PATH"
else
    echo "Data directory:  $DATA_DIR"
fi
echo ""

echo "Checking for existing server..."
pkill -f "unified_server.*--port $PRIMARY_PORT" 2>/dev/null || true
pkill -f "server --port $PRIMARY_PORT" 2>/dev/null || true
sleep 1

if [[ -n "$CONFIG_PATH" ]]; then
    SERVER_ARGS="--config $CONFIG_PATH"
else
    SERVER_ARGS="--data-dir $DATA_DIR"
fi

echo "Starting primary server on port $PRIMARY_PORT..."
./target/release/unified_server --port $PRIMARY_PORT --role primary --serve-queries $SERVER_ARGS > /tmp/pir_primary.log 2>&1 &
PRIMARY_PID=$!
echo "Primary server PID: $PRIMARY_PID"

sleep 3

echo ""
echo "========================================"
echo "Server started!"
echo "========================================"
echo ""
echo "Primary server (OnionPIR):"
echo "  ws://localhost:$PRIMARY_PORT (PID: $PRIMARY_PID)"
echo ""
echo "Log:"
echo "  Primary:   /tmp/pir_primary.log"
echo ""
echo "To test:"
echo "  Web:       cd web && npx vite  → http://localhost:5173 (toggle Localhost mode)"
echo ""
echo "Press Ctrl+C to stop the server..."

trap "echo ''; echo 'Stopping server...'; kill $PRIMARY_PID 2>/dev/null; exit 0" SIGINT SIGTERM

wait
