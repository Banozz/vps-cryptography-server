#!/usr/bin/env bash
# =============================================================================
# start_servers.sh — Jalankan 3 instance TLS server (satu per skenario)
#
# Port yang digunakan:
#   4433 → Skenario A: ECDSA-P256        (server_A.crt / server_A.key)
#   4434 → Skenario B: Dilithium2        (server_B.crt / server_B.key)
#   4435 → Skenario C: p256_dilithium2   (server_C.crt / server_C.key)
#
# Mekanisme response payload:
#   openssl s_server -WWW menyajikan file dari direktori kerja.
#   Client mengirim: GET /payload.bin HTTP/1.0
#   Server merespons dengan file payload.bin berukuran PAYLOAD_SIZE_KB.
#   Ukuran payload harus sama persis dengan yang dikonfigurasi di client.
#
# Environment variables:
#   CERTS_DIR        : direktori sertifikat (default: /server/certs)
#   PAYLOAD_SIZE_KB  : ukuran payload response (default: 10)
# =============================================================================
set -euo pipefail

CERTS_DIR="${CERTS_DIR:-/server/certs}"
PAYLOAD_SIZE_KB="${PAYLOAD_SIZE_KB:-10}"
PAYLOAD_DIR="/server/payload"
PAYLOAD_FILE="$PAYLOAD_DIR/payload.bin"
LOG_DIR="/server/logs"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; NC='\033[0m'

info()  { echo -e "${CYAN}[SERVER]${NC} $*"; }
ok()    { echo -e "${GREEN}[SERVER]${NC} $*"; }
warn()  { echo -e "${YELLOW}[SERVER]${NC} $*"; }
error() { echo -e "${RED}[SERVER]${NC} $*" >&2; }

mkdir -p "$PAYLOAD_DIR" "$LOG_DIR"

# ── Validasi sertifikat ───────────────────────────────────────────────────────
info "Memeriksa sertifikat di $CERTS_DIR ..."

MISSING=false
for SCEN in A B C; do
  for EXT in crt key; do
    FILE="$CERTS_DIR/server_${SCEN}.${EXT}"
    if [[ ! -f "$FILE" ]]; then
      error "File tidak ditemukan: $FILE"
      MISSING=true
    fi
  done
done

if $MISSING; then
  error "Sertifikat belum tersedia."
  error "Jalankan 'client-setup' service terlebih dahulu untuk men-generate sertifikat:"
  error "  docker compose -f client/docker-compose.yml run --rm client-setup"
  exit 1
fi
ok "Semua sertifikat tersedia"

# ── Buat payload file ─────────────────────────────────────────────────────────
PAYLOAD_BYTES=$(( PAYLOAD_SIZE_KB * 1024 ))
info "Membuat payload file: $PAYLOAD_BYTES bytes (${PAYLOAD_SIZE_KB}KB)..."

# Isi dengan data yang dapat dikompresi minimal (pseudo-random hex agar
# ukuran TLS record representatif dan tidak terkompresi secara signifikan)
dd if=/dev/urandom bs=1024 count="$PAYLOAD_SIZE_KB" \
   of="$PAYLOAD_FILE" 2>/dev/null

ACTUAL_SIZE=$(wc -c < "$PAYLOAD_FILE")
ok "payload.bin dibuat: $ACTUAL_SIZE bytes"

# ── Fungsi: jalankan satu instance s_server ───────────────────────────────────
# openssl s_server -WWW:
#   Menerima koneksi TLS, membaca HTTP GET request, dan merespons dengan
#   isi file yang diminta dari direktori kerja (PAYLOAD_DIR).
#   Flag -no_ticket menonaktifkan session ticket (consistent dengan client).
#   Flag -tls1_3 memaksa TLS 1.3.

start_server() {
  local SCEN="$1"
  local PORT="$2"
  local EXTRA_ARGS="${3:-}"
  local LOG_FILE="$LOG_DIR/server_${SCEN}.log"

  local CERT="$CERTS_DIR/server_${SCEN}.crt"
  local KEY="$CERTS_DIR/server_${SCEN}.key"

  info "Memulai server Skenario $SCEN pada port $PORT..."

  # Jalankan s_server di background dari PAYLOAD_DIR agar -WWW bisa serve file
  (
    cd "$PAYLOAD_DIR"
    while true; do
        openssl s_server \
        -cert   "$CERT" \
        -key    "$KEY" \
        -port   "$PORT" \
        -tls1_3 \
        -no_ticket \
        -WWW \
        -cipher "ALL:@SECLEVEL=0" \
        $EXTRA_ARGS \
        >> "$LOG_FILE" 2>&1
        sleep 0.1
    done
  ) &

  local PID=$!
  echo "$PID" > "$LOG_DIR/server_${SCEN}.pid"

  # Beri waktu s_server bind ke port
  sleep 0.5

  # Verifikasi proses masih berjalan
  if kill -0 "$PID" 2>/dev/null; then
    ok "Skenario $SCEN (port $PORT) berjalan — PID $PID"
  else
    error "Skenario $SCEN GAGAL START. Lihat log: $LOG_FILE"
    cat "$LOG_FILE" >&2
    return 1
  fi
}

# ── Start ketiga server ───────────────────────────────────────────────────────
echo ""
echo "════════════════════════════════════════════════════════════════════"
echo "  TLS Hybrid Signature — Server Container"
echo "  Payload size : ${PAYLOAD_SIZE_KB}KB"
echo "  Certs dir    : $CERTS_DIR"
echo "════════════════════════════════════════════════════════════════════"
echo ""

start_server "A" 4433
start_server "B" 4434
start_server "C" 4435

echo ""
ok "Semua server berjalan:"
ok "  Port 4433 → Skenario A (ECDSA-P256)"
ok "  Port 4434 → Skenario B (Dilithium2)"
ok "  Port 4435 → Skenario C (Hybrid p256_dilithium2)"
echo ""
info "Log server tersimpan di: $LOG_DIR/"
info "Tekan Ctrl+C untuk menghentikan semua server."
echo ""

# ── Graceful shutdown ─────────────────────────────────────────────────────────
cleanup() {
  echo ""
  info "Menerima sinyal shutdown — menghentikan semua server..."
  for SCEN in A B C; do
    PID_FILE="$LOG_DIR/server_${SCEN}.pid"
    if [[ -f "$PID_FILE" ]]; then
      PID=$(cat "$PID_FILE")
      if kill -0 "$PID" 2>/dev/null; then
        kill "$PID"
        info "Server $SCEN (PID $PID) dihentikan."
      fi
      rm -f "$PID_FILE"
    fi
  done
  info "Semua server dihentikan."
  exit 0
}
trap cleanup SIGTERM SIGINT SIGQUIT

# ── Health check loop ─────────────────────────────────────────────────────────
# Pantau ketiga server setiap 10 detik.
# Jika salah satu mati, log peringatan (tidak auto-restart agar tidak
# menutupi crash yang perlu diinvestigasi).

while true; do
  sleep 10
  DEAD=false
  for SCEN in A B C; do
    PORT=$( [[ "$SCEN" == "A" ]] && echo 4433 || [[ "$SCEN" == "B" ]] && echo 4434 || echo 4435 )
    PID_FILE="$LOG_DIR/server_${SCEN}.pid"
    if [[ -f "$PID_FILE" ]]; then
      PID=$(cat "$PID_FILE")
      if ! kill -0 "$PID" 2>/dev/null; then
        warn "Server Skenario $SCEN (port $PORT, PID $PID) MATI!"
        warn "Periksa log: $LOG_DIR/server_${SCEN}.log"
        DEAD=true
      fi
    fi
  done

  # Jika ada server yang mati, print tail log untuk debugging
  if $DEAD; then
    for SCEN in A B C; do
      LOG_FILE="$LOG_DIR/server_${SCEN}.log"
      if [[ -s "$LOG_FILE" ]]; then
        warn "=== Tail log server $SCEN ==="
        tail -20 "$LOG_FILE" >&2
      fi
    done
  fi
done
