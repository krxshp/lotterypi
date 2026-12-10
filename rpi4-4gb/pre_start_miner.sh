#!/bin/bash
# Free dashboard port before miner starts (called by systemd).
/usr/bin/fuser -k 8765/tcp 2>/dev/null || true
sleep 3
