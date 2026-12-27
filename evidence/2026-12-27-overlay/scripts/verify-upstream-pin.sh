#!/bin/sh
# Verify a read-only upstream tree matches the pinned commit's file hashes.
# Usage: verify-upstream-pin.sh /path/to/upstream
set -eu
UP="${1:?usage: verify-upstream-pin.sh /path/to/upstream}"
echo "pinned commit 0085a1ff885d6a446369cf73a4430f75af22be55"
cd "$UP"
sha256sum -c - <<'EOF'
d95134318065a6a503114aacf6e78dd59341fdc4b2a6cfaaf84c840eadde398d  src/xrpld/overlay/detail/Handshake.cpp
0172554b8f299688d4dd224c496bf9d84777f09f465317502fff62997d657e48  src/xrpld/overlay/detail/ProtocolVersion.cpp
8de044c6d04ad1a88729a7e5b2ff994e92335ac357c9d80aaf905c2051e73c8b  src/xrpld/overlay/detail/PeerImp.cpp
42837388b0b9699471e07d5c2e9cf0886e8b86ae76277e4f035de51a575d80c8  src/xrpld/overlay/detail/OverlayImpl.cpp
3b63437f99c279bf0463c0c71f0460c5c442f3008b6fc9840d9d19b08fcea21c  src/xrpld/overlay/detail/Message.cpp
d6aed33698cef5715061db033680e3565102e9915c937c6011e3429826735d86  src/xrpld/peerfinder/detail/Tuning.h
6a3d3c505c8e880f1ee03050bee16f492b5ce1d19601497055aff9b8b2ba6f12  src/libxrpl/resource/Fees.cpp
474e5bcb9a30956ce2ea500d94668a6f767292dd74b50ff7699517542a1f391a  include/xrpl/resource/detail/Tuning.h
EOF
echo "upstream pin OK"
