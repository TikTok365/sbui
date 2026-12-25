#!/bin/bash

args="$*"
is_sh_ver="v1.0.0"

SBUI_SH_DIR="${SBUI_SH_DIR:-/etc/sing-box/sh}"
# shellcheck source=/dev/null
. "${SBUI_SH_DIR}/src/init.sh"
