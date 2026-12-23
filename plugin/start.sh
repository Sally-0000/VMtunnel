#!/bin/bash
set -eu
here=$(cd "$(dirname "$0")" && pwd)
IFS= read -r host < "$here/host-dir.txt"
exec "$host/vmbridge.exe" "$@"
