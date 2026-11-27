#!/bin/bash
# Double-click wrapper: same as running `python3 cc_checkup.py` in a terminal.
cd -- "$(dirname -- "${BASH_SOURCE[0]}")" || exit 1
export PATH="$PATH:/opt/homebrew/bin:/usr/local/bin"
if ! command -v python3 >/dev/null 2>&1; then
    printf '%s\n' '需要 Python 3。可运行 xcode-select --install 安装，完成后重新双击。'
    printf '按回车关闭…'
    read -r _
    exit 1
fi
exec python3 -B cc_checkup.py
