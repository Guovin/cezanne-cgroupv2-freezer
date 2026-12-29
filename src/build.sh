#!/bin/sh
set -eu
cd "$(dirname "$0")"
aarch64-linux-gnu-gcc -Os -Wall -Wextra -Werror -ffreestanding -fno-builtin -fno-stack-protector -fPIE -nostdlib -static-pie -Wl,-z,noexecstack,--no-dynamic-linker,-e,_start -s cfscan.c -o ../module/cfscan
aarch64-linux-gnu-gcc -Os -Wall -Wextra -Werror -ffreestanding -fno-builtin -fno-stack-protector -fPIE -nostdlib -static-pie -Wl,-z,noexecstack,--no-dynamic-linker,-e,_start -s cfwait4.c -o ../module/cfwait4
