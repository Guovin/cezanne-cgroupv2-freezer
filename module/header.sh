#!/system/bin/sh
# CFreezer 20018 / cezanne R6/R5. Extract into a private directory only.
set -uf
umask 077
PATH=/system/bin:/system/xbin
export PATH
die() { echo "FAIL: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die 'Run from root shell'
[ "$(uname -r)" = 4.14.186-gbc682460573f ] && [ "$(getprop ro.product.device)" = cezanne ] || die "Wrong device"
D=/data/adb/cezanne_cf_auto_v1
if [ ! -d "$D" ]; then mkdir -m 700 "$D" || die "Cannot create private directory"; fi
[ ! -L "$D" ] && [ "$(stat -c '%u:%a' "$D")" = 0:700 ] || die "Unexpected directory owner or permissions"
extract() {
  dest=$D/$1
  [ ! -L "$dest" ] || die "Unexpected link"
  if [ ! -f "$dest" ]; then
    temp=$(mktemp "$D/.file.XXXXXX") || die "mktemp"
    base64 -d | gzip -dc > "$temp" || die "Cannot unpack"
    sum=$(sha256sum "$temp") || die "Hash check"
    [ "${sum%% *}" = "$2" ] || die "Damaged download"
    chmod 0700 "$temp" && mv "$temp" "$dest" || die "Cannot prepare file"
  fi
  sum=$(sha256sum "$dest") || die "Unreadable file"
  [ "${sum%% *}" = "$2" ] || die "Installed $1 differs, refusing overwrite"
}
