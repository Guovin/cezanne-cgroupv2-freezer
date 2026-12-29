#!/system/bin/sh
# No KPM load or policy changes in this service. Wait for the read-only R6 node.
PATH=/system/bin:/system/xbin
export PATH
umask 077
M=/data/adb/modules/cezanne_cf_auto
D=/data/adb/cezanne_cf_auto_v1
exec </dev/null >"$M/boot.log" 2>&1
read -r boot < /proc/sys/kernel/random/boot_id || exit 1
enabled() {
  [ -d "$M" ] && [ ! -f "$M/remove" ] && [ ! -f "$M/disable" ] && [ ! -f "$D/stop.$boot" ]
}
[ "$(getprop ro.product.device)" = cezanne ] && [ "$(uname -r)" = 4.14.186-gbc682460573f ] || exit 1
n=0
echo WAIT_BOOT
until [ "$(getprop sys.boot_completed)" = 1 ]; do
  enabled || exit 0
  n=$((n+1))
  [ "$n" -lt 120 ] || { echo "BOOT_TIMEOUT"; exit 1; }
  sleep 2
done
echo "WAIT_KPM 600s. Load KPM once in APatch if not embedded."
n=0
probe=/dev/cg2_bpf/cfv2_version_$$
while [ "$n" -lt 60 ]; do
  enabled || exit 0
  if [ -f "$D/worker.$boot" ]; then echo "Already started this boot. Check status."; exit 0; fi
  if grep -q ' /dev/cg2_bpf cgroup2 ' /proc/self/mounts && mkdir "$probe"; then
    ver=
    if [ -f "$probe/cgroup.cezanne" ]; then read -r ver < "$probe/cgroup.cezanne"; fi
    rmdir "$probe" || { echo "PROBE_CLEANUP_FAILED"; exit 1; }
    if [ "$ver" = 1.0.0-beta.1 ] || [ "$ver" = 1.1.0-cezanne.6 ]; then
      enabled || exit 0
      echo KPM_DETECTED $ver
      exec /system/bin/sh "$M/cf-auto.sh" start
    fi
  fi
  n=$((n+1))
  if [ "$((n%6))" -eq 0 ]; then echo "WAIT_KPM attempts=$n"; fi
  sleep 10
done
echo "TIMEOUT. If KPM is now loaded run sh $M/cf-auto.sh start"
