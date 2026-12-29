#!/system/bin/sh
# CFreezer 20018 / cezanne R6 + compatible R5 handoff. No freeze requests or policy lists.
PATH=/system/bin:/system/xbin
export PATH
umask 077
set -uf
fail() { echo "${prefix-FAIL}: $*" >&2; exit 1; }
D=/data/adb/cezanne_cf_auto_v1
old=/data/adb/modules/cezanne_cf_trial
[ "$(id -u)" = 0 ] || fail "root required"
[ "$(uname -r)" = 4.14.186-gbc682460573f ] && [ "$(getprop ro.product.device)" = cezanne ] || fail "wrong device"
read -r boot < /proc/sys/kernel/random/boot_id || fail "boot id"
log=$D/run.$boot.log
mark=$D/worker.$boot
stopfile=$D/stop.$boot
action=${1-status}
[ "$#" = 0 ] || shift
writer() {
  [ -f "$1" ] && read -r worker < "$1" || return 1
  case "$worker" in ''|1|0*|*[!0-9]*) return 1 ;; esac
  [ "/proc/$worker/fd/1" -ef "$2" ]
}
enabled() {
  if [ "$action" = worker ] && [ -e "$stopfile" ]; then echo STOP_REQUESTED; exit 0; fi
  [ -d "$D" ] || fail "removed"
  if [ -e "$apm/disable" ] || [ -e "$apm/remove" ]; then fail "APM disabled or removed"; fi
}
show_groups() {
  local u g id v f k x p list
  [ -f "$D/apps.$boot" ] || return 0
  while read -r u title; do
    case "$u" in 1[0-9][0-9][0-9][0-9]) ;; *) continue ;; esac
    [ -d "/dev/cg2_bpf/uid_$u" ] || continue
    echo "APP $title uid=$u"
    set +f
    set -- /dev/cg2_bpf/uid_"$u"/pid_*
    set -f
    for g do
      [ -r "$g/cgroup.freeze" ] || continue
      id=${g##*/pid_}
      case "$id" in ''|*[!0-9]*) continue ;; esac
      f=? p=? v=?
      read -r v < "$g/cgroup.freeze" || continue
      while read -r k x; do
        case "$k" in frozen) f=$x ;; populated) p=$x ;; esac
      done < "$g/cgroup.events" || continue
      [ "$p" = 1 ] || continue
      list=$(cat "$g/cgroup.procs") || continue
      if [ "$list" = "$id" ] && grep -qx "0::/uid_$u/pid_$id" "/proc/$id/cgroup"; then
        echo "PID=$id request=$v frozen=$f populated=$p"
      elif [ "$title" = com.pupumall.customer ]; then
        echo "PID=$id request=$v frozen=$f populated=$p sampled_members=$(echo $list)"
      else echo "PID=$id membership changed"; fi
    done
  done < "$D/apps.$boot"
}
case "$action" in
 status)
   if [ -f "$log" ]; then tail -25 "$log"; elif [ -f /data/adb/modules/cezanne_cf_auto/boot.log ]; then tail -12 /data/adb/modules/cezanne_cf_auto/boot.log; fi
   if writer "$mark" "$log"; then echo "ACTIVE pid=$worker"; else echo INACTIVE; fi
   show_groups
   exit 0 ;;
 stop)
   : > "$stopfile" || fail "stop"
   n=0
   while writer "$mark" "$log"; do
     n=$((n+1))
     [ "$n" -lt 40 ] || fail "Stop pending; check status"
     sleep 1
   done
   echo "INACTIVE. Existing mounts and live permissions persist to reboot."
   exit 0 ;;
 start|start-r5|check|worker) ;;
 *) fail "Use start, start-r5, check, status or stop" ;;
esac
[ "$#" = 0 ] || fail "No package list needed"
if writer "/data/adb/cezanne_cf_live_v1/worker.$boot" "/data/adb/cezanne_cf_live_v1/run.$boot.log"; then fail "Stop cf-live first"; fi
handoff= from=RC4
if [ "$action" = worker ]; then
  if writer "$mark" "$log"; then fail "Already active"; fi
  trap '' HUP
  trap 'echo "EXIT rc=$?"' EXIT
  echo "$$" > "$mark" || fail "worker record"
else
  if [ "$action" != check ]; then
    mkdir "$D/lock.$boot" || fail "Another start is in progress"
    trap 'rmdir "$D/lock.$boot"' EXIT
    if writer "$mark" "$log"; then
      args0=$(tr '\000' '\n' < "/proc/$worker/cmdline") || fail "Worker identity"
      case "$args0" in
        *"$0
worker") echo "ALREADY_ACTIVE v1.0.0-beta.1 pid=$worker"; exit 0 ;;
        *"$D/live-v1.0.0-beta.1.sh
worker"|*"$D/live-sha256-"*.sh"
worker") handoff=$worker; from=previous; echo "Previous build found, preflight first" ;;
        *"$D/live-rc5.6.sh
worker") handoff=$worker; from=RC5.6; echo "RC5.6_FOUND pid=$worker, preflight first" ;;
        *"$D/live-rc5.5.sh
worker") handoff=$worker; from=RC5.5; echo "RC5.5_FOUND pid=$worker, preflight first" ;;
        *"$D/live-rc5.4.sh
worker") handoff=$worker; from=RC5.4; echo "RC5.4_FOUND pid=$worker, preflight first" ;;
        *"$D/live-rc5.3.sh
worker") handoff=$worker; from=RC5.3; echo "RC5.3_FOUND pid=$worker, preflight first" ;;
        *"$D/live-rc5.2.sh
worker") handoff=$worker; from=RC5.2; echo "RC5.2_FOUND pid=$worker, preflight first" ;;
        *"$D/live-rc5.1.sh
worker") handoff=$worker; from=RC5.1; echo "RC5.1_FOUND pid=$worker, preflight first" ;;
        *"$D/live-rc5.sh
worker") handoff=$worker; from=RC5; echo "RC5_FOUND pid=$worker, preflight first" ;;
        *"$D/live-rc4.sh
worker") handoff=$worker; echo "RC4_FOUND pid=$worker, preflight first" ;;
        *) fail "Different worker active; no takeover" ;;
      esac
    fi
  fi
fi
mode=arm
legacy=0
manual=0
aliasdir=
if [ "$action" = start-r5 ] || [ "$legacy" = 1 ] || [ -f "$D/confirmed.$boot" ]; then manual=1; fi
apm=/data/adb/modules/cezanne_cf_auto
# Query the loaded policy for this source and target context. The access
# transaction writes a question, not a policy. Read the reply on the same fd.
sefs=/sys/fs/selinux
enforcing() {
  [ "$(cat "$sefs/enforce")" = 1 ] || fail "SELinux must already be Enforcing"
}
query_av() {
  local class_id
  class_id=$(cat "$sefs/class/$1/index") || return 1
  case "$class_id" in ''|0|*[!0-9]*) return 1 ;; esac
  {
    printf 'u:r:system_server:s0 u:object_r:cgroup_bpf:s0 %s' "$class_id" >&7 || return 1
    cat <&7
  } 7<>"$sefs/access"
}
av_mask() {
  local reply mask
  reply=$(query_av "$1") || return 1
  set -- $reply
  [ "$#" -ge 5 ] || return 1
  mask=$1
  case "$mask" in ''|*[!0-9a-fA-F]*) return 1 ;; esac
  [ "${#mask}" -le 8 ] || return 1
  echo "$mask"
}
need() {
  local mask idx
  mask=$3
  idx=$(cat "$sefs/class/$1/perms/$2") || fail "Missing permission index $1.$2"
  case "$idx" in ''|0*|*[!0-9]*) fail "Bad permission index" ;; esac
  [ "$idx" -le 32 ] || fail "Invalid permission bit"
  if [ "$(( 0x$mask & (1 << (idx - 1)) ))" = 0 ]; then
    echo "MISSING $1.$2"
    missing="$missing $1.$2"
  else
    echo "allowed $1.$2"
  fi
}
check_av() {
  local dm fm
  enforcing
  missing=
  dm=$(av_mask dir) || fail "Cannot query SELinux dir access. No further changes."
  fm=$(av_mask file) || fail "Cannot query SELinux file access. No further changes."
  need dir search "$dm"
  need file open "$fm"
  need file read "$fm"
  need file getattr "$fm"
  need file write "$fm"
}

root=/dev/cg2_bpf
view=/sys/fs/cgroup
jark=/data/adb/modules/jark_mount_freezerv2
if [ "$mode" = arm ]; then
  if [ -d "$jark" ] && [ ! -e "$jark/disable" ]; then fail "Disable JARK006 and reboot first"; fi
  check_av

fi
  grep -q " $root cgroup2 " /proc/self/mounts || fail "No V2 mount"
  grep -q " $view tmpfs " /proc/self/mounts || fail "Unexpected /sys/fs/cgroup"
  for sub in memory freezer; do
    grep -q " $view/$sub cgroup " /proc/self/mounts || fail "Original v1 $sub mount missing"
  done
# Exact package match. Reject system apps, shared UIDs and secondary users.
pkg_call() {
  local frontend stage reply rc why
  frontend=$1 stage=$2
  shift 2
  case "$frontend" in
    cmd) reply=$(: | /system/bin/cmd package list packages "$@" 2>&1); rc=$? ;;
    pm) reply=$(: | /system/bin/pm list packages "$@" 2>&1); rc=$? ;;
    *) return 1 ;;
  esac
  if [ "$rc" = 0 ] && [ -n "$reply" ]; then
    printf '%s\n' "$reply"
    return 0
  fi
  case "$reply" in
    *'Permission denied'*|*'SecurityException'*|*'Permission Denial'*) why=permission ;;
    *'transaction'*|*'binder'*|*'Binder'*) why=binder ;;
    *'service'*|*'Service'*) why=service ;;
    *'not found'*|*'No such file'*) why=missing ;;
    *'Unknown option'*|*'Unknown command'*) why=unsupported ;;
    '') why=empty ;;
    *) why=other ;;
  esac
  echo "PM_ERROR via=$frontend query=$stage rc=$rc reason=$why" >&2
  return 1
}
package_check() {
  local via third listing found owners
  via=$1
  third=$(pkg_call "$via" third -3 -U --user 0 "$pkg") || return 1
  found=$(printf '%s\n' "$third" | while read -r label number rest; do
    [ "$label" != "package:$pkg" ] || echo "$number"
  done)
  case "$found" in uid:1[0-9][0-9][0-9][0-9]) ;; *) fail "No unique third-party UID for $pkg" ;; esac
  [ -z "$expect" ] || [ "$found" = "uid:$expect" ] || fail "Changed UID"
  listing=$(pkg_call "$via" owners -U --user 0) || return 1
  owners=$(printf '%s\n' "$listing" | while read -r label number rest; do
    case "$label" in package:?*) ;; *) echo invalid; break ;; esac
    case "$number" in uid:?*) ;; *) echo invalid; break ;; esac
    case "${number#uid:}" in *[!0-9]*) echo invalid; break ;; esac
    [ "$number" != "$found" ] || echo "$label"
  done)
  [ "$owners" = "package:$pkg" ] || fail "Shared or uncertain UID"
  uid=${found#uid:}
  echo "PM_OK via=$via uid=$uid exclusive=1"
}
ss=$(pidof system_server) || fail "system_server missing"
case "$ss" in ''|*[!0-9]*|0|1) fail "Ambiguous system_server PID" ;; esac
indices= countapps=0 protected=
# Rebuild eligibility from the OS, never infer policy from installed apps.
# Retain the same numeric slot across updates and GC. Reject reassigned UIDs.
catalog() {
  local all third uid pkg tag num extra table via ime home k count=0
  via=cmd
  all=$(pkg_call cmd owners -U --user 0) || {
    via=pm; all=$(pkg_call pm owners -U --user 0) || fail "No PM owner list"
  }
  third=$(pkg_call "$via" third -3 -U --user 0) || fail "No third-party package list"
  ime=$(: | settings get secure default_input_method 2>&1) || fail "Cannot check IME"
  home=$(: | cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.HOME 2>&1 | tail -1)
  case "$home" in ?*/?*) ;; *) fail "Cannot check launcher" ;; esac
  case "$ime" in ?*/?*) ;; *) fail "Cannot check IME" ;; esac
  unset owner active
  while read -r tag num extra; do
    case "$tag" in package:?*) ;; *) fail "Bad owner data" ;; esac
    case "$num" in uid:?*) ;; *) fail "Bad owner UID" ;; esac
    uid=${num#uid:}
    case "$uid" in *[!0-9]*) fail "Bad owner digits" ;; 1[0-9][0-9][0-9][0-9]) ;; *) continue ;; esac
    if [ -n "${owner[uid]-}" ]; then owner[uid]=shared; else owner[uid]=$tag; fi
  done <<EOF_OWN
$all
EOF_OWN
  unset scan_argv
  indices=
  while read -r tag num extra; do
    case "$num" in uid:1[0-9][0-9][0-9][0-9]) ;; *) continue ;; esac
    uid=${num#uid:}
    [ "${owner[uid]-}" = "$tag" ] && [ -z "${active[uid]-}" ] || continue
    pkg=${tag#package:}
    case "$pkg" in ''|*[!a-zA-Z0-9._]*|.*|*.|*..*|com.xqn.cf|me.bmax.apatch|com.termux|org.lsposed.*) continue ;; esac
    [ "${#pkg}" -le 140 ] && [ "${ime%%/*}" != "$pkg" ] && [ "${home%%/*}" != "$pkg" ] || continue
    case " $protected " in *" $uid "*) continue ;; esac
    if [ -n "${users[uid]-}" ]; then
      [ "${packages[uid]}" = "$pkg" ] || continue
    else
      users[uid]=$uid packages[uid]=$pkg labels[uid]=$pkg
      bound[uid]=0 dirty[uid]=0 last[uid]= prev[uid]= due[uid]=0 waits[uid]=0
    fi
    active[uid]=1
    scan_argv[count]="$uid:$pkg"
    indices="$indices $uid"
    count=$((count+1))
  done <<EOF_THIRD
$third
EOF_THIRD
  [ "$count" -gt 0 ] || fail "No independent third-party UIDs"
  countapps=$count
  echo "CATALOG eligible=$countapps user=0"
  if [ "$action" = worker ]; then
    for k in $indices; do echo "$k ${packages[k]}"; done > "$D/apps.$boot" || fail "App index"
  fi
}
ancestor=$$
while [ "$ancestor" -gt 1 ]; do
  caller= nextpid=
  while read -r field value rest; do
    case "$field" in Uid:) caller=$value ;; PPid:) nextpid=$value ;; esac
  done < "/proc/$ancestor/status" || fail "Caller check"
  [ -n "$caller" ] && [ -n "$nextpid" ] || fail "Unknown caller"
  protected="$protected $caller"
  ancestor=$nextpid
done
catalog
select_app() {
  slot=$1
  uid=${users[slot]} pkg=${packages[slot]} expect=$uid targets=
  parent=$root/uid_$uid
  aliasdir=$view/uid_$uid
  ssdir=/proc/$ss/root$aliasdir
}
same_parent() {
  local a b
  if [ -n "${pinned[uid]-}" ]; then
    [ "$(stat -L -c '%d:%i' "$parent" 2>/dev/null)" = "${pinned[uid]}" ] || return 1
  fi
  a=$(stat -L -c '%d:%i' "$parent/cgroup.freeze") || return 1
  b=$(stat -L -c '%d:%i' "$ssdir/cgroup.freeze") || return 1
  [ -n "$a" ] && [ "$a" = "$b" ] && [ "$(stat -L -c '%u:%g:%a' "$parent/cgroup.freeze")" = '1000:1000:644' ]
}
empty() {
  [ "$(cat "$1/cgroup.freeze")" = 0 ] && grep -qx 'frozen 0' "$1/cgroup.events" && grep -qx 'populated 0' "$1/cgroup.events"
}
sample_node() {
  req=? frozen=? pop=?
  read -r req < "$1/cgroup.freeze" || return 1
  while read -r key val; do
    case "$key" in frozen) frozen=$val ;; populated) pop=$val ;; esac
  done < "$1/cgroup.events" || return 1
  case "$req$frozen$pop" in [01][01][01]) ;; *) return 1 ;; esac
  sample="$req/$frozen/$pop"
}

# Each snapshot record is PID:starttime:argv0. No argv suffixes or arbitrary
# strings enter the list. Only main and ordinary private app processes qualify.
birth_of() {
  local line
  IFS= read -r line 2>/dev/null < "/proc/$1/stat" || return 1
  set -- ${line##*) }
  [ "$#" -ge 20 ] && [ "$1" != Z ] || return 1
  case "${20}" in ''|0|*[!0-9]*) return 1 ;; esac
  printf '%s\n' "${20}"
}
identify() {
  local id name ids born field real effective saved fs tail
  id=$1
  born=$(birth_of "$id") || return 1
  ids=
  while read -r field real effective saved fs tail; do
    if [ "$field" = Uid: ]; then ids="$real $effective $saved $fs"; break; fi
  done 2>/dev/null < "/proc/$id/status" || return 1
  [ "$ids" = "$uid $uid $uid $uid" ] || return 1
  IFS= read -r -d '' name 2>/dev/null < "/proc/$id/cmdline" || return 1
  case "$name" in
    "$pkg"|"$pkg":?*) ;;
    com.sina.weibo.image)
      # Only this device's observed, non-colon Weibo process qualifies.
      [ "$pkg" = com.sina.weibo ] && [ "$uid" -ge 10000 ] &&
        [ "$(readlink "/proc/$id/exe" 2>/dev/null)" = /system/bin/app_process64 ] &&
        [ "$(tr -d '\000' 2>/dev/null < "/proc/$id/attr/current")" = u:r:untrusted_app:s0:c$(((uid-10000)%256)),c$((256+(uid-10000)/256)),c512,c768 ] &&
        [ "$(grep '^Tgid:' "/proc/$id/status" 2>/dev/null | tr -d '[:space:]')" = "Tgid:$id" ] ||
        { echo "UNVERIFIED Weibo image pid=$id" >&2; return 1; }
      ;;
    *) echo "UNKNOWN pid=$id, unexpected process name" >&2; return 1 ;;
  esac
  case "$name" in *[!a-zA-Z0-9._:-]*) return 1 ;; esac
  [ "${#name}" -lt 160 ] && [ "$born" = "$(birth_of "$id")" ] || return 1
  printf '%s:%s:%s\n' "$id" "$born" "$name"
}
# Scan results locate candidates only. Recheck credentials and birth before use.
scans=0
census() {
  local row owner n born rc tag extra
  # Some mksh configurations split unquoted expansions passed to typeset.
  # Keep each checked UID:package as one argument from catalog to exec.
  local j
  if [ "$#" = 1 ]; then
    set -- "$uid:$pkg"
    seen[uid]=
  else
    set -- "${scan_argv[@]}"
    [ "$#" = "$countapps" ] && [ "$#" -gt 0 ] || fail "Catalog argument count mismatch"
    for j in $indices; do seen[j]=; done
  fi
  scans=$((scans+1))
  row=$("$D/cfscan" "$@") || { rc=$?; fail "Native scan rc=$rc"; }
  while read -r owner n born tag extra; do
    if [ "$owner" = OK ] && [ -z "$n$born$tag$extra" ]; then return 0; fi
    case "$n" in ''|0*|*[!0-9]*) fail "Invalid scanner PID" ;; esac
    case "$born" in ''|*[!0-9]*) fail "Invalid scanner start" ;; esac
    [ -z "$extra" ] || fail "Bad scanner fields"
    case "$tag" in
      '!other'|'!empty'|'!gone'|'!credentials'|'!format'|'!length'|'!dotted'|'!suffix'|'!unreadable'|'!zombie') ;;
      ''|*[!a-zA-Z0-9._:-]*) fail "Invalid scan tag" ;;
    esac
    case "$owner" in 1[0-9][0-9][0-9][0-9]) ;; *) fail "Bad scanner uid" ;; esac
    [ "${active[owner]-}" = 1 ] || fail "Unknown scanner UID"
    seen[owner]="${seen[owner]-} $n:$born:$tag"
  done <<ENDSCAN
$row
ENDSCAN
  fail "Incomplete native scan"
}
# Only for Pupu's duplicated argv[0] and subprocess named top. Never choose
# by PID order, relative age or a previous CFreezer failure record.
pupu_identity() {
  local id born field a b c d rest tg creds
  id=$1 born=$2 tg= creds= role_parent= role_name=
  while read -r field a b c d rest; do
    case "$field" in
      Tgid:) tg=$a ;;
      PPid:) role_parent=$a ;;
      Uid:) creds="$a $b $c $d" ;;
    esac
  done 2>/dev/null < "/proc/$id/status" || return 1
  case "$role_parent" in ''|0*|*[!0-9]*) return 1 ;; esac
  [ "$tg" = "$id" ] && [ "$creds" = "$uid $uid $uid $uid" ] || return 1
  IFS= read -r -d '' role_name 2>/dev/null < "/proc/$id/cmdline" || return 1
  [ "$(birth_of "$id")" = "$born" ]
}
# Verify the parent graph against the current scan. The original and its
# fork have the same argv[0] and executable; PID ordering is not identity.
pupu_app() {
  local context binary
  [ "$role_name" = "$pkg" ] && [ "$role_parent" -gt 1 ] || return 1
  binary=$(readlink "/proc/$1/exe" 2>/dev/null) || return 1
  case "$binary" in /system/bin/app_process64|/system/bin/app_process32) ;; *) return 1 ;; esac
  context=$(tr -d '\000' 2>/dev/null < "/proc/$1/attr/current") || return 1
  case "$context" in u:r:untrusted_app:s0:c*|u:r:untrusted_app_[0-9]*:s0:c*) return 0 ;; *) return 1 ;; esac
}
pupu_main() {
  local role_name role_parent
  pupu_identity "$1" "$2" && pupu_app "$1" && [ "$role_parent" = "${selected_parent:-}" ]
}
pupu_filter() {
  local pair id start tag role_parent role_name keeper helpers expected prefix
  fork_id= top_id= fork_stamp= top_stamp=
  keeper= helpers= expected= filtered= selected_parent=
  for pair in $1; do
    id=${pair%%:*} start=${pair#*:}
    tag=${start#*:} start=${start%%:*}
    case "$tag" in
      "$pkg"|'!other')
        pupu_identity "$id" "$start" || { echo "PUPU_DEFER pid=$id identity"; return 1; }
        if [ "$tag" = "$pkg" ]; then
          pupu_app "$id" || { echo "PUPU_DEFER pid=$id runtime"; return 1; }
          case " $1 " in
            *" $role_parent:"*) prefix=duplicate ;;
            *)
              [ -z "$keeper" ] || { echo "PUPU_DEFER independent_mains"; return 1; }
              keeper=$id selected_parent=$role_parent
              filtered="$filtered $pair"
              continue ;;
          esac
        elif [ "$role_name" = top ]; then
          prefix=top
        else
          echo "PUPU_DEFER pid=$id unexpected_name"
          return 1
        fi
        if [ "$prefix" = duplicate ]; then
          [ -z "$fork_id" ] || return 1
          fork_id=$id fork_stamp=$start
        else
          [ -z "$top_id" ] || return 1
          top_id=$id top_stamp=$start
        fi
        grep -qx '0::/' "/proc/$id/cgroup" ||
          grep -qx "0::/uid_$uid/pid_$role_parent" "/proc/$id/cgroup" || return 1
        [ -z "$expected" ] || [ "$expected" = "$role_parent" ] || { echo "PUPU_DEFER mixed_parents"; return 1; }
        expected=$role_parent helpers="$helpers $prefix=$id"
        ;;
      *) filtered="$filtered $pair" ;;
    esac
  done
  if [ -n "$helpers" ]; then
    [ -n "$keeper" ] && [ "$expected" = "$keeper" ] || { echo "PUPU_DEFER no_verified_parent"; return 1; }
    echo "PUPU_SELECT main=$keeper helpers:$helpers"
  fi
  return 0
}
snapshot() {
  local pair list n token tag cause purpose filtered
  purpose=${1-}
  main= records= count=0 mains=0 uncertain=0
  if [ "$#" = 2 ]; then
    list=$2
  else
    census one
    list=${seen[slot]}
  fi
  if [ "$pkg" = com.pupumall.customer ] && [ -n "$list" ]; then
    if ! pupu_filter "$list"; then uncertain=1; return 0; fi
    list=$filtered
  fi
  for pair in $list; do
    n=${pair%%:*}
    [ "$n" -gt 1 ] && [ "$n" != "$ss" ] || fail "Invalid PID"
    tag=${pair#*:*:}
    cause=
    case "$tag" in
      '!'*) cause=${tag#?} ;;
      "$pkg"|"$pkg":?*) ;;
      com.sina.weibo.image) [ "$pkg" = com.sina.weibo ] || fail "Wrong image UID" ;;
      *) fail "Inconsistent scanner output" ;;
    esac
    # Native records are provisional. Strict mode, post-join, and all
    # mutation paths still independently check identity and start time.
    token=$pair
    if [ -z "$cause" ] && { [ "$purpose" != settle ] || [ "$tag" = com.sina.weibo.image ]; }; then
      if ! token=$(identify "$n") || [ "$token" != "$pair" ]; then cause=recheck; fi
    fi
    if [ -n "$cause" ]; then
      [ "$purpose" = settle ] || fail "Cannot verify pid=$n reason=$cause"
      uncertain=1
      echo "UNRESOLVED uid=$uid pid=$n reason=$cause"
      continue
    fi
    if [ "${token#*:*:}" = "$pkg" ]; then
      mains=$((mains+1))
      main=$n
    fi
    count=$((count+1))
    if [ "$count" -gt 32 ]; then uncertain=1; return 0; fi
    records="$records $token"
  done
  if [ "$mains" -gt 1 ]; then
    main=
    [ "$purpose" = settle ] || fail "Multiple main processes:$records"
  fi
  case "$purpose" in poll|settle) return 0 ;; esac
  echo "$pkg uid=$uid main=${main:-none} count=$count"
  [ -n "$main" ] || fail "NO_MAIN: open $pkg and return to the terminal"
}
select_target() {
  pid=${1%%:*}
  details=${1#*:}
  birth=${details%%:*}
  name=${details#*:}
  rel=/uid_$uid/pid_$pid
  leaf=$root$rel
}
current() {
  if [ "$pkg" = com.pupumall.customer ] && [ "$name" = "$pkg" ]; then
    pupu_main "$pid" "$birth" || return 1
  fi
  [ "$(identify "$pid")" = "$pid:$birth:$name" ]
}
# Only a previously scanned direct fork can share Pupu's main leaf.
fork_ok() {
  local role_parent role_name child stamp
  child=$1 stamp=$2
  [ "$pkg" = com.pupumall.customer ] && [ "$name" = "$pkg" ] &&
    [ "$pid" = "$main" ] && pupu_identity "$child" "$stamp" &&
    [ "$role_parent" = "$pid" ] || return 1
  if [ "$child" = "${fork_id-}" ]; then
    pupu_app "$child" || return 1
    [ "$(readlink "/proc/$child/exe")" = "$(readlink "/proc/$pid/exe")" ] || return 1
  else
    [ "$child" = "${top_id-}" ] && [ "$role_name" = top ] || return 1
  fi
  [ "$(tr -d '\000' < "/proc/$child/attr/current")" = "$(tr -d '\000' < "/proc/$pid/attr/current")" ] &&
    [ "$(birth_of "$child")" = "$stamp" ]
}
inherited() {
  local expected_birth
  case "$1" in
    "${fork_id-}") expected_birth=$fork_stamp ;;
    "${top_id-}") expected_birth=$top_stamp ;;
    *) return 1 ;;
  esac
  fork_ok "$1" "$expected_birth" && grep -qx "0::$rel" "/proc/$1/cgroup"
}
pair_fork() {
  local t
  [ "$pkg" = com.pupumall.customer ] && [ -n "${fork_id-}" ] || return 0
  for t in $targets; do
    [ "${t%%:*}" = "$main" ] || continue
    select_target "$t"
    if inherited "$fork_id"; then current && in_leaf; return; fi
    [ "$moves" -lt 2048 ] || return 1
    enabled
    enforcing
    same_parent && visible && current && in_leaf &&
      idle "$parent" && fork_ok "$fork_id" "$fork_stamp" &&
      grep -qx '0::/' "/proc/$fork_id/cgroup" &&
      [ "$(birth_of "$pid")" = "$birth" ] && idle "$leaf" &&
      [ "$(birth_of "$fork_id")" = "$fork_stamp" ] || return 1
    critical=1
    echo "$fork_id" > "$leaf/cgroup.procs" || fail "PAIR_WRITE pid=$fork_id"
    current && inherited "$fork_id" && in_leaf || fail "PAIR_VERIFY pid=$fork_id"
    critical=0
    moves=$((moves+1))
    joins=$((joins+1))
    echo "PAIR_JOIN main=$pid child=$fork_id"
    return 0
  done
  return 1
}
in_leaf() {
  local ids v found=0
  grep -qx "0::$rel" "/proc/$pid/cgroup" || return 1
  ids=$(cat "$leaf/cgroup.procs") || return 1
  [ -n "$ids" ] || return 1
  for v in $ids; do
    if [ "$v" = "$pid" ]; then found=1; else inherited "$v" || return 1; fi
  done
  [ "$found" = 1 ]
}
visible() {
  local a b
  a=$(stat -L -c '%d:%i' "$leaf/cgroup.freeze") || return 1
  b=$(stat -L -c '%d:%i' "$ssdir/pid_$pid/cgroup.freeze") || return 1
  [ -n "$a" ] && [ "$a" = "$b" ] &&
  [ "$(stat -L -c '%u:%g:%a' "$leaf/cgroup.freeze")" = 1000:1000:644 ] &&
  grep -qx 'nr_descendants 0' "$leaf/cgroup.stat" &&
  ls -Zd "$leaf/cgroup.freeze" | grep -Fq 'u:object_r:cgroup_bpf:s0'
}
validate_tree() {
  local child id direct stage
  stage=${1-normal}
  same_parent || fail "Existing R5 UID bind not visible to system_server. Stop this test."
  for child in "$view/apps/uid_$uid" "$view/system/uid_$uid" "/proc/$ss/root$view/apps/uid_$uid" "/proc/$ss/root$view/system/uid_$uid"; do
    if [ -e "$child" ] || [ -L "$child" ]; then fail "Conflicting group: $child"; fi
  done
  direct=$(cat "$parent/cgroup.procs") && [ -z "$direct" ] || fail "Direct UID members"
  set +f
  set -- "$parent"/*
  set -f
  for child do
    [ -d "$child" ] || continue
    id=${child##*/pid_}
    case "$id" in ''|*[!0-9]*) fail "Unknown UID subtree" ;; esac
    [ "$child" = "$parent/pid_$id" ] || fail "Unknown UID path"
    if [ "$stage" = shape ]; then
      if ! grep -qx 'nr_descendants 0' "$child/cgroup.stat" 2>/dev/null; then
        [ ! -d "$child" ] || fail "Unexpected subtree uid=$uid pid=$id"
      fi
      continue
    fi
    case "$targets" in *" $id:"*) continue ;; esac
    # A process can exit while frozen. Leave all orphan controls untouched.
    if ! empty "$child" 2>/dev/null; then
      if ! { [ ! -e "/proc/$id" ] && grep -qx 'populated 0' "$child/cgroup.events" &&
        direct=$(cat "$child/cgroup.procs") && [ -z "$direct" ]; } 2>/dev/null; then
        if [ "$stage" = preflight ]; then reuse_pid=$id reuse_reason=sibling; return 1; fi
        fail "Busy or unexpected sibling $id"
      fi
    fi
    if ! grep -qx 'nr_descendants 0' "$child/cgroup.stat" 2>/dev/null; then
      if [ "$stage" = preflight ] && [ ! -d "$child" ]; then reuse_pid=$id reuse_reason=gone; return 1; fi
      fail "Unexpected subtree $id"
    fi
  done
}
idle() {
  sample_node "$1" && { [ "$sample" = 0/0/1 ] || [ "$sample" = 0/0/0 ]; }
}
# Check all candidates before the first write. Do not put a PID in a
# frozen group or move a process from another application's hierarchy.
inspect_groups() {
  local token
  validate_tree
  sample_node "$parent" || fail "UID events"
  echo "UID=$sample"
  if [ "$mode" = arm ]; then idle "$parent" || fail "UID busy"; fi
  for token in $targets; do
    select_target "$token"
    current || fail "Changed pid=$pid"
    if [ -d "$leaf" ]; then
      visible || fail "Unexpected PID group $pid"
      if [ "$mode" = arm ]; then idle "$leaf" || fail "PID $pid busy. Open $pkg to thaw first"; fi
    fi
    if in_leaf; then
      sample_node "$leaf" || fail "PID events"
      echo "READY pid=$pid name=$name state=$sample"
    elif grep -qx '0::/' "/proc/$pid/cgroup"; then
      if [ -d "$leaf" ]; then empty "$leaf" || fail "PID $pid path occupied"; fi
      echo "MISSING pid=$pid name=$name group=/"
      if [ "$mode" = watch ] || [ "$mode" = attached ]; then fail "Missing PID path. Wait for AUTO_READY"; fi
    else
      fail "Unexpected group or mixed membership pid=$pid"
    fi
  done
}
# In-memory ledger, never import a directory by a pattern or from another boot.
# key = UID:PID:device:inode. Reused PIDs cannot trigger removal.
leaf_key() {
  local object
  [ -d "$leaf" ] && [ ! -L "$leaf" ] || return 1
  object=$(stat -L -c '%d:%i' "$leaf") || return 1
  case "$object" in ''|:*|*:|*[!0-9:]*) return 1 ;; *:*) ;; *) return 1 ;; esac
  key="$uid:$pid:$object"
}
gc_safe() {
  local members
  [ ! -e "/proc/$pid" ] && leaf_key && [ "$key" = "$item" ] &&
    same_parent && visible && idle "$parent" &&
    sample_node "$leaf" && [ "$sample" = 0/0/0 ] &&
    members=$(cat "$leaf/cgroup.procs") && [ -z "$members" ]
}
collect() {
  local item rest since left pending entry key
  left= pending=
  for item in $owned; do
    pick=${item%%:*}
    [ -n "${users[pick]-}" ] || fail "GC invalid UID"
    [ "${active[pick]-}" = 1 ] || { left="$left $item"; continue; }
    select_app "$pick"
    rest=${item#*:}
    pid=${rest%%:*}
    case "$pid" in ''|0*|1|*[!0-9]*) fail "GC invalid PID" ;; esac
    leaf=$parent/pid_$pid
    if [ ! -e "/proc/$pid" ] && gc_safe; then
      since=
      for entry in $queued; do
        if [ "${entry%:*}" = "$item" ]; then since=${entry##*:}; break; fi
      done
      if [ -z "$since" ]; then
        since=$elapsed
        echo "GC_WAIT uid=$uid pid=$pid elapsed=$elapsed"
      elif [ "$((elapsed-since))" -ge 30 ]; then
        enabled
        enforcing
        [ "$(pidof system_server)" = "$ss" ] || fail "system_server changed"
        if gc_safe && [ ! -e "/proc/$pid" ] && rmdir "$leaf"; then
          removed=$((removed+1))
          echo "GC_OK uid=$uid pid=$pid elapsed=$elapsed removed=$removed"
          continue
        fi
        echo "GC_DEFER uid=$uid pid=$pid"
        since=$elapsed
      fi
      pending="$pending $item:$since"
    fi
    left="$left $item"
  done
  owned=$left queued=$pending
}
# Fields 14..17 include CPU of waited-for children. No conversion to mAh.
report() {
  local statline ticks
  ticks=unknown
  if IFS= read -r statline 2>/dev/null < "/proc/$$/stat"; then
    set -- ${statline##*) }
    if [ "$#" -ge 15 ]; then ticks=$((${12}+${13}+${14}+${15})); fi
  fi
  echo "MONITOR elapsed=${elapsed}s joins=$moves removed=$removed polls=$round audits=$audits cpu_ticks=$ticks sleep_s=$delay scans=$scans skipped=$skipped fastwait=$fastwait events=$signals fallback=$fallback wait_ok=$wait_ok wait_errors=$wait_errors"
}
# Retry observations only. Keep critical set on identity or binding loss.
confirm_move() {
  local original_key attempt why
  original_key=$key
  for attempt in 1 2 3 4; do
    if [ "$attempt" != 1 ]; then sleep 0.5 || fail "sleep"; fi
    leaf_key && [ "$key" = "$original_key" ] && same_parent && visible ||
      fail "MOVED_VIEW_CHANGED uid=$uid pid=$pid"
    if current; then
      if in_leaf && current; then
        if [ "$attempt" != 1 ]; then echo "MOVE_RECOVER uid=$uid pid=$pid attempt=$attempt"; fi
        return 0
      fi
      why=membership
    else
      why=identity
    fi
    echo "MOVE_RECHECK uid=$uid pid=$pid reason=$why attempt=$attempt"
  done
  if current && grep -qx "0::$rel" "/proc/$pid/cgroup" && current; then
    # Correct destination but unexpected co-members. Isolate this UID.
    critical=0
    fail "MOVE_DEFER uid=$uid pid=$pid mixed_or_unstable"
  fi
  if [ ! -e "/proc/$pid" ] && empty "$leaf" && [ ! -e "/proc/$pid" ]; then
    critical=0
    fail "MOVE_EXIT uid=$uid pid=$pid empty"
  fi
  fail "MOVE_UNVERIFIED uid=$uid pid=$pid"
}
join_groups() {
  local token key
  for token in $targets; do
    select_target "$token"
    if in_leaf; then continue; fi
    enabled
    [ "$moves" -lt 2048 ] || fail "Session migration limit"
    if [ ! -d "$leaf" ]; then
      mkdir "$leaf" || fail "Cannot create $leaf"
      empty "$leaf" && chmod 0755 "$leaf" && chown 1000:1000 "$leaf/cgroup.freeze" &&
        chmod 0644 "$leaf/cgroup.freeze" || fail "Cannot prepare group, reboot to clear"
      leaf_key || fail "Missing new group identity"
      owned="$owned $key"
    else
      leaf_key || fail "Missing old group identity"
      case " $owned " in *" $key "*) ;; *) fail "Unowned PID path" ;; esac
    fi
    same_parent && visible && idle "$parent" && empty "$leaf" || fail "Group changed pid=$pid"
    grep -qx '0::/' "/proc/$pid/cgroup" && current || fail "Target changed pid=$pid"
    enabled
    leaf_key || fail "Missing group"
    case " $owned " in *" $key "*) ;; *) fail "Replaced PID path" ;; esac
    current && grep -qx '0::/' "/proc/$pid/cgroup" || fail "Target moved pid=$pid"
    critical=1
    echo "$pid" > "$leaf/cgroup.procs" || fail "Cannot migrate pid=$pid"
    confirm_move
    critical=0
    moves=$((moves+1))
    joins=$((joins+1))
    now_cs || fail "Missing uptime"
    wall=$(date +%s)
    echo "JOIN pid=$pid name=$name epoch_s=$wall at_cs=$cs since_seen_ms=$(((cs-first[slot])*10))"
  done
}

now_cs() {
  local unused frac
  read -r stamp unused < /proc/uptime || return 1
  frac=${stamp#*.}00
  cs=$(( ${stamp%%.*} * 100 + 1${frac:0:2} - 100 ))
}
new_parent() {
  local path
  for path in "$parent" "$aliasdir" "$ssdir" "$view/apps/uid_$uid" "$view/system/uid_$uid" "/proc/$ss/root$view/apps/uid_$uid" "/proc/$ss/root$view/system/uid_$uid"; do
    if [ -e "$path" ] || [ -L "$path" ]; then fail "Conflicting path $path"; fi
  done
}
create_parent() {
  local token
  new_parent
  for token in $targets; do
    select_target "$token"
    current && grep -qx '0::/' "/proc/$pid/cgroup" || fail "Unexpected group or PID"
  done
  mkdir "$parent" && empty "$parent" && chmod 0755 "$parent" &&
    chown 1000:1000 "$parent/cgroup.freeze" && chmod 0644 "$parent/cgroup.freeze" || fail "Cannot prepare UID"
  mkdir "$aliasdir" && mount -o bind "$parent" "$aliasdir" && same_parent || fail "UID bind failed. Stop."
  treeid=$(stat -L -c '%d:%i' "$parent") || fail "UID stat"
  echo "$pkg $treeid" > "$D/tree.$boot.$uid" || fail "UID journal"
  echo "BIND_OK uid=$uid"
}
policytool=/data/adb/ap/bin/magiskpolicy
apply_live() {
  local key path
  for path in "$parent" "$leaf" "$leaf/cgroup.freeze" "$leaf/cgroup.events" "$parent/cgroup.freeze" "$parent/cgroup.events"; do
    ls -Zd "$path" | grep -Fq 'u:object_r:cgroup_bpf:s0' || fail "Unexpected object label: $path"
  done
  enabled && same_parent && current && in_leaf || fail "Target changed. No policy update."
  echo "BEFORE system_server -> cgroup_bpf"
  check_av
  if [ -z "$missing" ]; then
    echo "All requested accesses already allowed. No policy update."
    return 0
  fi
  [ -x "$policytool" ] && [ "$policytool" -ef /data/adb/apd ] || fail "Expected APatch 11224 policy tool not found"
  [ "$(stat -L -c '%u:%a' "$policytool")" = '0:700' ] || fail "Unexpected APatch tool owner or mode"
  set --
  for key in $missing; do
    case "$key" in
      dir.search|file.open|file.read|file.getattr|file.write)
        set -- "$@" "allow system_server cgroup_bpf ${key%.*} ${key#*.}" ;;
      *) fail "Unexpected permission" ;;
    esac
  done
  [ "$#" -gt 0 ] || fail "Empty policy change"
  echo "LIVE: system_server and all cgroup_bpf objects of these classes, until reboot"
  printf '%s\n' "$@"
  "$policytool" --live "$@" || fail "APatch live load failed. Reboot to discard any changes."
  echo "AFTER system_server -> cgroup_bpf"
  check_av
  [ -z "$missing" ] || fail "Policy verification failed. Stop and reboot to discard live changes."
  echo "POLICY OK, Enforcing. Reboot after the test to clear live rules."
}

runtime_probe() {
  local p ok
  enabled
  p=$root/cfv2_r5_probe_$$
  mkdir "$p" || fail "Cannot create temporary empty cgroup"
  ok=0
  if empty "$p" && [ -w "$p/cgroup.freeze" ] &&
     grep -qx 'nr_descendants 0' "$p/cgroup.stat" &&
     [ -f "$p/cgroup.procs" ] && [ -z "$(cat "$p/cgroup.procs")" ]; then
    ok=1
  fi
  version=unknown
  if [ -f "$p/cgroup.cezanne" ]; then
    read -r version < "$p/cgroup.cezanne" || version=invalid
  fi
  rmdir "$p" || fail "Probe cleanup failed. Stop."
  case "$version" in
    1.0.0-beta.1) echo BETA1_VERIFIED ;;
    1.1.0-cezanne.6) echo R6_VERIFIED ;;
    unknown) [ "$manual" = 1 ] || fail "R6 not detected. R5 requires explicit start-r5." ;;
    *) fail "Unexpected freezer version" ;;
  esac
  [ "$ok" = 1 ] || fail "No live freezer interface. Do not reload."
  echo "LIVE_INTERFACE_OK empty group removed."
}
# Separate structural trust from live membership. Read only. A stale PID
# never authorizes reuse and a rescan cannot inherit the original targets.
reuse_members() {
  local tok fresh
  reuse_reason=unstable reuse_pid=-
  [ "$uncertain" = 0 ] && [ "$mains" -le 1 ] || return 1
  for tok in $targets; do
    select_target "$tok"
    reuse_pid=$pid
    if ! current; then
      fresh=$(birth_of "$pid") || fresh=
      if [ -z "$fresh" ]; then reuse_reason=gone_or_unreadable
      elif [ "$fresh" != "$birth" ]; then reuse_reason=pid_reused
      else reuse_reason=identity; fi
      return 1
    fi
    if in_leaf; then
      if ! visible; then
        if ! current || [ ! -d "$leaf" ]; then reuse_reason=changed; return 1; fi
        fail "Bad PID view uid=$uid pid=$pid"
      fi
    elif [ -d "$leaf" ] || ! grep -qx '0::/' "/proc/$pid/cgroup" 2>/dev/null; then
      reuse_reason=membership
      return 1
    fi
  done
  return 0
}
preflight_uid() {
  local attempt
  # Structural conflicts and unknown trees still abort before takeover.
  validate_tree shape
  for attempt in 1 2; do
    if [ "$attempt" = 2 ]; then census one; fi
    snapshot settle "${seen[slot]}"
    targets=$records
    if reuse_members && validate_tree preflight; then
      bound[slot]=1
      echo "REUSE $pkg uid=$uid count=$count"
      return 0
    fi
    if [ "$attempt" = 1 ]; then
      echo "PREFLIGHT_RESCAN $pkg uid=$uid pid=$reuse_pid reason=$reuse_reason"
    fi
  done
  # 2 means trusted parent only. No membership adoption, GC or writes.
  targets= records= bound[slot]=2
  deferred=$((deferred+1))
  echo "PREFLIGHT_DEFER $pkg uid=$uid pid=$reuse_pid reason=$reuse_reason"
}
# Preflight both sides before retiring the old service. Never touch a
# pre-existing tree unless this boot's journal and the kernel view agree.
census
echo NATIVE_SCAN_OK
runtime_probe
deferred=0 live=0
if [ -z "$missing" ]; then live=1; fi
for slot in $indices; do
  select_app "$slot"
  if [ ! -d "$parent" ]; then new_parent; continue; fi
  trusted=0
  pin=$(stat -L -c '%d:%i' "$parent") || fail "Cannot stat UID tree $uid"
  [ -n "$pin" ] || fail "Missing UID identity $uid"
  if [ -f "$D/tree.$boot.$uid" ] && [ "$(cat "$D/tree.$boot.$uid")" = "$pkg $pin" ]; then trusted=1; fi
  [ "$trusted" = 1 ] || fail "Unrecognized existing UID tree $uid"
  [ "$live" = 1 ] || fail "Existing groups without active permissions"
  pinned[uid]=$pin
  same_parent || fail "UID $uid not visible to system_server"
  preflight_uid
done
if [ "$action" = check ]; then
  if [ "$deferred" != 0 ]; then echo "CHECK_DEFERRED count=$deferred"; exit 2; fi
  echo CHECK_OK; exit 0
fi
if [ "$action" != worker ]; then
  if writer "$old/confirmed.$boot" "$old/trial.log"; then
    [ "$legacy" = 1 ] || fail "Unexpected active module"
    echo "STOP_010 pid=$worker"
    : > "$old/stop.$boot" || fail "Cannot signal old worker"
    n=0
    while writer "$old/confirmed.$boot" "$old/trial.log"; do
      n=$((n+1)); [ "$n" -lt 25 ] || fail "Old service busy. No new worker."
      sleep 1
    done
    tail -5 "$old/trial.log" | grep -q '^SERVICE_EXIT .*rc=0' || fail "Old service exit not confirmed"
  fi
  if [ -f "$old/wait.$boot" ]; then fail "Old service is awaiting confirmation"; fi
  if [ -n "$handoff" ]; then
    writer "$mark" "$log" && [ "$worker" = "$handoff" ] || fail "$from changed, retry start"
    echo "STOP_${from} pid=$worker, waiting up to 40s"
    : > "$stopfile" || fail "Cannot request stop"
    n=0
    while writer "$mark" "$log"; do
      n=$((n+1)); [ "$n" -lt 40 ] || fail "$from busy. No second worker."
      sleep 1
    done
    tail -5 "$log" | grep -qx 'EXIT rc=0' || fail "$from normal exit not confirmed"
    echo "${from}_STOPPED"
  fi
  if [ -f "$stopfile" ]; then mv "$stopfile" "$D/previous-stop" || fail "Stop flag"; fi
  if [ "$manual" = 1 ]; then : > "$D/confirmed.$boot" || fail "Confirmation record"; fi
  if [ -f "$log" ]; then mv "$log" "$D/previous.log" || fail "Log rotation"; fi
  echo "Starting background worker"
  nohup /system/bin/sh "$0" worker "$@" </dev/null >"$log" 2>&1 &
  child=$!
  n=0
  while [ "$n" -lt 20 ]; do
    sleep 1
    if ! kill -0 "$child" 2>/dev/null; then tail -20 "$log"; fail "Worker exited"; fi
    if grep -q '^BRIDGE_READY' "$log"; then tail -12 "$log"; exit 0; fi
    n=$((n+1))
  done
  echo "STARTING pid=$child. Check status."
  exit 0
fi
if writer "$old/confirmed.$boot" "$old/trial.log"; then fail "Previous worker still running"; fi
# Keep a separate retry state per UID, reset immediately on PID or birth change.
run_side() {
  local side sig prior prevsig deadline wait_s
  side=$1 sig=$2 prior=$3 prevsig=$4 deadline=$5 wait_s=$6
  if [ "$sig" = "$prevsig" ] && [ "$elapsed" -lt "$deadline" ]; then
    skipped=$((skipped+1))
    return 0
  fi
  if [ "$sig" != "$prevsig" ]; then wait_s=0; fi
  # Unresolved rows block this UID. Pupu can exclude verified helpers below.
  case "$sig" in
    *':!'*) fastwait=$((fastwait+1)) ;;
  esac
  reason=changed
  # One batch settle window, not a chain of multi-second per-app sleeps.
  if [ -n "$sig" ] && [ "$sig" != "$prevsig" ] && [ "$sig" != "$prior" ]; then
    first[side]=$batch_cs
    prev[side]=$sig due[side]=0 waits[side]=0 last[side]=
    settle_batch=1
    return 0
  fi
  if [ -n "$sig" ] && [ "$sig" = "$prior" ] && [ "$audit" = 0 ]; then return 0; fi
  if [ -z "$sig" ]; then
    last[side]= prev[side]= waits[side]=0 due[side]=0
    return 0
  fi
  case "$sig" in
    *':!'*)
      if [ "${packages[side]}" = com.pupumall.customer ]; then
        transaction "$side" "$sig" "$prior" "$7"
      else
        reason=identity result= mains=0 count=0 uncertain=1
      fi ;;
    *) transaction "$side" "$sig" "$prior" "$7" ;;
  esac
  if [ -n "$sig" ] && [ -z "$result" ]; then
    case "$wait_s" in 0) wait_s=1 ;; 1) wait_s=3 ;; 3) wait_s=6 ;; 6) wait_s=12 ;; 12) wait_s=24 ;; 48) wait_s=96 ;; 96|180) wait_s=180 ;; *) wait_s=48 ;; esac
    if [ "$reason" = startup ] && [ "$((batch_cs-first[side]))" -lt 1200 ]; then wait_s=1; fi
    deadline=$((elapsed+wait_s))
    if [ "$wait_s" -le 12 ]; then echo "RETRY ${labels[side]} reason=$reason mains=$mains count=$count uncertain=$uncertain backoff_s=$wait_s"; fi
  else
    wait_s=0 deadline=0
  fi
  last[side]=$result prev[side]=$sig due[side]=$deadline waits[side]=$wait_s
}
# Reconcile only AFTER all individual writes have been verified.
# New processes must pass a fresh full stabilization cycle before migration.
# Only retry reads. Do not accept a shared leaf or rewrite a migrated PID.
verify_joined() {
  local attempt members member detail
  for attempt in 1 2 3 4; do
    enabled
    if ! current; then
      if [ ! -e "/proc/$pid" ] && empty "$leaf" && visible; then
        echo "POST_EXIT $which pid=$pid after_snapshot=1"
        reason=late_exit
        return 1
      fi
      fail "POST_IDENTITY $which pid=$pid"
    fi
    if ! grep -qx "0::$rel" "/proc/$pid/cgroup"; then
      detail=path
    else
      members=$(cat "$leaf/cgroup.procs") || fail "POST_READ $which pid=$pid"
      detail=empty
      if in_leaf; then detail=ok; else
      for member in $members; do
        if [ "$member" != "$pid" ]; then detail="extra_pid=$member"; break; fi
        detail=unverified
      done
      fi
      if [ "$detail" = ok ]; then
        visible || fail "POST_VISIBLE $which pid=$pid"
        if [ "$attempt" != 1 ]; then echo "POST_RECOVER $which pid=$pid attempt=$attempt"; fi
        return 0
      fi
    fi
    echo "POST_WAIT $which pid=$pid reason=$detail attempt=$attempt"
    if [ "$attempt" != 4 ]; then sleep 0.5 || fail "sleep"; fi
  done
  fail "POST_MEMBERSHIP $which pid=$pid reason=$detail"
}
post_join() {
  local old new added=0 gone=0
  snapshot settle
  for old in $targets; do
    select_target "$old"
    case " $records " in
      *" $old "*) verify_joined || return 1 ;;
      *" $pid:"*) fail "Reused or renamed PID $which pid=$pid" ;;
      *)
        if [ -e "/proc/$pid" ]; then
          current && in_leaf || fail "Unverified old PID $which pid=$pid"
          reason=scan_gap
          return 1
        fi
        empty "$leaf" && visible || fail "Exited PID group busy $which pid=$pid"
        gone=$((gone+1))
        echo "POST_EXIT $which pid=$pid" ;;
    esac
  done
  for new in $records; do
    case " $targets " in
      *" $new "*) ;;
      *) added=$((added+1)); echo "POST_NEW $which pid=${new%%:*}" ;;
    esac
  done
  if [ "$added$gone$uncertain" != 000 ] || [ "$mains" != "$expected_mains" ]; then
    echo "RECHECK $which added=$added gone=$gone uncertain=$uncertain mains=$mains joined=$joins"
    reason=post_join
    return 1
  fi
  return 0
}
private_only() {
  local item
  [ "$count" -gt 0 ] && [ "$pkg" != com.pupumall.customer ] || return 1
  for item in $records; do
    case "${item#*:*:}" in "$pkg":?*) ;; *) return 1 ;; esac
  done
}
manage() {
  local expected_mains
  local which signature donekey known token previous pass need
  which=$1 signature=$2 donekey=$3 known=$4
  select_app "$which"
  which=${labels[slot]}
  result=$donekey
  if [ -z "$signature" ]; then
    if [ -n "$donekey" ]; then echo "NO_PIDS $which"; fi
    result=
    return
  fi
  if [ "$signature" = "$donekey" ] && [ "$audit" = 0 ]; then return; fi
  result=
  # Do not move a short-lived launch process or its inherited children.
  # Leave the entire UID untouched until the next stable snapshot.
  if [ "$pkg" = com.pupumall.customer ]; then
    case "$signature" in
      *":$pkg:tongdun "*) reason=startup; return 0 ;;
      *":$pkg:tongdun") reason=startup; return 0 ;;
    esac
  fi
  snapshot settle "$signature"
  if [ "$uncertain" != 0 ]; then reason=identity; return 0; fi
  expected_mains=$mains
  if [ "$mains" = 0 ]; then
    private_only || { reason=no_main; return 0; }
    echo "PRIVATE_ONLY $which count=$count"
  elif [ "$mains" != 1 ]; then reason=multiple_main; return 0; fi
  targets=$records
  if [ "$pkg" = com.pupumall.customer ]; then
    # /proc starttime uses USER_HZ=100 on cezanne. Avoid the first
    # snapshot racing ahead of the transient service on cold launches.
    for token in $targets; do
      select_target "$token"
      if [ "$pid" = "$main" ]; then
        if [ "$((batch_cs-birth))" -lt 700 ]; then reason=startup; return 0; fi
      fi
    done
  fi
  if [ "$known" = 2 ]; then
    # Always retry in the UID transaction. No mutation before a fresh
    # complete identity, mount and membership verification succeeds.
    reason=preflight
    [ -n "${pinned[uid]-}" ] && same_parent || fail "UID binding changed uid=$uid"
    reuse_members || return 0
    validate_tree
    package_check cmd || package_check pm || fail "Cannot verify deferred package"
    known=1 bound[slot]=1
    echo "REUSE_RECOVERED $which uid=$uid count=$count"
  fi
  parent_before=${selected_parent-}
  need=0
  for token in $targets; do
    select_target "$token"
    if ! in_leaf; then need=1; fi
  done
  if [ "$pkg" = com.pupumall.customer ] && [ -n "${fork_id-}" ] && grep -qx '0::/' "/proc/$fork_id/cgroup"; then need=1; fi
  previous=${dirty[slot]}
  if [ "$need" = 0 ] && [ "$previous" = 0 ]; then
    [ "$known" = 1 ] || fail "Unexpected existing group"
    validate_tree
    if [ -z "$donekey" ]; then
      mode=attached
      inspect_groups
      echo "AUTO_READY $which main=${main:-none} count=$count joins=0 total=$moves"
    fi
    result=$signature
    return
  fi
  echo "CANDIDATE $which main=${main:-none} count=$count"
  enabled
  snapshot settle
  if [ "$pkg" = com.pupumall.customer ] && { [ "${selected_parent-}" != "$parent_before" ] || [ "${seen[slot]}" != "$signature" ]; }; then
    echo "PUPU_DEFER changed_before_join"
    return 0
  fi
  if [ "$uncertain" != 0 ] || [ "$mains" != "$expected_mains" ] || [ "$records" != "$targets" ]; then
    echo "WAIT $which process list changed"
    return 0
  fi
  enforcing
  [ "$(pidof system_server)" = "$ss" ] || fail "system_server changed"
  package_check cmd || package_check pm || fail "Cannot verify package"
  enabled
  if [ "$known" = 0 ]; then
    create_parent
    bound[slot]=1
  fi
  validate_tree
  joins=0
  if [ "$need" = 1 ]; then
    for token in $targets; do
      select_target "$token"
      if [ -d "$leaf" ] && ! idle "$leaf"; then
        reason=frozen
        echo "WAIT_THAW $which pid=$pid. Open $pkg."
        return 0
      fi
    done
    mode=arm
    inspect_groups
    enabled
    join_groups
  fi
  fork_before="${fork_id-}:${fork_stamp-}"
  dirty[slot]=1
  post_join || return 0
  mode=attached
  inspect_groups
  if [ "$live" = 0 ]; then
    critical=1
    apply_live
    live=1 critical=0
  fi
  if [ "$pkg" = com.pupumall.customer ] && [ "$fork_before" != "${fork_id-}:${fork_stamp-}" ]; then
    echo "PAIR_DEFER changed_after_join"
    reason=changed
    return 0
  fi
  pair_fork || { echo "PAIR_DEFER main=$main"; reason=identity; return 0; }
  dirty[slot]=0
  echo "AUTO_READY $which main=${main:-none} count=$count joins=$joins total=$moves"
  result=$signature
}
# Isolate transient process churn to a single UID. Abort globally on any
# unverified write or failed policy transaction. Never source a state file.
transaction() {
  local file outcome ok b d rc critical
  file=$D/txn.$boot
  : > "$file" || fail "No private state"
  (
    prefix=GUARD critical=0 result= mains=0 count=0 uncertain=0
    select_app "$1"
    trap 'rc=$?; printf "%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n" "$critical" "$moves" "$owned" "$live" "${bound[slot]}" "${dirty[slot]}" "$result" "$reason" "$mains" "$count" "$uncertain" "$scans" "$slot" "$rc" > "$file"' EXIT
    manage "$@"
    exit 0
  )
  outcome=$?
  IFS='|' read -r critical moves owned live b d result reason mains count uncertain scans ok rc < "$file" || fail "Incomplete transaction"
  [ "$ok" = "$1" ] && [ "$rc" = "$outcome" ] || fail "Invalid transaction"
  bound[ok]=$b dirty[ok]=$d
  [ "$critical" = 0 ] || fail "Unverified write uid=$ok. Stop and inspect."
  if [ "$outcome" != 0 ]; then
    result= reason=guard
    echo "DEFER uid=$ok"
  fi
}
# Read-only /proc change hints. Never authorize a migration from a hint.
hint= signals=0 fallback=0 wait_ok=0 wait_errors=0
trap 'echo "EXIT rc=$?"' EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
get_hint() {
  local value rc
  rc=0
  value=$("$D/cfwait4" "${hint:--}" "$1") || rc=$?
  if [ "$rc" = 0 ]; then
    case "$value" in *[!0-9a-f]*|'') rc=10 ;; esac
    [ "${#value}" = 16 ] || rc=10
  fi
  if [ "$rc" != 0 ]; then
    wait_errors=$((wait_errors+1))
    if [ "$fallback" = 0 ] || [ "$((wait_errors%30))" = 0 ]; then
      echo "WAIT4_FALLBACK rc=$rc count=$wait_errors retry_in_s=2"
    fi
    fallback=1 hint=
    return 1
  fi
  if [ "$fallback" = 1 ]; then echo "WAIT4_RECOVERED errors=$wait_errors"; fi
  if [ -n "$hint" ] && [ "$value" != "$hint" ]; then signals=$((signals+1)); fi
  fallback=0 hint=$value
  if [ "$1" != 0 ]; then
    wait_ok=$((wait_ok+1))
    if [ "$wait_ok" = 1 ]; then echo "WAIT4_OK events=$signals"; fi
  fi
  return 0
}
start_events() {
  if get_hint 0; then echo WAIT4_READY; fi
}
pause_for_events() {
  if [ "$settle_batch" = 1 ]; then
    sleep 0.4 || fail "settle"
    return 0
  fi
  enabled
  if [ -n "$hint" ]; then
    if get_hint "$delay"; then return 0; fi
  fi
  if [ "$delay" -gt 2 ]; then delay=2; fi
  sleep "$delay" || fail "sleep"
  enabled
  get_hint 0 || :
}
now_cs || fail "Missing uptime"
start=$cs round=0 moves=0
owned= queued= removed=0 audits=0 nextAudit=0 nextGC=0 nextReport=0 delay=3
skipped=0 fastwait=0
enabled
nextCatalog=300
start_events
echo "BRIDGE_READY v1.0.0-beta.1 apps=$countapps deferred=$deferred preexisting_permissions=$live pid=$$"
while :; do
  enabled
  now_cs || fail "Missing uptime"
  elapsed=$(((cs-start)/100))
  if [ "$elapsed" -ge "$nextCatalog" ]; then
    catalog
    nextCatalog=$((elapsed+300))
  fi
  audit=0
  if [ "$elapsed" -ge "$nextAudit" ]; then
    audit=1 nextAudit=$((elapsed+300)) audits=$((audits+1))
    if [ "$live" = 1 ] && [ "$round" -gt 0 ]; then
      check_av || fail "Permission check"
      [ -z "$missing" ] || fail "Live permissions changed"
    fi
    enforcing
    [ "$(pidof system_server)" = "$ss" ] || fail "system_server changed"
  fi
  if [ "$elapsed" -ge "$nextGC" ]; then
    collect
    nextGC=$((elapsed+15))
  fi
  now_cs || fail "Missing uptime"
  batch_cs=$cs
  census
  delay=9 settle_batch=0
  for idx in $indices; do
    enabled
    sig0=${seen[idx]}
    if [ -z "$sig0${prev[idx]}" ]; then continue; fi
    if [ "$sig0" != "${prev[idx]}" ] && [ "$delay" -gt 1 ]; then delay=1; fi
    run_side "$idx" "$sig0" "${last[idx]}" "${prev[idx]}" "${due[idx]}" "${waits[idx]}" "${bound[idx]}"
    if [ "${due[idx]}" -gt "$elapsed" ] && [ "$((due[idx]-elapsed))" -lt "$delay" ]; then delay=$((due[idx]-elapsed)); fi
  done
  round=$((round+1))
  if [ "$elapsed" -ge "$nextReport" ]; then
    report
    nextReport=$((elapsed+60))
    if [ "$(wc -c < "$log")" -gt 2097152 ]; then fail "2 MiB diagnostic limit; restart to rotate"; fi
  fi
  pause_for_events
done
