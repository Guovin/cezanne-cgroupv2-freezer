"""Integration against a temporary procfs/cgroup model. No root, no phone needed."""
import os,sys,subprocess,shutil,tempfile
from pathlib import Path
mksh=shutil.which('mksh')
assert mksh
s=Path('module/live.sh').read_text().replace('/system/bin/cmd package','pm').replace('/system/bin/pm list','pm list').replace('/data/adb/cezanne_cf_auto_v1','/data/adb/modules/cezanne_cf_trial').replace('row=$("$D/cfscan" "$@")','row=$("$D/cfscan")').replace('start_events\necho','fallback=1\necho').replace('  pause_for_events\ndone','  if [ "$round" -ge 6 ]; then break; fi\n  pause_for_events\ndone')
tests=[('widget','AUTO_READY com.jingdong.app.mall main=none count=1 joins=1'),('extra','AUTO_READY org.example.reader'),('good','AUTO_READY com.sina.weibo'),('ime','eligible=2'),('shared','eligible=2'),('conflict','Unrecognized existing'),('foreign','Unexpected group'),('relaunch','GC_OK uid=10268'),('hold','WAIT_THAW com.sina.weibo'),('late','AUTO_READY com.sina.weibo main=61 count=3')]
more=[('beta','BETA1_VERIFIED'),('r6','R6_VERIFIED'),('wrongver','Unexpected freezer version'),('notr5','R6 not detected'),('noevent','No live freezer'),('jark','Disable JARK'),('permissive','Enforcing'),('ignored','verification failed'),('loadfail','live load failed'),('noinit','Native scan rc=11')]

pupu_cases=['pupu_startup','pupu_still','pupu_young','pupu','pupu_reverse','pupu_single','pupu_independent','pupu_unknown','pupu_cred','pupu_foreign','pupu_badparent','pupu_orphan','pupu_shared','pupu_label','pupu_reused','pupu_otherapp']
reuse_cases=['reuse_partial','reuse_gone','reuse_identity','reuse_unknown','reuse_foreign','reuse_mixed','reuse_pin','reuse_recovered','reuse_badview','reuse_subtree','reuse_recycled','reuse_sibling']
tests+=[(c,'move') for c in ('move_race','move_mixed','move_recycled')]
tests+=[(c,'reuse') for c in reuse_cases]
tests+=[(c,'pupu') for c in pupu_cases]

def run_case(case,expect,scanner,tmp):
 with tempfile.TemporaryDirectory(dir=tmp) as td:
  t=Path(td).resolve()
  root=t/'v2';view=t/'v1';pro=t/'proc'; ss=pro/'55/root'
  for d in [root,view,pro/'self',ss,pro/'44']:d.mkdir(parents=True)
  if case=='jark':(t/'jark').mkdir()
  
  (pro/'self/mounts').write_text(f'x {root} cgroup2 rw\nx {view} tmpfs rw\nx {view}/freezer cgroup rw\nx {view}/memory cgroup rw\n')
  (pro/'44/status').write_text('Uid:\t10268\t10268\t10268\t10268\n')
  (pro/'44/task/71').mkdir(parents=True)
  (pro/'44/task/71/comm').write_text('Signal Catcher\n')
  (pro/'44/task/71/syscall').write_text('137 HIDDEN_ARGUMENT\n')
  (pro/'44/task/71/wchan').write_text('do_sigtimedwait')
  (pro/'44/cmdline').write_bytes(b'com.coolapk.market\x00param')
  (pro/'44/stat').write_text('44 (app txt) S '+'0 '*18+'321 0 0\n')
  (pro/'44/cgroup').write_text('0::/\n')
  if case!='hidden':
   sv=Path(str(ss)+str(view));sv.parent.mkdir(parents=True);sv.symlink_to(view)
  else:
   sv=Path(str(ss)+str(view));sv.mkdir(parents=True)
  (pro/'uptime').write_text('720.57 150\n')
  (pro/'49').mkdir()
  (pro/'49/status').write_text('Uid:\t10268\t10268\t10268\t10268\n')
  (pro/'49/cmdline').write_bytes(b'com.coolapk.market:srv\x00')
  if case=='absent': (pro/'44/cmdline').write_bytes(b'other\x00')
  if case=='multi': (pro/'49/cmdline').write_bytes(b'com.coolapk.market\x00')
  if case=='conflict':
   parent=root/'uid_10268'
   for a in (parent,parent/'pid_43'):
    a.mkdir()
    (a/'cgroup.stat').write_text('nr_descendants 0\n')
    (a/'cgroup.freeze').write_text('0\n')
    (a/'cgroup.events').write_text('populated %d\nfrozen 0\n'%(case=='busy'))
    (a/'cgroup.procs').touch()
   (view/'uid_10268').symlink_to(parent)
  se=t/'sysfs'
  for obj,idx,permissions in [('dir',14,{'search':21}),('file',12,{'read':2,'write':3,'getattr':5,'open':20})]:
   path=se/'class'/obj
   (path/'perms').mkdir(parents=True)
   (path/'index').write_text(str(idx))
   for k,v in permissions.items():(path/'perms'/k).write_text(str(v))
  (se/'enforce').write_text('0' if case=='permissive' else '1')
  def access(mask): return ' '*len("u:r:system_server:s0 u:object_r:cgroup_bpf:s0 14")+mask+' ffffffff 0 0 1 0'
  (se/'access').write_text('' if case=='invalid' else access('ffffffff' if case=='already' else '12'))
  (t/'apd').write_text('#!/bin/sh\nprintf "%s\\n" "$@" >> '+str(t/'calls')+'\n[ "$case" != loadfail ] || exit 1\n[ "$case" = ignored ] || printf "%s" "'+access('80180016')+'" > '+str(se/'access')+'\n')
  (t/'apd').chmod(0o700)
  (t/'magiskpolicy').symlink_to(t/'apd')
  mock=r"""
dmesg() {
 echo "[ 710.111111] cgroupv2_freeze: r5 release old"
 echo "[ 720.663333] cgroupv2_freeze: r5 check2 parked=41/42 sigwait=0"
 echo "[ 721.112001] cgroupv2_freeze: r5 release parked=42/42 sigwait=1"
 for ts in 720.111120 720.610500 722.099003; do
  echo "[ $ts] avc: denied { search } scontext=u:r:system_server:s0 tcontext=u:object_r:cgroup_bpf:s0"
 done
}
ls() { if [ "$case" = badlabel ]; then echo "bad"; else echo "u:object_r:cgroup_bpf:s0 $2"; fi; }
stat() { if [ "$3" = "%u:%a" ]; then echo "0:700"; elif [ "$3" = '%u:%g:%a' ]; then echo 1000:1000:644; else command stat "$@"; fi; }
sleep() {
  if [ "$case" = gap ]; then echo '851.00 150' > "PRO/uptime"; return 0; fi
  echo "$((720+i)).57 150" > "PRO/uptime"
  if [ "$case" = nochange ] || [ "$case" = initial ]; then return 0; fi
  if [ "$i" = 1 ]; then echo 1 > "$leaf/cgroup.freeze"; fi
  if [ "$i" = 3 ] && [ "$case" != rollback ]; then printf 'populated 1\nfrozen 1\n' > "$leaf/cgroup.events"; fi
  if [ "$i" = 6 ]; then echo 0 > "$leaf/cgroup.freeze"; printf 'populated 1\nfrozen 0\n' > "$leaf/cgroup.events"; fi
}
id() { echo 0; }
uname() { echo 4.14.186-gbc682460573f; }
pm() { echo 'package:com.coolapk.market uid:10268'; if [ "$case" = shared ]; then echo 'package:test.other uid:10268'; fi; }
pidof() { if [ "$1" = system_server ]; then echo 55; else echo 44; fi; }
chown() { [ "$case" != owner ]; }
chmod() { :; }
mkdir() {
 command mkdir "$1" || return 1
 if [ "$1" != "$aliasdir" ]; then
  echo 0 > "$1/cgroup.freeze"
  echo 'populated 0' > "$1/cgroup.events"
  if [ "$case" != noevent ]; then echo 'frozen 0' >> "$1/cgroup.events"; fi
  : > "$1/cgroup.procs"
  echo 'nr_descendants 0' > "$1/cgroup.stat"
 fi
}
mount() {
 [ "$1 $2 $3 $4" = "-o bind $parent $aliasdir" ] || exit 29
 command rmdir "$4" && ln -s "$3" "$4" || return 1
 if [ "$case" = race ]; then echo '44 (app txt) S 0' > "PRO/44/stat"; fi
}
umount() { [ "$1" = "$aliasdir" ] && unlink "$1" && command mkdir "$1"; }
rmdir() { if [ "$1" != "$aliasdir" ]; then for f in events procs stat freeze; do unlink "$1/cgroup.$f"; done; fi; command rmdir "$1"; }
"""
  x=s.replace('PATH=/system/bin:/system/xbin','PATH=/usr/bin:/bin').replace('/sys/fs/selinux',str(se)).replace('/data/adb/ap/bin/magiskpolicy',str(t/'magiskpolicy')).replace('/data/adb/apd',str(t/'apd')).replace('/dev/cg2_bpf',str(root)).replace('/sys/fs/cgroup',str(view)).replace('/data/adb/modules/jark_mount_freezerv2',str(t/'jark')).replace('/proc/',str(pro)+'/').replace(str(pro)+'/$ancestor/status','/proc/$ancestor/status').replace('set -uf',mock.replace('PRO/',str(pro)+'/')+'\nset -uf')
  x=x.replace('750 ];', '10 ];').replace('member || fail "Cannot verify', 'printf "populated 1\\nfrozen 0\\n" > "$leaf/cgroup.events"\nprintf "populated 1\\nfrozen 0\\n" > "$parent/cgroup.events"\necho "0::$rel" > "'+str(pro)+'/44/cgroup"\nmember || fail "Cannot verify')

  (pro/'49/stat').write_text("49 (abc) S "+"0 "*18+"420 0 0\n")
  (pro/'49/cgroup').write_text('0::/\n')
  x=x.replace('echo "$fork_id" > "$leaf/cgroup.procs"', 'echo "$fork_id" >> "$leaf/cgroup.procs"; echo "0::$rel" > "'+str(pro)+'/$fork_id/cgroup"')
  if case=='absent':(pro/'44/status').unlink()
  if case=='unknown':(pro/'49/cmdline').write_bytes(b'com.fake\x00')
  if case=='single':(pro/'49/status').unlink()
  if case=='foreign':(pro/'49/cgroup').write_text('0::/bad\n')
  if case=='baduid':(pro/'49/status').write_text("Uid: 10268 1000 10268 10268\n")
  if case=='nobind':(view/'uid_10268').unlink()
  if case=='race':x=x.replace('command mkdir "$1" || return 1','command mkdir "$1" || return 1\n [ "${pid-}" != 49 ] || echo "49 (new) S '+'0 '*18+'9999 1" > '+str(pro)+'/49/stat')
  x=x.replace('    confirm_move',r"""
    echo "0::$rel" > "PRO/$pid/cgroup"
    printf 'populated 1\nfrozen 0\n' > "$leaf/cgroup.events"
    printf 'populated 1\nfrozen 0\n' > "$parent/cgroup.events"
    confirm_move""".replace('PRO/',str(pro)+'/'))
  x=x.replace("set -uf",r"""
logcat() { echo "otherpkg pid=99 confirmed=0/1 wrote=true rollback=complete"; echo "CFreezer com.coolapk.market pid=49(V2/UNVERIFIABLE) confirmed=1/2 foo=secret rollback=complete"; }
sleep() {
  tm=$((72057+i*40))
  if { [ "$i" -eq 9 ] && [ "$case" = gap ]; }; then tm=$((tm+12000)); fi
  printf "%d.%02d 1\n" "$((tm/100))" "$((tm%100))" > "PRO/uptime"
  if [ "$i" = 8 ] && [ "$case" = loss ]; then echo "0::/" > "PRO/49/cgroup"; fi
  if [ "$i" = 8 ] && [ "$case" = recycle ]; then echo '49 (new) S 0' > "PRO/49/stat"; fi
  if [ "$i" = 19 ] && [ "$case" = newpid ]; then
    command mkdir "PRO/57"; cp "PRO/49/status" "PRO/57/"; cp "PRO/49/cmdline" "PRO/57/"; cp "PRO/49/stat" "PRO/57/"
  fi
  for id in 44 49; do
    a="$parent/pid_$id"
    [ -d "$a" ] || continue
    if [ "$i" = 1 ] && { [ "$case" != partial ] || [ "$id" = 44 ]; }; then
      echo 1 > "$a/cgroup.freeze"
      printf 'populated 1\nfrozen 1\n' > "$a/cgroup.events"
    fi
    if [ "$i" = 16 ] || { [ "$case" = rollback ] && [ "$i" = 2 ]; }; then
      echo 0 > "$a/cgroup.freeze"
      printf 'populated 1\nfrozen 0\n' > "$a/cgroup.events"
    fi
  done
  return 0
}
set -uf""".replace('PRO/',str(pro)+'/'))

  parent=root/'uid_10268'
  if case=='disabled':(t/'disable').touch()
  x=x.replace('/data/adb/modules/cezanne_cf_trial',str(t))
  if case!='running':
   for n in ['44','49']:
    if (pro/n/'status').exists():(pro/n/'status').rename(pro/n/'launch')
  if case=='stale':(parent/'pid_43/cgroup.freeze').write_text('1\n')
  if case=='frozen':(parent/'cgroup.freeze').write_text('1\n')
  x=x.replace('sleep() {\n  tm=', '''dmesg() {
 if [ "$case" != nokpm ]; then
   echo "[ 651.000000] cgroupv2_freeze: cezanne: verified KP 0.13.3 and 4.14.186 layout, event=load-file"
   echo "[ 651.100000] cgroupv2_freeze: cezanne.5: V2 sigwait return active; no automatic mount changes"
 fi
 echo "[ 687.111110] cgroupv2_freeze: r5 release old"
 echo "[ 687.111111] last unrelated line"
 if [ "${i-0}" -gt 1 ]; then
  echo "[ 687.111112] cgroupv2_freeze: r5 check1 parked=39/39"
  echo "[ 699.112000] cgroupv2_freeze: r5 release parked=39/39"
 fi
}
getprop() { if [ "$1" = ro.product.device ]; then echo cezanne; else echo 1; fi; }
ticks=0
sleep() {
  if [ "${mode-}" = arm ]; then
    if [ "$1" = 3 ]; then
      if [ "$case" != timeout ]; then mv "$D/wait.fake-id" "$D/confirmed.fake-id"; fi
      return 0
    fi
    if [ "$1" = 2 ]; then return 0; fi; if [ "$1" = 1 ]; then ticks=$((ticks+100)); else ticks=$((ticks+50)); fi
    tm=$((72057+ticks))
    printf "%d.%02d 1\\n" "$((tm/100))" "$((tm%100))" > "PRO/uptime"
    if [ "$case" = absent ]; then return 0; fi
    if [ "$ticks" -eq 100 ]; then cp PRO/44/launch PRO/44/status; fi
    if [ "$case" != single ] && [ "$ticks" -eq 600 ]; then cp PRO/49/launch PRO/49/status; fi
    if [ "$case" = multi ] && [ "$ticks" -eq 100 ]; then cp PRO/49/launch PRO/49/status; fi
    if [ "$case" = rename ] || [ "$case" = transient ]; then
      if [ "$ticks" -eq 100 ]; then cp PRO/49/launch PRO/49/status; cp PRO/44/cmdline PRO/49/cmdline; fi
      if [ "$ticks" -eq 1400 ]; then
        if [ "$case" = rename ]; then echo 'com.coolapk.market:xg_vip_service' > PRO/49/cmdline; else mv PRO/49/status PRO/49/gone; fi
      fi
    fi
    if [ "$case" = changed ] && [ "$ticks" -eq 500 ]; then echo "44 (changed) S 0" > PRO/44/stat; fi
    if [ "$case" = earlyfreeze ] && [ "$ticks" -eq 500 ]; then echo 1 > "$parent/cgroup.freeze"; fi
    if [ "$case" = vanished ] && [ "$ticks" -eq 1100 ]; then mv PRO/49/status PRO/49/exited; fi
    if [ "$case" = stopped ] && [ "$ticks" -eq 500 ]; then echo '0::/other' > PRO/44/cgroup; fi
    return 0
  fi
  tm='''.replace('PRO/',str(pro)+'/')).replace('tm=$((72057+i*40))','tm=$((72057+ticks+i*40))')

  for id,name in [(61,'com.sina.weibo'),(62,'com.sina.weibo.image'),(63,'com.sina.weibo:remote')]:
   d=pro/str(id);d.mkdir()
   (d/'cmdline').write_bytes(name.encode()+b'\0')
   (d/'stat').write_text(f'{id} (weibo) S '+'0 '*18+'436 4\n')
   (d/'status').write_text(f'Tgid: {id}\nUid: 10219 10219 10219 10219\n')
   (d/'cgroup').write_text('0::/\n')
   (d/'exe').symlink_to('/system/bin/app_process64')
   (d/'attr').mkdir()
   (d/'attr/current').write_text('u:r:untrusted_app:s0:c219,c256,c512,c768\x00' if case!='badctx' else 'u:r:system_server:s0')
  if case in ['good','late','race','badlabel','foreign','ignored','loadfail','fallback','already','psfail','relaunch','gc_pid','gc_swap','gc_child','gc_member','gc_live','gc_hold','stop','hidden','hold']:
   for id in ['44','49']:(pro/id/'launch').rename(pro/id/'status')
  if case=='foreign':(pro/'44/cgroup').write_text('0::/other\n')
  if case in ['late','hold','postadd']:(pro/'62/status').rename(pro/'62/later')
  x=x.replace('set -uf',r'''
pm() {
 echo 'package:com.coolapk.market uid:10268'
 echo 'package:com.sina.weibo uid:10219'
 if [ "$case" = shared ]; then echo 'package:shared uid:10219'; fi
}
ps() {
 if [ "$case" = psfail ]; then return 1; fi
 echo "    1     0"
 for id in 44 49 61 62 63 65; do
   if [ -e "PRO/$id/status" ]; then
     if [ "$id" = 44 ] || [ "$id" = 49 ] || [ "$id" = 65 ]; then echo "  $id  10268"; else echo " $id  10219"; fi
   fi
 done
}
sleep() {
 if [ "$1" = 0.4 ]; then set -- 1; fi
 if [ "$1" = 0.5 ]; then
   if [ "$case" = fleeting ]; then echo 61 > "$parent/pid_61/cgroup.procs"; fi
   return 0
 elif [ "$mode" = watch ]; then
    echo "$((720+i)).57 15" > PRO/uptime
    for pair in 10268:44 10268:49 10219:61 10219:62 10219:63; do
      node="$root/uid_${pair%:*}/pid_${pair#*:}"
      v=1
      if [ "$i" -ge 11 ] || { [ "$i" -ge 8 ] && [ "${pair%:*}" = 10219 ]; }; then v=0; fi
      echo "$v" > "$node/cgroup.freeze"
      printf "populated 1\\nfrozen %s\\n" "$v" > "$node/cgroup.events"
    done
 elif [ -e "$D/wait.fake-id" ]; then
   if [ "$case" != timeout ]; then mv "$D/wait.fake-id" "$D/confirmed.fake-id"; fi
 elif [ "$1" -ge 3 ]; then
   if [ "$round" = 2 ]; then
     if [ "$case" = late ] || [ "$case" = hold ]; then mv PRO/62/later PRO/62/status; fi
     if [ "$case" = hold ]; then echo 1 > "$root/uid_10219/pid_61/cgroup.freeze"; fi
     if [ "$case" = stop ]; then : > "$D/stop.fake-id"; fi
     if [ "$case" = relaunch ] || [ "${case%_*}" = gc ]; then
       mv PRO/44 PRO/65
       echo "0::/" > PRO/65/cgroup
       printf 'populated 0\nfrozen 0\n' > "$root/uid_10268/pid_44/cgroup.events"
       : > "$root/uid_10268/pid_44/cgroup.procs"
     fi
   fi
   if [ "$round" = 4 ] && [ "$case" = hold ]; then echo 0 > "$root/uid_10219/pid_61/cgroup.freeze"; fi
   if [ "$round" = 2 ]; then echo '740.57 1' > PRO/uptime; fi
   if [ "$round" = 3 ]; then
     echo '778.57 1' > PRO/uptime
     z="$root/uid_10268/pid_44"
     case "$case" in
       gc_hold) echo 1 > "$z/cgroup.freeze" ;;
       gc_live) echo 'populated 1' > "$z/cgroup.events" ;;
       gc_child) echo 'nr_descendants 1' > "$z/cgroup.stat" ;;
       gc_member) echo '301' > "$z/cgroup.procs" ;;
       gc_swap) mv "$z" "$D/replaced"; cp -R "$D/replaced" "$z" ;;
       gc_pid) command mkdir PRO/44; echo "Uid: 1000 1000 1000 1000" > PRO/44/status ;;
     esac
   fi
   
 fi
 return 0
}
set -uf'''.replace('PRO/',str(pro)+'/'))
  (pro/'1').mkdir()
  if case!='noinit':(pro/'1/status').write_text("Uid: 0 0 0 0\n")
  (t/'cfscan').symlink_to(scanner)
  # This fixture tests fallback time steps, the real wait helper is tested by pulse.py.
  (t/'cfwait4').write_text('#!/bin/sh\nexit 6\n')
  (t/'cfwait4').chmod(0o700)
  x=x.replace('row=$("$D/cfscan")','row=$(cd "$D" && "$D/cfscan" "$@")').replace(str(pro)+'/$$/stat','/proc/$$/stat')
  x=x.replace('    join_groups\n', '''    join_groups
    if [ "$which" = B ] && [ "$round" = 0 ]; then
      case "$case" in
        mixed|fleeting) printf "61\\n101\\n" > "$parent/pid_61/cgroup.procs" ;;
        badpath) echo "0::/other" > PRO/61/cgroup ;;
        postadd) mv PRO/62/later PRO/62/status ;;
        postexit) mv PRO/63 PRO/old63; : > "$parent/pid_63/cgroup.procs"; printf 'populated 0\\nfrozen 0\\n' > "$parent/pid_63/cgroup.events" ;;
        postreuse) echo '63 (reused) S 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 999 4' > PRO/63/stat ;;
      esac
    fi
'''.replace('PRO/',str(pro)+'/'))

  x=x.replace('set -uf','''
settings() { if [ "$case" = ime ]; then echo org.example.reader/.Ime; else echo org.keyboard/.Ime; fi; }
cmd() { echo org.launcher/.Launcher; }
set -uf''').replace(" echo 'package:com.sina.weibo uid:10219'", " echo 'package:com.sina.weibo uid:10219'\n echo 'package:org.example.reader uid:11002'")
  if case in ('extra','ime','widget'):
   r=pro/'75';r.mkdir()
   (r/'status').write_text('Uid: 11002 11002 11002 11002\n')
   (r/'stat').write_text('75 (App) S '+'0 '*18+'765 1\n')
   if case=='widget': x=x.replace('org.example.reader','com.jingdong.app.mall')
   (r/'cmdline').write_bytes(b'com.jingdong.app.mall:widgetProcess\x00' if case=='widget' else b'org.example.reader\x00')
   (r/'cgroup').write_text('0::/\n')
  x=x.replace('if [ "$round" = 3 ]; then echo', 'if false; then echo').replace('elif [ "$1" -ge 3 ]; then','elif [ "$1" -ge 1 ]; then echo "$((720+round*40)).57 1" > '+str(pro)+'/uptime')
  if case in ['beta','r6','wrongver']:
    x=x.replace('  echo 0 > "$1/cgroup.freeze"', '  echo '+('1.1.0-cezanne.6' if case=='r6' else '1.0.0-beta.1' if case=='beta' else 'invalid')+' > "$1/cgroup.cezanne"\n  echo 0 > "$1/cgroup.freeze"').replace('in events procs stat freeze;', 'in events procs stat freeze cezanne;')
  x=x.replace('old='+str(t)+'\n','old='+str(t/'old')+'\n')
  if case in pupu_cases+reuse_cases:
   pkg='org.example.different' if case=='pupu_otherapp' else 'com.pupumall.customer'
   x=x.replace("echo 'package:org.example.reader uid:11002'",f"echo 'package:{pkg} uid:10231'")
   if case=='pupu_shared':x=x.replace('= shared ]','= pupu_shared ]').replace('package:shared uid:10219','package:shared uid:10231')
   for pid in [61,62,63]:(pro/str(pid)/'status').rename(pro/str(pid)/'off')
   main=8974 if case!='pupu_reverse' else 18974
   for pid,ppid,name in [(8997,main,pkg),(9445,main,'top'),(main,755,pkg)]:
    if case=='pupu_single' and pid!=main:continue
    if case=='pupu_independent' and pid==8997:ppid=755
    if case=='pupu_unknown' and pid==9445:name='other'
    if case=='pupu_badparent' and pid==9445:ppid=8997
    if case=='pupu_orphan' and pid==main:ppid=1
    q=pro/str(pid);(q/'attr').mkdir(parents=True)
    (q/'attr/current').write_bytes(b'u:r:system_server:s0' if case=='pupu_label' and pid==main else b'u:r:untrusted_app:s0:c231,c256,c512,c768\0')
    (q/'exe').symlink_to('/system/bin/app_process64' if pid!=9445 else '/system/bin/toybox')
    (q/'cmdline').write_bytes(name.encode()+b'\0secret\0')
    last=0 if case=='pupu_cred' and pid==9445 else 10231
    (q/'status').write_text(f'Tgid: {pid}\nPPid: {ppid}\nUid: 10231 10231 10231 {last}\n')
    (q/'stat').write_text(f'{pid} (proc) S '+'0 '*18+f'{pid+1} 0 0\n')
    (q/'cgroup').write_text('0::/other\n' if case=='pupu_foreign' and pid==9445 else '0::/\n')
   if case in ('pupu_startup','pupu_still'):
    for n,pp in [(25902,755),(25943,25902)]:
     q=pro/str(n);q.mkdir()
     (q/'status').write_text(f'Tgid: {n}\nPPid: {pp}\nUid: 10231 10231 10231 10231\n')
     (q/'cmdline').write_bytes(b'com.pupumall.customer:tongdun\0')
     (q/'stat').write_text(f'{n} (proc) S '+'0 '*18+f'{n+1} 0 0\n')
     (q/'cgroup').write_text('0::/\n')
    if case=='pupu_startup':
     x=x.replace('  batch_cs=$cs',f'  if [ "$round" = 3 ]; then mv {pro}/25902/status {pro}/25902/off; mv {pro}/25943/status {pro}/25943/off; fi\n  batch_cs=$cs')
   if case=='pupu_young':
    x=x.replace('720+round*40','720+round*2')
    (pro/str(main)/'stat').write_text(f'{main} (proc) S '+'0 '*18+'72000 0 0\n')
   if case=='pupu_reused':
    x=x.replace('    leaf_key || fail "Missing group"',f'    echo "{main} (reused) S 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 999999 1" > {pro}/{main}/stat\n    echo changed > {pro}/{main}/cmdline\n    leaf_key || fail "Missing group"')
  if case in reuse_cases:
   # Simulate a journaled, already running UID alongside the Pupu family.
   (se/'access').write_text(access('ffffffff'))
   (pro/'44/launch').rename(pro/'44/status')
   (view/'uid_10268').symlink_to(parent)
   leaf=parent/'pid_44'
   leaf.mkdir(parents=True)
   for directory in [parent,leaf]:
    (directory/'cgroup.stat').write_text('nr_descendants 0\n')
    (directory/'cgroup.events').write_text('populated 1\nfrozen 0\n')
    (directory/'cgroup.freeze').write_text('0\n')
    (directory/'cgroup.procs').write_text('44\n' if directory==leaf else '')
   (pro/'44/cgroup').write_text('0::/uid_10268/pid_44\n')
   (t/'tree.fake-id.10268').write_text(f'com.coolapk.market {parent.stat().st_dev}:{parent.stat().st_ino}\n')
   if case=='reuse_partial':
    (pro/'49/launch').rename(pro/'49/status')
    (pro/'49/cmdline').write_bytes(b'com.coolapk.market:xg_vip_service\0')
   inject=''
   if case=='reuse_gone':
    inject=f'mv {pro}/44 {pro}/exited; : > {leaf}/cgroup.procs; echo "populated 0\nfrozen 0" > {leaf}/cgroup.events'
   if case=='reuse_recycled':
    inject=f'echo "44 (new) S '+18*'0 '+f'99999 0" > {pro}/44/stat; echo "Uid: 1000 1000 1000 1000" > {pro}/44/status'
   if case in ['reuse_identity','reuse_recovered','reuse_pin']:
    # Refuse the strict recheck even though the bulk census includes PID 44.
    x=x.replace("current() {", """current() {
  if [ "$pid" = 44 ] && [ "${started-}" != yes ]; then return 1; fi""")
    if case!='reuse_identity':
     recover='started=yes'
     if case=='reuse_pin':
      recover+=f'; mv {parent} {t}/replaced; cp -R {t}/replaced {parent}'
     x=x.replace('now_cs || fail "Missing uptime"\nstart=',recover+'\nnow_cs || fail "Missing uptime"\nstart=')
   if case=='reuse_unknown': (pro/'44/cmdline').write_bytes(b'other\0')
   if case=='reuse_foreign':(pro/'44/cgroup').write_text('0::/foreign\n')
   if case=='reuse_mixed':(leaf/'cgroup.procs').write_text('44\n900\n')
   if case=='reuse_badview':x=x.replace('if [ "$case" = badlabel ]','if [ "$case" = reuse_badview ]')
   if case=='reuse_subtree':(leaf/'cgroup.stat').write_text('nr_descendants 1\n')
   if case=='reuse_sibling':(pro/'44/status').rename(pro/'44/launch')
   x=x.replace('echo NATIVE_SCAN_OK','echo NATIVE_SCAN_OK\n'+inject)
  if case in ('move_race','move_mixed','move_recycled'):
   sim='echo 900 >> "$leaf/cgroup.procs"'
   if case=='move_recycled':sim=f'echo "61 (proc) S '+18*'0 '+f'999999 0" > {pro}/61/stat'
   x=x.replace('    confirm_move', '    if [ "$pid" = 61 ]; then '+sim+'; fi\n    confirm_move')
   if case=='move_race':x=x.replace('    if [ "$attempt" != 1 ]; then sleep 0.5', '    if [ "$attempt" = 2 ]; then echo "$pid" > "$leaf/cgroup.procs"; fi\n    if [ "$attempt" != 1 ]; then sleep 0.5')
  if os.environ.get('RC5_SPLIT_TEST')=='1':x="alias local='builtin typeset'\n"+x
  (t/'run.sh').write_text(x)
  def run(arg):
   (pro/'uptime').write_text('720.57 150\n')
   a=subprocess.run([str(mksh),str(t/'run.sh'),arg],env=dict(os.environ,case=case),capture_output=True,text=True,timeout=70)
   print(case,arg,a.returncode,a.stderr.strip()[-120:])
   assert 'secret' not in a.stdout and 'pid=99' not in a.stdout

   return a


  (pro/'sys/kernel/random').mkdir(parents=True)
  (pro/'sys/kernel/random/boot_id').write_text('fake-id\n')
  if case=='consumed': (t/'confirmed.fake-id').touch()
  if case not in ['beta','r6','wrongver','notr5']:(t/'confirmed.fake-id').write_text('1\n')
  (t/'run.fake-id.log').touch()
  if os.environ.get('HANDOFF_TEST')=='1' and case in ('reuse_badview','reuse_identity'):
   import time
   oldscript=t/'live-rc5.4.sh'
   oldscript.write_text(f'while [ ! -e "{t}/stop.fake-id" ]; do sleep 0.1; done; echo "EXIT rc=0"\n')
   x=x.replace('nohup /system/bin/sh "$D/live-v1.0.0-beta.1.sh"', 'nohup '+str(mksh)+' "$D/live-v1.0.0-beta.1.sh"')
   x=x.replace('mkdir "$D/lock.', 'command mkdir "$D/lock.').replace('rmdir "$D/lock.', 'command rmdir "$D/lock.')
   x=x.replace('    sleep 1\n    if ! kill','    command sleep 1\n    if ! kill').replace('      sleep 1\n    done\n    tail -5','      command sleep 1\n    done\n    tail -5')
   x=x.replace(str(pro)+'/$worker/fd/1','/proc/$worker/fd/1').replace(str(pro)+'/$worker/cmdline','/proc/$worker/cmdline')
   x=x.replace('  if [ "$round" -ge 6 ]; then break; fi','  command sleep 0.3\n  if [ "$round" -ge 65 ]; then break; fi')
   x=x.replace('  pause_for_events\n','  echo "$((720+round*12)).57 1" > '+str(pro)+'/uptime\n')
   x=x.replace('     sleep 1\n   done\n   echo "INACTIVE', '     command sleep 1\n   done\n   echo "INACTIVE')
   (t/'run.sh').write_text(x)
   (t/'live-v1.0.0-beta.1.sh').write_text(x)
   logfile=t/'run.fake-id.log'
   with logfile.open('a') as fd:
    previous=subprocess.Popen([mksh,str(oldscript),'worker'],stdout=fd)
    (t/'worker.fake-id').write_text(str(previous.pid)+'\n')
    try:
     a=run('start')
     print(a.stdout)
     if case=='reuse_badview':
      assert a.returncode!=0 and 'Bad PID view' in a.stderr and not (t/'stop.fake-id').exists() and previous.poll() is None
      print('HANDOFF bad view retained RC5.2 PASS')
      return
     assert a.returncode==0 and 'RC5.4_STOPPED' in a.stdout and 'BRIDGE_READY v1.0.0-beta.1' in a.stdout
     previous.wait(timeout=5)
     assert 'ALREADY_ACTIVE v1.0.0-beta.1' in run('start').stdout
     for _ in range(60):
      if 'AUTO_READY com.pupumall.customer' in logfile.read_text():break
      time.sleep(0.25)
     assert 'INACTIVE' in run('stop').stdout
     result=logfile.read_text()
     assert 'PREFLIGHT_DEFER com.coolapk.market' in result and 'AUTO_READY com.pupumall.customer main=8974 count=1' in result and 'JOIN pid=44 ' not in result and 'JOIN pid=8997 ' not in result and 'JOIN pid=9445 ' not in result,result
     print('HANDOFF RC5.2 stale PID + Pupu PASS')
    finally:
     if previous.poll() is None:
      previous.terminate()
      previous.wait(timeout=4)
   return
  a=run('worker')
  assert not list(root.glob('cfv2_r5_probe*'))


  if case.startswith('move_'):
   assert 'MOVE_RECHECK' in a.stdout,(a.stdout,a.stderr)
   if case=='move_race':assert a.returncode==0 and 'MOVE_RECOVER' in a.stdout and a.stdout.count('JOIN pid=61 ')==1
   if case=='move_mixed':assert a.returncode==0 and 'MOVE_DEFER' in a.stderr and 'AUTO_READY com.sina.weibo' not in a.stdout
   if case=='move_recycled':assert a.returncode!=0 and 'Unverified write' in a.stderr
   print(case,'PASS')
   return
  if case in reuse_cases:
   if case in ('reuse_badview','reuse_subtree'):
    assert a.returncode!=0 and 'BRIDGE_READY' not in a.stdout and 'JOIN pid=' not in a.stdout,(a.stdout,a.stderr)
    assert ('Bad PID view' if case=='reuse_badview' else 'Unexpected subtree') in a.stderr
   else:
    assert a.returncode==0 and 'AUTO_READY com.pupumall.customer main=8974 count=1' in a.stdout,(a.stdout,a.stderr)
    if case=='reuse_partial':
     assert 'JOIN pid=44 ' not in a.stdout and a.stdout.count('JOIN pid=49 ')==1 and 'AUTO_READY com.coolapk.market main=44 count=2' in a.stdout,(a.stdout,a.stderr)
     print(case,'PASS')
     return
    assert 'PREFLIGHT_RESCAN com.coolapk.market uid=10268' in a.stdout
    assert 'JOIN pid=44 ' not in a.stdout and 'JOIN pid=8997 ' not in a.stdout and 'JOIN pid=9445 ' not in a.stdout
    if case=='reuse_gone':
     assert 'REUSE com.coolapk.market uid=10268 count=0' in a.stdout
    else:
     assert 'PREFLIGHT_DEFER com.coolapk.market uid=10268' in a.stdout
     if case=='reuse_recovered':
      assert 'REUSE_RECOVERED com.coolapk.market' in a.stdout and 'AUTO_READY com.coolapk.market' in a.stdout
     else:assert 'AUTO_READY com.coolapk.market' not in a.stdout
    if case=='reuse_pin':assert 'UID binding changed' in a.stderr
    if case=='reuse_mixed':assert (leaf/'cgroup.procs').read_text()=='44\n900\n'
    if case in ('reuse_gone','reuse_identity','reuse_recovered'):print('\n'.join(y for y in a.stdout.splitlines() if y.startswith(('PREFLIGHT_', 'BRIDGE_READY','AUTO_READY','REUSE'))))
   print(case,'PASS')
   return
  if case in pupu_cases:
   yes=case in ('pupu','pupu_reverse','pupu_single','pupu_startup','pupu_young')
   if case in ('pupu_startup','pupu_still','pupu_young'):
    assert 'reason=startup' in a.stdout and 'JOIN pid=259' not in a.stdout,(a.stdout,a.stderr)
    if case!='pupu_still':assert 'PAIR_JOIN main=8974 child=8997' in a.stdout,(a.stdout,a.stderr)
   tree=root/'uid_10231'
   assert a.returncode==0,(a.stdout,a.stderr)
   assert 'JOIN pid=9445' not in a.stdout and 'JOIN pid=8997' not in a.stdout
   assert not (tree/'pid_9445').exists() and not (tree/'pid_8997').exists()
   if yes:
    assert f'AUTO_READY {pkg} main={main} count=1' in a.stdout,(case,a.stdout,a.stderr)
    assert (tree/f'pid_{main}/cgroup.procs').read_text().split()==([str(main)] if case=='pupu_single' else [str(main),'8997'])
    if case=='pupu':
     print(a.stdout[-750:])
     for id in ['9445']: assert (pro/id/'cgroup').read_text()=='0::/\n'
     assert f'PAIR_JOIN main={main} child=8997' in a.stdout
     (pro/'9445/cgroup').write_text(f'0::/uid_10231/pid_{main}\n')
     (tree/f'pid_{main}/cgroup.procs').write_text(f'9445\n8997\n{main}\n')
     a=run('worker')
     assert a.returncode==0 and 'REUSE com.pupumall.customer' in a.stdout and 'JOIN pid=' not in a.stdout,(a.stdout,a.stderr)
   else:
    assert 'JOIN pid=' not in a.stdout and 'AUTO_READY ' not in a.stdout,(a.stdout,a.stderr)
    if case!='pupu_reused':assert not tree.exists()
    else:assert 'Target moved' in a.stderr and not (tree/f'pid_{main}/cgroup.procs').read_text()
   print(case,'PASS')
   return
  if (case,expect) in more:
   assert expect in a.stdout+a.stderr,(case,a.stdout,a.stderr)
   if case in ('beta','r6'):assert a.returncode==0 and 'AUTO_READY com.sina.weibo' in a.stdout
   else:assert a.returncode!=0
  else:
   assert expect in a.stdout+a.stderr,(case,a.stdout,a.stderr)
   if case in ('widget','good','extra','relaunch','hold','late'):
    assert a.returncode==0
    if case=='good':
     a=run('worker')
     print(a.stdout[-650:])
     assert a.returncode==0 and a.stdout.count('REUSE ')==2 and 'JOIN pid=' not in a.stdout
   elif case in ('ime','shared','foreign','badctx'):
    assert a.returncode==0
    if case=='ime': assert 'JOIN pid=75' not in a.stdout
    if case=='shared': assert 'JOIN pid=61' not in a.stdout
    if case=='foreign': assert 'JOIN pid=44' not in a.stdout
   else:assert a.returncode!=0
  print(case,"PASS")
with tempfile.TemporaryDirectory() as tmp:
 scanner=Path(tmp).resolve()/'scan-auto'
 subprocess.run(['gcc','-DHOST_TEST','-Wall','-Wextra','-Werror','-O2','src/cfscan.c','-o',str(scanner)],check=True)
 for case,expect in tests+more:
  if len(sys.argv)>1 and case not in sys.argv:continue
  run_case(case,expect,scanner,tmp)
