[ "$(uname -r)" = 4.14.186-gbc682460573f ] || abort "Wrong kernel"
[ "$(getprop ro.product.device)" = cezanne ] || abort "Wrong device"
ui_print "CFreezer V2 (PID), beta.1 or R6 bridge only. Does not install a kernel module."
ui_print "Disable the old trial and other cgroup path modules before reboot."
ui_print "Adds live system_server access to cgroup_bpf until reboot."
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm "$MODPATH/cf-auto.sh" 0 0 0700
