# cezanne-cgroupv2-freezer
Unofficial experimental port maintained by Govin with Codex assistance. Based on [lzghzr/APatch_kpm](https://github.com/lzghzr/APatch_kpm/issues/25) and bmax121's KernelPatch. See NOTICE and LICENSE.

Only for Redmi K30 Ultra (cezanne), Android 11 MIUI, 4.14.186-gbc682460573f and KP 0.13.3. Boot loops are possible. Keep a known-good boot image and a tested recovery path. Never hot-unload or double-load R6. Test file loading before embedding. The bridge prepares user 0 PID groups and expands system_server access to cgroup_bpf until reboot. CFreezer owns policy. v1.0.0-beta.1 has no device validation yet.

Install make, gcc, gcc-aarch64-linux-gnu, binutils, python3, mksh and unzip on Linux. Run `make test` and check dist/SHA256SUMS. Disable the bridge and restore a compatible boot image without the embedded KPM to revert.
The new APM (111) accepts both 1.0.0-beta.1 and embedded 1.1.0-cezanne.6. Upgrade the APM first. Keep an existing R6 without loading another KPM.
