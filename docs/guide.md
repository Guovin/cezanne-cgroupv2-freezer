# 安装与回退
1. 核对 README 中全部版本、备份当前 ROM 的可启动 boot，确认 Fastboot 恢复可用。先停用旧 trial 和 JARK006，重启使其卸载。不要同时装两套路径管理模块。
2. 从 dist 运行 sha256sum -c SHA256SUMS。APatch 安装 APM zip。已嵌入 R6 的设备无需重新加载。未嵌入时首次建议开机后十分钟内文件加载新版 KPM 一次，验证后再决定是否嵌入。参数留空。
3. CFreezer 2.0 (20018) 选 V2 PID。原测试环境保留墓碑附加模块 2.3，第三方包需自行核实。打开一个测试应用再回桌面。
4. Root 执行以下命令，检查 R6_VERIFIED 或 BETA1_VERIFIED、BRIDGE_READY、ACTIVE 和目标 PID 的 request/frozen/populated 是否从 1/1/1 恢复为 0/0/1。
```sh
D=/data/adb/modules/cezanne_cf_auto
cat "$D/boot.log"
sh "$D/cf-auto.sh" status
dmesg | grep cgroupv2_freeze | tail
```
WRITE_FAILED 先查分组与权限，NOT_FROZEN 查线程是否全部暂停。出现异常先解冻应用、关闭 V2、停用 APM。文件加载重启移除，嵌入版需恢复匹配的无此 KPM 启动镜像。启动循环时通过预先验证的救援方式恢复。禁止热卸载。
