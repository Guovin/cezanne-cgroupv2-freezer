APM 使用 root，在 Enforcing 下为 system_server 对所有 cgroup_bpf 目录添加 search，对文件添加 open/read/getattr/write，持续到重启。停止进程不会撤销挂载和授权。请私下报告安全问题，勿公开密钥、完整日志和镜像。

## 诊断信息

本机桥接日志可能包含应用名、UID、PID、运行时间及分组信息。提交问题时仅摘录必要的错误行，使用一致的占位符替换私人标识。不要上传完整 bugreport、配置备份、原始镜像或凭据。若密钥已公开，请先撤销并轮换，再评估历史清理。
