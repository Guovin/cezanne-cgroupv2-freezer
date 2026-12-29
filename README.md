# cezanne-cgroupv2-freezer · v1.0.0-beta.1

[English](README_EN.md) · [安装、验证与恢复](docs/guide.md) · [安全说明](SECURITY.md)

Govin 维护的非官方实验适配。仅针对 Redmi K30 至尊纪念版 cezanne、MIUI Android 11、内核 **4.14.186-gbc682460573f**、KernelPatch **0.13.3**。其他 4.14 内核可能因布局不同而无法启动。没有恢复镜像请勿安装。

## 来源与贡献
感谢 lzghzr 的 [APatch_kpm 原始实现](https://github.com/lzghzr/APatch_kpm/tree/9cef497deb55e80cc39355e637baa2a83ea29898)、bmax121 及 [KernelPatch](https://github.com/bmax121/KernelPatch) 和 [APatch](https://github.com/bmax121/APatch) 贡献者。感谢 CFreezer 作者提供应用策略管理。项目独立维护，未获官方背书。Codex 辅助开发和测试。版权与许可见 [NOTICE](NOTICE) 和 [LICENSE](LICENSE)。

## 工作方式
KPM 通过内核钩子为新建组提供 cgroup.freeze 和冻结状态，处理 Signal Catcher 等待。APM 在用户 0 下校验独占 UID、进程启动时间及组成员，将应用加入 PID 组并映射路径。CFreezer 控制冻结、解冻及白名单。冻结不能防止低内存回收。

本次 Beta 版尚未实机验证。独立子进程能建组不保证策略触发。特殊进程可能延迟或跳过，游戏恢复闪退原因未明，多用户、双开、相机压力和长期功耗未验证。没有完整 POLLPRI 通知。

## 构建
Linux 上安装 make、gcc、gcc-aarch64-linux-gnu、binutils、python3、mksh、unzip，运行 `make test`。成品与 SHA256SUMS 在 dist/。只刷单独的模块文件。GitHub Actions 同样执行构建和模拟测试。

## 安装包
从 [GitHub Releases](https://github.com/Guovin/cezanne-cgroupv2-freezer/releases/tag/v1.0.0-beta.1) 下载 KPM、APM 及 SHA256SUMS，按[安装指南](docs/guide.md)先测试文件加载。
