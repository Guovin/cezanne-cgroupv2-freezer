提交前运行 make test，提供脱敏的环境、复现步骤、回退方法和修改来源。保留版权与 SPDX。

## 提交前隐私检查

在项目根目录执行 `git add` 暂存目标文件后运行 `python3 tests/privacy.py`。可选用 `git config --local core.hooksPath .githooks` 启用本仓库的提交前检查。已有自定义钩子时请手动合并。CI 在推送后运行，无法撤回已公开的内容。

仅提交合成测试数据。应用特例可保留必要的包名，避免复制实机 UID、PID、SELinux 标签、启动标识及个人路径。检查脚本只扫描当前索引，无法识别所有秘密，仍需人工查看 `git diff --cached`。
