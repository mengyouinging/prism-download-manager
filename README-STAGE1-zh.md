# PRISM-PLUGIN-V1 / 01：Windows CI + 插件框架骨架

适用：`mengyouinging/prism-download-manager` 的
`feat/plugin-framework-cloud-v1`。此 ZIP 只含本阶段新增文件与一个
最小接线脚本；不会覆盖上游 `lib.rs`/`ipc.rs` 整个文件。
上游正式 v1.2.7 Release 指向 `232dd7045a58f6428c793d1e96fd4d796ac43f66`，
与旧工单的 HEAD 短号不同。先确认 fork 已有这个提交，不要强制重置已有工作。

## 提交步骤（已有本地 fork，PowerShell / Git Bash）
1. 在 fork 根目录切换/新建目标分支（应基于上游 v1.2.7；见会话命令）。
2. 将 ZIP 全部解压覆盖到 fork 根目录，包括隐藏目录 `.github`。
3. 执行 `node scripts/apply-plugin-v1-stage1.mjs`。需要 Git 和 Node。
   脚本先检查基座祖先、校验所有接线锚点，支持重复执行；
   如果布局不符则停止，不要强行覆盖。
4. `git diff --check`，查看 `git diff`，提交新文件及两个接线文件，
   推送 feature 分支。Actions 中启用工作流（如果 fork 默认禁用）。
5. 查 `Prism v1 Windows build`，两条 lane 分别检查原版与 feature。
   任何一条失败都保留完整日志。不要点上游 `Release builds`，
   本工作流无发布权限、无需签名密钥。

CI 使用 Node 24、Rust stable、NSIS、上游原有 native-host 构建流程；
两条独立 job 无构建缓存，不互相覆盖。成功时分别上传 installer、
Chromium/Firefox 扩展 ZIP、BUILD-INFO.txt、SHA256SUMS.txt。
安装包未配置签名，未做安装启动实测；原版 updater 仍指向上游，
阶段 1 不作为公开发布版本，勿拿它覆盖正式用户安装；后续发布前需
解决 fork 更新来源、签名和版本标识。源码仍显示 1.2.7。

## 本批实际范围
新增 `prism-core::plugin`，manifest / SHA-256 校验、精确 HTTPS
域名输入检查、resolve/list/refresh 类型、独立 bearer、注册、心跳、
租期、撤销、测试。接线使用既有 axum listener，与原浏览器 IPC 分开
鉴权。不新增端口，不改引擎、UI、语言或浏览器扩展。
尚无运行真实 sidecar 的 supervisor、设置页、下载换链、更新器、
网盘适配器或独立插件仓库交付；本批不会执行外部插件。
域名检查不是进程隔离，下一阶段须在启用真实进程之前落实。
无 Cargo / Windows / GitHub 网络访问的本地环境，只做静态检查与
接线脚本夹具测试；Rust 编译、测试、打包等待 CI。验收详见
`docs/prism-plugin-v1/ACCEPTANCE-stage1.md`。
