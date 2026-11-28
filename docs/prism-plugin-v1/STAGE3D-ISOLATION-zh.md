# PRISM-PLUGIN-V1 / STAGE-03D — 隔离执行候选

基点：Stage 03B 的 22b7825 测试已通过（用户回收记录）。
本包在已有代码上新增真正恢复运行的 Windows AppContainer 进程、可信代理及拒绝访问测试，
同时将 Windows ipc.json 的创建改成写入前设置用户+SYSTEM 专用保护 DACL。
不改 02C 探针、原 03B 联调、dispatch、下载引擎、浏览器 native host 或端口。

## 投放

1. 先提交独立云仓库 Stage 03D 新增文件，等其 CI 通过。
2. 解压本包到 feature 分支根目录，运行：
   `node scripts/apply-plugin-stage3d.mjs`
   该脚本只接线 `crates/prism-core/src/ipc.rs`，可重复执行。
   GitHub 网页上传方式：可先下载当前分支源码 ZIP，在解压目录中放入本包并本地运行 Node；
   再上传新增文件及生成的 ipc.rs。工作流最后提交或用受监控文件的注释提交触发。
3. `git diff --check`，提交本包与改动后的 ipc.rs。
4. 检查 `Prism plugin stage 3d isolation`，旧工作流同样保留。

## 隔离架构

- 可信 Windows PowerShell 5.1 + C# 启动器，使用 02C E 环境（SystemRoot、LOCALAPPDATA）。
- 为每次运行创建 AppContainer Profile；包 SID 和正常用户/SYSTEM 对 staging 目录授予不同权限。
  仅复制明确提供的 Node runtime、entry 和 adapter；包 SID 只读/执行；无目录全局授权。
- STARTUPINFOEX 的 SECURITY_CAPABILITIES（0 能力）和 HANDLE_LIST（仅三个 stdio 句柄）。
  子进程先挂起，验证 AppContainer/SID/Capability，加入 kill-on-close / active-process=1 Job Object，
  再恢复执行。任何启动、验证、加入 Job、清理失败均失败，不回退到普通进程。
- 可信 broker 在沙箱外持有两个不同的凭证。沙箱只获得精确的操作数据。
  原 Prism /v1/plugins/* IPC 端口由 broker 使用，不向沙箱开放；不新增网络监听。
- broker 只接受四个既有插件路由以及固定 localhost OpenList /api/fs/list、/api/fs/get。
  读操作必须绑定 Prism 当前派发任务和批准的挂载路径；刷新绑定原 resolve ID。
  不允许任意 URL/HTTP method/port/Authorization，拒绝重定向，过滤上游未知字段和 headers。
  返回直链只接受配置中的精确 HTTPS 域名，不由 broker 请求外部网盘。
- Windows IPC 文件用随机临时文件和 CreateFileW 显式 DACL 创建后写入、
  fsync 后同目录重命名；不改变原 ipc.json 文件结构及浏览器通信协议。

## CI 实际检查（当前未执行 Windows 部分）

1. 纯 JS broker 策略测试。
2. 启动并恢复真实沙箱 Node fixture，验证：
   - 宿主可读取但子进程不能读写的合成 ipc.json；
   - 环境中不继承合成 secret；
   - staging 文件不可写；
   - loopback 与 runner 非 loopback IPv4 受控监听均返回权限错误（不接受 timeout 作为成功）；
   - 子进程创建被阻止；
   - 子进程退出和 Profile/Job 资源回收。
3. 检出云仓库 main 并校验两个新增 sandbox 核心文件的 SHA-256。
4. 运行云仓库完整测试、打包。
5. Rust 实际 IpcServer 生成的合成 ipc.json 再做沙箱拒绝访问检查；
   启动实际 sandbox worker，经 broker 使用 Prism IPC 注册、list、resolve、refresh、
   hash mismatch、manual handoff、path denial；撤销 grant 后进程退出。
   使用模拟网盘，未访问真实账号、无真实文件下载。

## 不得据此提前勾选的事项

这是 **CI/开发候选**，broker 命令要求 --integration-test，未接桌面程序的正式监督器。
本包没有将 Node/PowerShell helper 打入 NSIS、没有可信签名安装/解包、没有持续运行重启策略、
没有正式账户凭证持久化，也未完成所有宿主应用数据目录 ACL 审核或 LPAC 强化。
普通 AppContainer 对已有 ALL APPLICATION PACKAGES ACL 的资源可能仍有读权限；
对真实用户资料和所有 Prism 凭证的拒绝访问必须另行验证，不能用一个文件测试代替。
broker 本身不连接外部域名；OpenList 是可信外部本地服务，由用户部署和授权。
返回 URL 的精确域名验证不是 DNS/IP/重定向隔离；实际下载引擎侧策略与换链待接。
主程序未加载第三方代码，不开放生产启用。Windows 真正执行、ACL、网络拒绝、Job 均待 CI。
