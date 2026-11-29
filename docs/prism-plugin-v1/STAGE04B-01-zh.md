# PRISM-PLUGIN-V1 / STAGE-04B-01

## Scope / 基准

- Fork: `26f85180508463d802380f056616aad26e5b2037`
- Cloud: `252529671c5464ddfdf546b4001173dc5d3b3ab6`
- Fork 原包 SHA-256: `30829515d75a295fb53269fdc0e077e4e9b9fc2ac18285a04d214a0c7cbc5808`
- Cloud 原包 SHA-256: `c87729cc56399b9fa1ddf08ddb6fcc5c82d63c7d77d417f462e5b3e854fc7d9e`
- 本次实际合并六卷并确认字节级一致。未独立核验远端 Git 对象。
- 本批为 04B 内部有界运行会话与 Core 关闭路径，不是生产启用许可。
- 不改 cloud；不改 03H 原生 launcher、03G 拒绝 fixture、实际 IPC ACL 写入器、
  04A catalog/UI、下载引擎、Cargo 依赖或锁文件。

## Implementation / 实现

- `plugin/runtime.rs`: IPC server 所有的单会话 supervisor；Windows 内部 start
  路径、授权代际、独占 admission、显式停止、IPC 失效/注册期限处理、
  关闭时等待任务，以及无法证明 native cleanup 时禁止本 IPC 生命周期再次启动。
- `plugin.rs` / `dispatch.rs`: 新 supervisor 使用独占授权及 token 绑定回收。
  现有 `authorize` fixture 的替换语义保留。
- `ipc.rs` / `manager/mod.rs`: 复用原 listener 和 registry；Core quit/restart
  通知插件停止，在释放 IPC 前等待，下载 checkpoint 流程保留。
- `plugin-broker.mjs`: 新增内部 `--supervised-session` 模式，第一行 JSON
  bootstrap 与后续父进程 EOF 分离；收到 EOF 即关闭 worker 输入，
  即使上游 HTTP 尚在执行也不再发出新响应或转发新请求。
  原 `--integration-test` 模式仍为原 EOF-delimited bootstrap。
- Native cleanup 复合证据必须包含实际 AppContainer token、零 capability、
  Job 绑定、loopback 配置前后核验、进程退出、输出排空和 Profile 删除。
  非零退出与强制回收保留，不伪装正常成功。
- 新 Rust Windows 测试从真实 Core IPC 启动钉住的 cloud worker，
  验证错误 Node 哈希拒绝、重复启动、显式停止、授权撤销、重新启动和
  Core 更新重启路径；仅使用合成 token 和 fixture 端口。
- 两套现有工作流扩充共同 paths 过滤；原有步骤不删减；
  Stage 3D 增加 Rust policy 和实际 Core 会话 CI，要求实际测试 PASS 标记。

## Limits / 尚未完成

1. 本批 `Runtime::start` 为 crate-internal API，实际调用者目前仅为 Windows CI。
   04A `runtime_ready=false` 与前端锁保持，无新增 Tauri start/stop 命令，
   无自动启动真实用户插件。Core 生命周期已接线；正式 UI 运行接线仍待后续批次。
2. Node 运行时仍为 CI setup-node 提供；fixture 从该可信环境计算 digest。
   这不是正式运行时发布者证明。正式部署须解决可信来源、固定目录、
   路径替换/重解析点与校验到执行之间的竞争，以及安装包资源。
   当前独立钉住 worker/adapter 与编译时 host 脚本，不等于完整候选安装信任链。
3. 仍采用 03H 90 秒 launcher 期限，尚非无限长驻服务；
   worker 请求总量与输出总量上限保持不变。无自动重启。
4. 宿主 stop 先撤销该代 grant 并关闭父管道，等待最多 25s；
   超时才尝试终止 broker、再等待 5s，另有有界报告读取。
   强杀 broker 不能证明 native Job 已清理，必须记 Unconfirmed。
   该结果禁止该 IPC 生命周期内再次启动；不能当作生产级异常恢复验收完成。
5. Cloud 现有八盘 `direct_hosts` 为空；本批不交付真实账号配置、自动分享解析、
   任务绑定、域名/重定向约束或 change_url 换链接线。
6. 本地无 Windows、Cargo/Rust 编译器及 PowerShell；
   Rust 编译、Windows AppContainer 及新增 Core 测试必须以 CI 结果为准。

## Local evidence / 本地实测

- Node v22.16.0: fork `node --test scripts/plugin-sandbox.test.mjs`:
  13 tests, 9 passed, 0 failed, 4 Windows-only skipped。
- Cloud `node --test`: 5 passed, 0 failed。
- Cloud 原脚本 `python scripts/package.py` 本地成功；payload SHA-256
  `edbacb91f652aef53eeca5a5ca245ae46a977fe2b2134b84d6b17cb36a5cc0db`。
- JS 语法、04A 接线脚本幂等、两份 YAML 结构解析、原 CI steps 保留、
  关键安全文件逐字节核验通过。不声称 Rust 或 Windows 已通过本地实测。

## Deployment / 投放

覆盖当前 fork 根目录，不改 main 或 cloud。源码已接线，
不需要再运行 apply 脚本。优先一次原子提交全部文件。
建议提交信息 `feat(plugin): add bounded supervised broker lifecycle and Core shutdown`。

若只能使用 GitHub 网页逐目录上传：先更新两份 workflow YAML，
再上传其余文件（包括本说明），最后单独上传新增
`crates/prism-core/src/plugin/runtime.rs`。两份新 YAML 均监听该路径，
这样最终提交会同时触发 Stage 4A、Stage 3D；Stage 2A 和 Windows build
原本监听所有该分支 push。中间提交失败不作最终门禁；必须确认最终头四套
CI 全部实际运行。不要用旧运行 re-run 代替新头。

## Gate / 回收

- Stage 3D isolation: 原全部测试 + 新 `Stage 04B internal lifecycle policy and real Core shutdown` 成功。
- Stage 4A settings: 成功。
- Stage 2A: 成功。
- Windows build: baseline 与 feature 均成功。
- Cloud CI #13: 保持原基准。
- 记录最终完整 SHA、run IDs、实际结论；失败回收首个有效错误。
- 以上通过后进入下一批 04B 可信候选、Node/host 资源与安装信任链，
  不直接进入生产启用或 Stage 05。
