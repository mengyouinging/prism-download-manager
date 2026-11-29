# STAGE-04B-04-01 — Readiness / Supervision / Lease Foundation

## 状态与基线

- Fork：`817298dd28805b1affff4738d6242e7cbdda811e`（分支 `feat/plugin-framework-cloud-v1`）。
- Cloud：`252529671c5464ddfdf546b4001173dc5d3b3ab6`，本批不修改。
- Fork 整包 105,616,387 B，SHA-256 `27dabfb25c7eb82d68200f59c079689b6facf7f8d5765da8eb6c57f533fadbcc`，六卷 SHA-256、`zip -s 0`、整包 CRC 和 ZIP commit 注释均通过。
- 04B-03 CLOSEOUT / 04B-04 GO 保持；本包为首批代码候选，**待真实 Rust/Windows CI 验收，不是 CLOSEOUT**。
- 04B-04-GO 原归档附件当前不可读取，恢复的源码内也不含该文档。本批依据用户明确批准的 B04-01/B04-02 首批范围及对话中的 GO 摘要实施；未声称逐条复核原 GO 文档。

## B04-01：生产就绪和 Core 接口

`plugin/production.rs` 给出实际监督状态投影、阻塞原因、局部输入验证结果及 Core stop 结果。
`Core::cloud_production_readiness`、`cloud_production_probe`（Windows）、
`cloud_production_start`、`cloud_production_stop` 均为 crate-private；未新增 HTTP/Tauri 命令或监听。
局部 probe 复用原有 `installation::prepare`、DPAPI vault、账号服务/endpoint/mount 范围、
manifest 范围及 HostInputs 文件哈希检查。失败按静态类型归类，不返回密钥、路径或底层错误。
probe 不发网络请求、不启动进程、不签发 grant、不持久化就绪许可；
现有私有 vault/store 的目录或锁文件仍可能由其原有 open/prepare 流程创建。
`Verified` 仅指本地输入；远端真实 TLS 服务、正式资源交付、生产隔离验收仍是阻塞项。
`runtime_ready()` 固定 false，原 catalog 继续固定 `runtime_ready=false` / `running=false`。
`cloud_production_start` 始终返回 StageLocked，没有生产启动分支。内部 CI 的 installed start 保留。

## B04-02：监督及授权租约第一批

监督状态以实际 slot、当前 grant、cancel/close、JoinHandle 和已确认 End 为准，
不另建可与现有 runtime 分叉的持久状态。检查态由阻塞 probe 的 RAII 标志负责；
Running 要求当前 grant 已注册且有效；到期、撤销、取消或 actor 完成但尚未观察证明时为 Stopping。
原生清理未确认后为 RecoveryRequired，关闭运行时不能再次启动。
Core stop 复用原有取消安全的 stop_inner，重复查询保留上次 End（不是新的清理证明）。
安装/账号租约继续保留至确认清理；probe 和 installed preparation 的 admission guard
随阻塞任务持有，调用取消不会提前释放。
新 `plugin/lease.rs` 将 30 秒 heartbeat liveness 和最长 90 秒绝对授权时钟分开，
仅 heartbeat liveness 可以刷新，绝对 deadline 不可延长。0、超过90秒的 bounded grant 拒绝。
注册、heartbeat、status、IPC dispatch 共同使用该有效性判定；既有 legacy fixture heartbeat-only 路径不变。
新授权只能是独立 grant/token，原有 session generation 和精确 token 撤销机制保持。
测试覆盖跨两个授权代际的同一 Runtime 对象、旧 token 拒绝、绝对期限、清理证明及取消竞争。
**尚未实现自动重新授权、无限重启、实际 >90 秒连续生产 worker、在线换租或安装器资源接线**。
长期监督与有限授权必须后续分别实测验收，不得将现有 90 秒限制简单扩大。

## 本地实测与边界

- Node v22.16.0：`node --test --test-reporter=tap scripts/plugin-sandbox.test.mjs`：30 测，26 过 / 0 败 / 4 跳。
  跳过均为 Windows 实际 AppContainer/Job 测试。
- `node --test --test-reporter=tap --test-name-pattern '03B02 ' scripts/plugin-sandbox.test.mjs`：10/10。
- Cloud `npm test`：5/5；Cloud 声明 Node >=24，本机 Node 22，仅为兼容性辅助回归，正式 CI Node 24 待验。
- Cloud archive commit / CRC / 冻结 worker 与 adapter SHA-256 通过。
- Workflow YAML 静态解析；原 PASS markers 保留；原 broker、launcher、IPC/ACL、installation、Windows DPAPI 实现、catalog、Cargo.lock 未修改。
- Rust 工具链本地不可用：**所有新 Rust 测试、完整 Cargo 编译、真实 Windows/native AppContainer/DPAPI/ACL/安装器、四套 CI 均未运行**。
  Node 结果不是 Rust 代码的编译证明。

## CI 必须验收

现有 Stage 3D 新增七个 `--exact` Rust 测试及 `1 passed; 0 failed` 守卫，
并在原 actual_installed_lifecycle 中要求新增 marker：
`PASS: production local probe, missing and mismatched accounts, locked Core start`。
原有全部守卫继续要求；不得用静态分析替代真实 CI。
投放前核对每个覆盖文件基座 SHA-256/大小、新文件确实不存在；
仅认同一最终提交的 Stage 2A、Stage 3D isolation、Stage 4A settings、Windows baseline+feature。
04B-04-01 不因本地 Node 绿而关闭；继续保持生产锁。
