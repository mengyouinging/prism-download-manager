# PRISM-PLUGIN-V1 / STAGE-04B-03B-01

## 基准、批次边界
- Fork 冻结头 ebde41c；Cloud 2525296；03A/FIX01 四套 CI 已按回收记录验收。
- 本地恢复：26f8518 六卷合并 + 04B-01、02、03A、FIX01 四个 overlays。
  全部原包摘要、ZIP CRC 和恢复文件内容核对通过。用户此前报告的 CI-only
  注释差异可能不在本地 overlay 中；未独立取得 ebde41c 远端完整 Git tree。
  投放前比对待覆盖文件；已有工作流注释应保留，其他差异不可盲目覆盖。
- 本批实际代码覆盖 B03-04/05 的内部 OpenList 受控路径及 B03-06 专项测试。
  不是完整生产凭证闭环或服务身份认证完成证明。runtime_ready=false。
  不新增生产监听端口、不改变 AppContainer launcher、七项隔离 fixture、
  04B-02 Cloud/Node 信任锚、私有 ACL 实现、Cloud、UI、引擎及 Cargo.lock。
- 独立 DriveCredential 仍只安全存储，不进行八盘真实登录；不解锁手工 handoff、
  分享自动解析、真实下载任务绑定及实际 CDN 域名/重定向政策。
  当前固定 Cloud manifest 只有八盘分享主机，本批不擅自添加 CDN 主机。
  服务 UUID 是可信宿主配置身份，与固定 127.0.0.1 端口绑定；
  明文 HTTP 无法证明对端进程身份、防止本地端口被冒占或保证远端 mount 实际归属。
  生产启用前仍须解决服务认证、可信 mount 配置来源、真实账号与服务生命周期。

## 实际变更
1. AccountPolicy 与 OpenList authorization 同一 DPAPI 记录：固定 service UUID、端口、
   单一网盘、mount 正向列表、list/resolve/refresh 操作列表、精确网盘主机、1..90 秒有效期。
   新格式 PRISM-SCOPED-1；仍用原账号 entropy 与私有 ACL/原子写入。
   不接受旧 03A 无作用域记录启动，不自动迁移；当前无生产账号入口，
   如有旧开发记录须离线显式重新配置，不能以读取旧秘密推导授权。
   账号认证头至少 16 字节 ASCII；不持久化主/会话 IPC token。
2. start_installed 只接收安装根、可信宿主 data root、账号 UUID、service UUID。
   从 vault 读取 policy 与 secret，拒绝错误服务及超出已安装 manifest 的策略。
   运行期间保持原 DPAPI vault 独占锁及已验收 installation lease。
   正常停止/回收确认才释放；Unconfirmed 保持禁止再次启动。
3. strict --scoped-session 与旧 CI-only --integration-test/--supervised-session 分离。
   worker public bootstrap 无账号 UUID、service UUID、认证头、IPC token 或端口。
   仅 OpenList 已授权 mount/操作；单任务一次 upstream 调用；
   未授权 job 由 broker 完成 forbidden，不交 worker。
   新增既有 IPC listener 上的 /v1/plugins/check_job，只验证既有会话与已取出、
   尚未结束的任务 ID，不发放权限或续期；worker 无法通过 broker调用该路由。
   upstream 前后检查；失败撤销 strict session；不跟随 HTTP 重定向。
   成功完成必须等于宿主生成的结果投影；refresh 须匹配旧路径、SHA-256、
   文件名及大小且 URL 有变化。旧普通测试接口仍兼容，不用于生产安装入口。
4. Registry 增加绝对有效期，heartbeat 不能超越；独占 bounded grant
   不被旧 fixture authorize 接口替换。stop 先按该代际 token 撤销，再 EOF。
   内部 update_openlist / revoke_openlist / logout_openlist 与启动串行；
   活动账号或服务不匹配拒绝；更新前撤销旧 grant 并等待 native cleanup。
   既有账号的服务 UUID/端口/盘不得静默改绑。
   revoke 仅撤销当前会话（保留记录，需显式重新启动）；logout 删除本地记录，
   不声称远程服务已注销或服务器 token 已撤销。非活动账号 revoke 幂等无操作。
   上游 401/403 与任务检查失败终止 strict 会话。
5. 在途 HTTP 通过 AbortController 取消客户端请求，停止排队、丢弃迟到结果；
   不能撤回已经发送的 HTTP 或保证服务端停止处理。撤销/超时后 IPC 不接受该任务结果。
   明确旧 grant 清理不能撤销新 grant；账号级操作本身是对当前账号的可信宿主操作，
   不是将来异步 UI 事件的 generation API。
6. 已知秘密反射检查：字面值、常见 URI/base64 形式；严格投影、拒绝需额外认证头的
   URL、错误日志不带原始请求/响应、stdio bootstrap Buffer 尽力擦除。
   不声称消灭所有编码/分片/隐蔽通道、signed URL、运行时内存副本或同用户/管理员攻击。
   完整 Windows stdout/stderr、crash dump、生产 UI 与真实账号安全审计仍待后续。
   03A ACL/DPAPI 与已验证的 Windows native closure 机制不重写。

## 本地实际验证
- 六卷及合并包、Cloud、04B-01/02/03A/FIX01 SHA-256 与 ZIP CRC 通过。
- 八处修改范围、其他基座文件逐字节核对；两个 YAML 解析，原触发路径保留。
- FIX01 apply-plugin-stage4a.mjs 连续执行两次，工作树文件字节不变。
- Node v22.16.0 本地：
  node --check scripts/plugin-broker.mjs
  node --check scripts/plugin-sandbox.test.mjs
  node --test scripts/plugin-sandbox.test.mjs ：16 pass / 0 fail / 4 Windows-only skip
  node --test --test-name-pattern '03B ' scripts/plugin-sandbox.test.mjs ：7/0/0
  Cloud node --test ：5/0/0
- 新 Node 测试覆盖作用域拒绝、结果伪造、同文件刷新、真实 HTTP 302/401/403、
  失效任务、过期、真实 HTTP + 普通子进程在途取消、已知秘密泄漏负向测试。
- 本地无 Rust 编译器、Windows 或 PowerShell；新增 Rust 编译、DPAPI envelope、
  Windows 实际 IPC/job check/AppContainer 启动和回收全部待 Windows CI。
  不以 Node 测试或 YAML 结构检查替代 Windows 实测。

## 投放与门禁
- 仅 fork feature 分支；无需 apply 脚本；Cloud 不变。
- 首选一次提交全部九文件。网页分批：先 Stage3D workflow，随后其他源码、测试和
  本说明，最后单独提交 crates/prism-core/src/plugin/credentials.rs。
  Stage 3D 与 Stage 4A 原 paths 已包含该路径。最终头不再追加文档/空提交。
- 建议 commit: feat(plugin): scope installed broker grants and revoke account sessions
- 必须回收 Stage 2A、Stage 3D isolation、Stage 4A settings、Windows build 双 lane。
  Cloud 无改动，沿用 #13。中间不完整提交不计入最终验收。
- Stage 3D 保留全部旧 steps；04B-02 真实安装步骤现在增加绑定账号、真实 HTTP 列表、
  在途撤销、更新后新凭证、logout、45 秒硬过期及清理；
  03A 凭证步骤加入新 envelope 拒绝测试；新增最后的 03B 专项步骤要求 7 个
  Node 测试实际通过且一个绝对有效期 Rust 测试实际运行。
- 新预期日志（不是本地 Windows 实测）：
  PASS: bound account/service, locked vault, update/logout and installed session cleanup
  PASS: scoped real HTTP, in-flight revocation, new account snapshot and hard expiry
  PASS: DPAPI account policy envelope, ciphertext and legacy/cross-account refusal
  Stage 04B-03B scoped broker and absolute grant policy
- 旧七项隔离、04B-01、02、03A markers 全部保留。四套全绿只代表本批 CI 验收，
  不能自动宣布 03B 所有生产安全问题已解决或放行 04B-04。

## 待覆盖文件的原始摘要
- `crates/prism-core/src/plugin.rs`: 17114 B, `f1abf2c706693b9fb7e5ed6b33a7f0f48ec8ee54a61d2e080e17bc6c4ca39ee2`
- `crates/prism-core/src/plugin/dispatch.rs`: 6692 B, `9062eaef3aa92b0b04093f27ae33d6ec4a8ed303bfe00b4abb6a49efa598dfb6`
- `crates/prism-core/src/plugin/runtime.rs`: 28705 B, `a6911f3b8ac2baf568e9609a706cfa1025f5df5c76dd1fb166c37e61a0bc511c`
- `crates/prism-core/src/plugin/credentials.rs`: 7647 B, `ec9d59a717e7cae59cdc676578b52e87ab759c6a44fd1d72467464529cfb59a4`
- `crates/prism-core/src/plugin/credentials/windows.rs`: 9260 B, `6714c57873016db829787c0bb98d66f4b5f2666a0fe3c454296c1371bee852c0`
- `scripts/plugin-broker.mjs`: 20322 B, `6444015db6cc891dc85300b697300ba95c60df4517e441999f1d6a918c211db5`
- `scripts/plugin-sandbox.test.mjs`: 38256 B, `34dae784d3c50547752963d7eaefec0204ac1d36edee265b72e8a699d7e098f3`
- `.github/workflows/plugin-stage3d-isolation.yml`: 8274 B, `a96dcb5c382a5049737595089c1cb29282c4ddd197f79766663eed68e47b2b0c`
