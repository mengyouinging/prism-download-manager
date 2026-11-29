# PRISM-PLUGIN-V1 / STAGE-04B-03B-02

## 1. 开发基准、交付边界

- Fork：bea63bc；Cloud：2525296。04B-03B-01 / FIX01 已按用户回收验收。
- 实际本地恢复为 fork 26f8518 六卷合并 + 04B-01、02、03A、03A FIX01、
  03B-01、03B-01 FIX01 六个 overlays；分卷、完整包、Cloud、六个 overlay 的
  SHA-256 与 ZIP CRC 均已核验。GO 文档已读取。
- 未独立取得远端 bea63bc 完整 Git tree。已报告的 CI-only 触发注释可能不在
  本地恢复树中；投放前核对待覆盖文件摘要、保留远端触发注释。
  若另有实际功能差异，先合并审查，不盲目覆盖。
- 本批实际修改六个已有文件，新增一个测试模块及本说明，共八文件。
  不变更 Cloud、固定 payload/Node 信任锚、Cargo.lock、安装事务、私有 ACL、
  原生 launcher、隔离拒绝 fixture、主 IPC 监听、UI 或下载引擎。
  不新增生产监听端口，不放宽 AppContainer 或 loopback 策略。
- runtime_ready=false。没有正式账号配置入口、自动信任、证书安装器、
  实际八盘登录、生产启停或真实下载任务接线。

## 2. B03-04-R1：认证服务身份

内部已安装启动路径强制具有 EndpointTrust 的 DPAPI 账号记录。
记录包括 account_id、service_id、drive、mount_roots、ca_pem、leaf_sha256。
既有 PRISM-SCOPED-1 无 endpoint 记录仍可读取以便显式清理，但不具备启动权；
无自动迁移，无 TOFU，无明文 HTTP 回退。旧 CI-only 路径保留原测试用途，
不接入已安装生产入口。

可信宿主预配单张 CA 公共证书 PEM（最多 8192 字节）和独立取得的
目标叶证书 DER SHA-256（64 位小写十六进制）。Rust 做格式/范围及账号绑定核验；
Node 使用 X509Certificate 与 TLS 实际验证，不把 Rust 格式检查当密码学证明。
仅连接 127.0.0.1 上已批准端口；TLS >= 1.2；rejectUnauthorized=true；
显式 CA，证书链、有效期、IP 身份、固定叶证书摘要均须成立。
register 前建立无 HTTP 认证头的 TLS 预检；每次 OpenList 请求单独建立连接并
再次验证，secureConnect 确认后才调用 request.end 发送认证头和正文。
不使用 DNS、通用 URL 代理、重定向、跨请求连接复用或自动证书信任。
服务传输/身份错误撤销已认证会话；401/403 保留撤销逻辑。
本机 Prism IPC 的内部 loopback HTTP 路径不改，仍使用独立 SessionToken。

OpenList 官方配置文档支持 scheme.address、http_port、https_port、
cert_file、key_file。正式部署须由可信管理员准备独立服务密钥与 CA，
启用具有 IP SAN 127.0.0.1 的有效 HTTPS 服务，限定本机地址，必要时关闭
明文端口。证书摘要须经独立可信渠道核实，不得从未认证的端口自动采纳。
本批不修改用户 OpenList 配置、不启动额外生产服务、不自动生成生产证书。
如当前 OpenList 仍只提供 HTTP，则内部已安装入口拒绝运行。
官方参考：
- https://doc.oplist.org/configuration/configuration#scheme
- https://nodejs.org/api/tls.html#tlscheckserveridentityhostname-cert
- https://nodejs.org/api/https.html

安全边界：TLS 证明对端持有固定证书对应私钥，并不证明其 PID、二进制、
实际 OpenList 后端或物理机器未被入侵。禁止不同服务身份重复使用同一叶证书；
仍需可信管理员保证专用密钥、CA、后端与证书轮换。不能宣称抵御取得同用户
权限、私钥、管理员或内核权限的攻击者。真实 OpenList 部署仍未验收。

## 3. B03-04-R2：账号、服务、网盘与 mount 授权

EndpointTrust 的账号、service、drive 必须与外层 DPAPI 记录相符。
仅允许从可信宿主预配根中选择完整 mount 根；配置根保守限定小写 ASCII
a-z、0-9、下划线与连字符的路径段，拒绝重叠根、大小写/编码歧义。
已认证模式下子路径可含 NFC Unicode（测试包含中文文件名），拒绝控制/格式字符、
NFKC 产生的路径分隔与点路径歧义、边界空白、编码分隔符及双层编码。
列出结果拒绝大小写/兼容归一化后冲突名称。路径必须在批准根的精确边界内。
原有网盘、操作、域名白名单与 manifest 审查仍保留。

Vault 在独占锁下通过现有 ACL/DPAPI 读取其他账号记录，检查同 endpoint
mount 重叠、服务 UUID/端口/证书冲突；不同服务不能复用叶证书。扫描最多
128 个 OpenList 账号；不可读或未知记录拒绝推断权限。未认证旧记录如有冲突
需显式清理。存储更新及 Runtime 更新均拒绝扩大 mount/操作/域名/TTL，
拒绝证书、服务、端口、账号或网盘重绑。扩大权限、改变证书或提升 TTL
必须显式删除并由可信宿主重新配置。保留旧记录用于本地注销，不能自动提升。

限制：上述是宿主独立配置的授权声明，不是远端网盘账号归属的可验证证明。
实际 OpenList 内部存储路由、远端账号切换、服务管理权限仍需部署验收。
当前保守 mount 根命名限制不是所有 OpenList 路径的兼容保证。

## 4. B03-05-R1：撤销竞争和异常恢复

已安装启动返回随机非秘密 generation UUID（内存中，不持久化，不提供 IPC）。
新增内部 revoke_openlist_generation，延迟事件只允许撤销当前匹配账号、
服务、数据根及代际；旧代际不能停止替代会话。账号级显式撤销/注销保留，
不适用于异步旧事件。原 token 级 revoke_grant、EOF、Job、安装/vault lease
及 native cleanup 规则不变。账号更新/删除先撤销并等待回收；无法确认回收时
保持禁止再次启动。账号更新/删除采用 OwnedMutexGuard，实际移入共享的
account_mutation blocking IO，调用方取消不会提前释放 admission lock。
关闭时在提交前再次检查取消状态；已经开始的原子文件操作可能完成，
不能声称可回滚已提交的 DPAPI 写入。

在途 HTTP 客户端通过 AbortController 取消；请求前后保留 check_job，
再检查有效期和撤销状态才返回，撤销状态只发送固定负响应。
无法撤回已到达服务端的请求，也不能保证远端任务停止。logout 仅删除本地
DPAPI 记录，不等于远端 token 注销；远端撤销需实际服务协议另行验收。

## 5. B03-06-R1/R2：泄漏与实际测试

Worker bootstrap 仍只显式投影允许字段，不含 CA、pin、账号/service UUID
或任何 IPC/账号 token。加入已知秘密字面值、大小写、URI 多层编码、
hex、base64/base64url 及较大 base64 envelope 的有界检查；拒绝已知私有
标识反射、需要额外认证头的 URL、非法结果路径与伪造成功完成。
改用预分配、有上限的 bootstrap 缓冲区，尽力擦除自有临时缓冲。
不承诺消灭全部编码、分片、签名 URL、任意隐蔽通道、内存副本或 crash dump。
不将用户实际凭证、IPC token、生产私钥提交或持久化到日志。

新增 scripts/plugin-sandbox-stage04b03b02-tls-fixture.mjs 为测试专用模块。
用 OpenSSL 在临时目录生成短期 P-256 CA/叶证书，测试后清除临时文件；
无固定私钥入包。TLS fixture 只在测试时使用临时监听端口，
不被 04B-02 安装库复制。Rust Windows 集成测试继续使用原真实 axum HTTP
fixture 的计数与在途通知，在前端接入仅测试用途的 TLS 子进程。
这不等于推荐生产明文后端代理或实际 OpenList 实测。
Windows runner 的官方软件清单列有 OpenSSL；实际 PATH/运行仍需 CI 确认：
https://github.com/actions/runner-images/blob/main/images/windows/Windows2025-Readme.md

## 6. 本地实际验证

- Node v22.16.0；OpenSSL 本地可执行；无 Rust 编译器、PowerShell、Windows。
- node --check：broker、sandbox test、TLS fixture 通过。
- node --test --test-reporter=tap scripts/plugin-sandbox.test.mjs：
  30 tests / 26 pass / 0 fail / 4 Windows-only skip。
- node --test --test-reporter=tap --test-name-pattern '03B ' scripts/plugin-sandbox.test.mjs：
  7 tests / 7 pass / 0 fail / 0 skip；原 FIX01 计数不变。
- node --test --test-reporter=tap --test-name-pattern '03B02 ' scripts/plugin-sandbox.test.mjs：
  10 tests / 10 pass / 0 fail / 0 cancelled / 0 skipped / 0 todo。
- 新十项：缺失/错配信任及歧义根；实际正确 TLS 与中文投影；
  错误 leaf、SAN、CA、明文端口；注册后同端口替换；
  路径/编码越界；标识和嵌套编码；TLS 在途取消；
  实际 TLS fixture 子进程 EOF；URL 编码秘密/认证头拒绝；
  实际普通子进程收到固定脱敏 HTTPS 403 负响应。
- Cloud 原 Node suite：5 pass / 0 fail / 0 skip。
- FIX01 apply-plugin-stage4a.mjs 连续执行两次，所有工作树文件字节不变。
- YAML 结构核验：原触发路径、原步骤、旧七项 TAP 守卫保留；
  两个已有步骤仅增新 marker 核验，另增一个专项步骤。
- 原基座其他所有文件逐字节核对，变化范围仅七处代码/CI 文件及本说明。
- 未执行新增 Rust 编译、DPAPI、Windows ACL/实际 AppContainer、原生 Job、
  Windows PowerShell 或 Windows OpenSSL fixture。不得以本地 Node 回归
  或 YAML 结构校验冒充以上项目通过。

## 7. 投放与验收

仅 fork feat/plugin-framework-cloud-v1；Cloud 不变。无需接线脚本。
首选一次提交全部八文件。网页分批上传：先新增 TLS fixture 与 Stage3D
workflow，再 broker、test、runtime、credentials/windows.rs 和说明，
最后单独提交 credentials.rs。最后路径已包含在 Stage3D/4A paths 中。
最终头不追加文档或空提交。中间不完整提交的失败不计入最终门禁。
建议 commit: feat(plugin): authenticate installed endpoints and bind mount authority

四套 CI 全回归：
- Stage 2A
- Stage 3D isolation（重点）
- Stage 4A settings
- Windows build baseline + feature
Cloud 未改，沿用冻结 2525296 #13；本地 Cloud 五项已重新运行。

Stage 3D 原全部测试仍执行。原安装 lifecycle 增加：旧无 TLS 记录拒绝、
错误 pin 真实 worker 注册失败/回收且上游零 HTTP、正确 TLS 注册/列表、
活动账号证书重绑拒绝、旧代际撤销拒绝、当前代际撤销成功、
保持原更新/在途取消/注销/硬期限/回滚/Core shutdown。
原 credentials 测试增 endpoint authority、DPAPI 跨账号冲突与直接存储扩张拒绝。
新步骤：
Stage 04B-03B-02 authenticated endpoint, mount and cancellation policy
显式 TAP，10 tests/10 pass/0 fail/0 cancelled/0 skipped/0 todo；
Rust cancelled_account_mutation_retains_gate 必须实际执行且 1 passed 0 failed。

新增预期 CI 标记（不是已经取得的 Windows 实测结果）：
- PASS: installed authenticated HTTPS, pin refusal, stale generation and non-expanding update
- PASS: authenticated account authority and non-expanding policy
- PASS: DPAPI authenticated endpoint binding and mount conflict refusal
- Authenticated broker TAP summary verified; running account mutation cancellation test
- PASS: cancelled account mutation retains admission until blocking IO ends

四套全绿后再收回 03B-02。不能自动将真实服务身份、mount 远端归属、
远端撤销或所有泄漏风险宣布解决。真实 OpenList 配置、可信管理员预配、
服务生命周期和生产完整门禁均需明确裁定；runtime_ready=false 不提前解除。

## 8. 待覆盖文件原始摘要（恢复基座，不是独立远端 diff）

- `crates/prism-core/src/plugin/credentials.rs`：9810 B，`350b842bdde515bef9bfdd70c31ab66fe978bcb045d9681c29a3282e6ae4fc25`
- `crates/prism-core/src/plugin/credentials/windows.rs`：12695 B，`b5e1459f1444c615cefa552e1c65b9506564268148394e7e27433bca584a5c5f`
- `crates/prism-core/src/plugin/runtime.rs`：42832 B，`1d0f7bff6b6b19ed5b76aa91216d5d02628d76e69ce638fdd05b7f619478e8d5`
- `scripts/plugin-broker.mjs`：28232 B，`429fed622ed9dfeea89f11c3e4183a62f0487d2d43883cd524745d50666b6b14`
- `scripts/plugin-sandbox.test.mjs`：50248 B，`769e8fee24db6ad6822f3fd45d26fb1491c46cdbf3db51fdca636ca12cb6a04f`
- `.github/workflows/plugin-stage3d-isolation.yml`：10131 B，`e07cc495d4406505e1a565b7f8ba27167f85d3b925273d8eefaddb715efab6b2`
