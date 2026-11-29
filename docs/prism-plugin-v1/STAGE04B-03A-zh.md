# PRISM-PLUGIN-V1 / STAGE-04B-03A

## 基准与范围
- Fork 冻结头：356536a（与 da872bd 同树，据用户 API 回收）；Cloud：2525296。
- 本地基座：原 26f8518 合并 ZIP + 已核验 04B-01、04B-02 overlays。
  本轮分卷及基座摘要均重新核对；没有独立获取 356536a 远端完整 tree。
  用户上一轮报告 04B-02 七文件 Blob 与本地一致，触发提交仅注释。
- B03-01：Rust 内部区分 BrowserToken、SessionToken、OpenListAuthorization、
  DriveCredential；账号键区分 OpenList UUID 和八盘 Drive + UUID。
- B03-02：Windows 用户范围 DPAPI 账户存储，宿主提供既有本地 data root。
  不新增依赖或修改 Cargo.lock，不提供非 Windows 明文回退。
- B03-03：复用原私有 IPC writer，创建时显式 owner=current user、protected
  DACL=当前用户与 SYSTEM；实际句柄回读 owner、DACL protected/present、
  ACE 类型、标志、SID、完整访问 mask；不符合时在写入前失败。
- 不修改 broker、launcher、Cloud worker/adapter、安装信任锚、引擎、设置 UI。
  runtime_ready=false；没有新增 IPC/Tauri 命令或真实账号 UI。

## 数据与凭证流
- 主 IPC 保留 ipc.json v1 wire schema 及 public IpcInfo.token String，
  供 native host 兼容；Debug 屏蔽 token；实际 IPC 认证状态用 BrowserToken。
- 公共 fixture LaunchGrant.token String 保留兼容，真实内部 exclusive grant
  和 registry 使用 SessionToken，不在 vault 持久化这两类 IPC token。
- 可信安装的内部 start_installed 改为接收安装根、宿主 data root、
  OpenListAccount 和无 token 的 BrokerSettings。先 prepare 安装，
  再打开 vault、读取指定账号，缺失/坏 ACL/DPAPI 失败拒绝启动。
  只在宿主 broker 的原私有 stdin bootstrap 序列化 OpenList authorization；
  不改现有 broker 的 publicBoot 白名单，不向 worker 提供凭证库接口。
- Vault 目录 plugin-credentials-v1，下有独占 vault.lock 以及
  openlist-<UUID>.dpapi、drive-<drive>-<UUID>.dpapi。
  文件内容固定 magic + DPAPI blob；不写明文凭证，不存 browser/session token。
- DPAPI CryptProtectData / CryptUnprotectData：仅 CRYPTPROTECT_UI_FORBIDDEN，
  不使用 LOCAL_MACHINE；固定格式命名空间与账号 key 作为额外 entropy。
  不同账号/类别/盘不能直接复用同一密文；不是额外秘密或签名。
- 目录逐层拒绝 reparse point、非本地绝对路径，保持 non-delete-shared 句柄。
  独占 store lock；写入前核验既有文件，私有临时文件回读 ACL 后写密文并 sync，
  同目录 rename 替换。拒绝 unsafe ACL，不自动放宽、不自动修复。
  删除仅删除记录，不承诺安全擦除旧介质或历史备份。
- 秘密对象不实现 Debug/Display/通用 Serialize；自有敏感缓冲区尽力清零。
  不能保证语言运行时、公开 wire String、JSON/HTTP/OS 副本或 crash dump 清零。
- OpenList header 仅接受非空、有限长度、无控制字符的 ASCII 值；
  DriveCredential 为有界不透明字节，只存取、不接入真实网盘请求。
- 本批不是生产凭证授权完整闭环：同用户/管理员恶意程序可访问该用户数据，
  DPAPI 不抵抗这些威胁。vault 解锁后会话仍使用启动快照；
  端口/服务身份、mount/drive 策略绑定、实时更新撤销、注销联动、
  全量泄漏负测和生产授权策略属于 04B-03B。不得提前开启生产运行。
  04B-02 的单一固定版本信任锚及 90 秒 launcher 期限保持。

## 本地实际验证
- 原 fork 合并包 SHA-256 与 ZIP CRC；cloud、04B-01/02 原包哈希与 CRC。
- 对恢复的相关源文件逐字节核对原 ZIP 叠加两份 overlays。
- 工作目录差异限制为八个源码/工作流文件；两个 YAML 结构解析通过。
  既有 Stage 3D 步骤保留，04B-02 已有成功 marker 保留并增加一个 marker；
  Stage 4A steps 原样保留，仅增加触发路径。
- Fork Node：9 passed, 0 failed, 4 Windows-only skipped。
- Cloud Node：5 passed, 0 failed, 0 skipped。
- 本地没有 Rust 编译器、Windows、PowerShell。新 Rust 编译、
  DPAPI/ACL/重解析点/实际安装启动及新增 Rust 测试都待 Windows CI。
  不能以 Node 旧回归、YAML 检查或静态核查冒充新增 Rust 实测。
- Microsoft 官方 API 依据：
  https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata
  https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptunprotectdata
  https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-getsecurityinfo

## 投放
仅覆盖 fork feature 分支，不改 main/cloud；无 apply 脚本。
首选一次提交全部九个文件。若网页分批上传，先两个工作流，再文档、
ipc.rs、ipc_private_windows.rs、runtime.rs、plugin.rs、
credentials/windows.rs，最后单独上传 credentials.rs。
两套专项 workflow 均包含 credentials.rs 和 credentials/** 路径。
最终头完成后不得再追加文档/空提交。中间不完整提交失败不作为最终结论。
建议 commit: feat(plugin): add typed credentials and user-scoped DPAPI vault

以下待覆盖文件的原始 SHA-256 来自本地已验收基座（原始字节）：
- `crates/prism-core/src/plugin.rs`: `28392246d4db3aad706f56f2605dc37aa894730a0da2a0ac665500b77947b7f5`
- `crates/prism-core/src/plugin/runtime.rs`: `bdd1f1fe27c328823204ddfcb2a6bf362402dd94555e2c48b81a88be912e613e`
- `crates/prism-core/src/ipc.rs`: `d262e44fac6aa0f438fd44df7220b7f5022555b47376ac916e2be3b27aa374ab`
- `crates/prism-core/src/ipc_private_windows.rs`: `8b8d763723be392c476551ec1c288d29b3f340005ccc6c33f13ba916a7d2e71c`
- `.github/workflows/plugin-stage3d-isolation.yml`: `206155b9ebacaa1b6a2f80e2e0837d85533d7a053de3656dc9ef8b7071c18dff`
- `.github/workflows/plugin-stage4a-check.yml`: `a1237364cb7b04b473719529c71f8606fa41e7ec56bb0607e53a0af0ec4fa26e`

若远端存在未回收的实际差异，先核对合并，不盲目覆盖。

## CI 门禁
四套 workflow：Stage 2A、Stage 3D、Stage 4A、Windows build 双 lane。
Cloud 无改动，沿用 #13 已验收记录。
Stage 3D 原步骤保持，新步骤 `Stage 04B-03A credential boundaries, DPAPI and private ACL`。
必须核对实际测试运行而非空过滤器，以下为 CI 预期 marker，不是本地实测：
- PASS: installed lifecycle requires a DPAPI-backed account
- PASS: user DPAPI, account/category binding, ciphertext-only storage, replace/delete and unsafe ACL refusal
- PASS: actual protected owner/user/SYSTEM ACL and broad ACL refusal
- PASS: browser/session/account credential separation over actual IPC
新增测试包含正确存取、跨账号/跨盘/跨类别密文复制拒绝、截断密文、
更新、删除、缺失、独占 vault、明文扫描、宽 DACL 与 junction 拒绝、
主 IPC/session/account 互斥及既有 metadata Debug 脱敏。
原 04B-02 actual installed lifecycle 测试新增实际 vault 缺失拒绝及
合成 DPAPI 账号启动；仍需验证安装占用、回滚、AppContainer 回收旧门禁。
只用合成凭证；不上传真实 Token、Cookie 或 credential vault。
四套 CI 全绿后才进入 STAGE-04B-03B。
