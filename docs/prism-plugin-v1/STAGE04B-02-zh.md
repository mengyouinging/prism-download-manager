# PRISM-PLUGIN-V1 / STAGE-04B-02
## 04B-01 closeout / 上批收尾
- 统一验收头：8c3423d；依据用户 CI 回收，四套成功，未独立访问远端日志。
- Stage 2A #31: 46243434628；Stage 3D #10: 46243434646。
- Stage 4A #8: 46243434725；Windows build #41: 46243434670。
- Cloud 冻结源码：252529671c5464ddfdf546b4001173dc5d3b3ab6。
- 本地基座为原始 fork 26f8518 六卷合并（完整包 SHA-256 已通过）
  加上原 04B-01 十文件 overlay（SHA-256 已通过）。
  8c3423d 的触发提交未取得原文，不能声称本地逐字节等于远端最终头。

## 本批功能边界
- 新增 Windows host-only installation 库及内部 start_installed 接线；
  CI 验证实际安装后的 AppContainer 运行，不从 UI 启动。
- 04A catalog 仍为开发候选；不修改其 stage/rollback 行为，
  不将其用户输入的 expected digest 视为执行权限。
- 仅接受当前独立固定的一个 cloud 开发候选及一个 Node x64 版本；
  这是编译时精确字节 allowlist，不是签名验证、发布者身份证明，
  也不是任意新版自动更新许可。将来新增不同版本须审查并更新信任锚。
- 安装以已存在、由宿主提供的本地 store 为根，绝不接收 Webview 任意路径。
  先验证 Manifest、payload 与 Node；固定 14 个普通文件及每文件长度和 SHA-256；
  host broker/launcher 来自 Core 编译时 include_bytes。
  写入独立 UUID 代际、逐项回读校验后，才同目录替换 selection.json。
  不覆盖或删除旧代际；失败残留目录/临时指针无引用，不自动执行。
- 前一代可回滚须重新验证；损坏的当前代际不能成为下一次回滚目标。
  本轮只有一个批准的内容版本，CI 验证的是两个同版本安装代际的切换与回滚，
  不声称完成不同发布版本的升级测试。
- Windows 目录逐层打开，拒绝 reparse point 和非本地绝对路径；
  安装文件以禁止写/删除共享的句柄核验并保持占用。store.lock 独占打开，
  正常运行期间拒绝同 store 安装/回滚。runtime 与 actor 共同保留 lease，
  仅确认 native cleanup 时释放；Unconfirmed 时该 runtime 不再启动并保留 lease。
- 仍为 development gate：不承诺抵抗同权限宿主用户、管理员或内核恶意修改，
  不声称完成所有 TOCTOU、ACL、DLL 搜索路径及掉电持久性审计。
  正式安装目录权限、资源分发、孤立目录回收、长驻及异常恢复在后续生产门禁完成；
  Node 90 秒 launcher 原期限不变。
- 不改 03G denial fixture、03H 原生 launcher、04B-01 broker、
  实际 IPC 私有文件写入器、04A catalog/UI、下载引擎、Cargo.lock 或云仓库。
  runtime_ready=false，生产启停未解锁，无新增监听端口。

## 信任锚与可复现来源
Cloud 来源为已校验用户提供的 2525296 完整源码，重新运行原 package.py。
Cloud CI 在 Ubuntu 上执行原 packer，Windows 的 ZipInfo.create_system 与 Path 排序
可能改变 ZIP 字节。本批新增 CI-only 脚本明确固定 Unix ZIP 元数据、POSIX 排序，
在独立临时目录生成候选并检查两个固定摘要；原云打包脚本、云仓库、原 CI 步骤不改。
该脚本只用于从固定源代码构建 CI fixture，不是给任意外来 ZIP 重签或重写 manifest 的工具。

- Manifest: b7c7a53d171b3114cfa19b56084ed333fae42f6691d5395d117c112989209889
- Payload: edbacb91f652aef53eeca5a5ca245ae46a977fe2b2134b84d6b17cb36a5cc0db
- Node v24.22.3 Windows x64 standalone node.exe:
  86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6
- Node 摘要来源：https://nodejs.org/en/blog/release/v24.22.3 （SHASUMS）
- 固定下载：https://nodejs.org/dist/v24.22.3/win-x64/node.exe
- 本地仅核对官方发布页摘要，没有独立下载 exe 或验证 PGP 签名。
  Windows CI 从固定官方 URL 下载并在执行前核验 SHA-256。
  本包不含 Node 二进制；实际下载、启动和兼容性均待 Windows CI。
  不是正式产品运行时分发，正式发布前仍需安全更新评估及许可证/资源接线。

## 本地证据与待 CI
- 重新合并六卷、完整包 SHA-256 及 CRC、Cloud/04B-01 原包摘要通过。
- Fork Node sandbox suite: 9 passed, 0 failed, 4 Windows-only skipped。
- Cloud Node suite: 5 passed, 0 failed。
- 原 cloud package.py 成功；canonical CI packer 本地输出与原 Linux 候选逐字节一致。
- 14 个文件长度与 SHA-256 检查，ZIP 恶意名称 fixture 字节构造核查通过。
- 两套 YAML 结构解析、既有 steps 保留、04A apply 幂等及未修改关键文件核查通过。
- 本地无 Rust 编译器、Windows、PowerShell。新增 Rust 代码、Windows 文件句柄、
  真正安装切换及 AppContainer 启动/回收全部待 Windows CI；
  不将 Python 字节检查或旧 Node suite 视为 Rust/Windows 实测。

## 投放
覆盖 fork 现有 feature 分支根目录，不改 main 或 cloud；无需 apply 脚本。
先确认远端 8c3423d 与 b2f0510 的差异。以下四个待覆盖文件基座 SHA-256
来自本地实际 04B-01 原包（LF 原始字节，Windows CRLF 需先区分换行转换）：
- crates/prism-core/src/plugin.rs:
  da2d2945315f740ea2c4b087a26286ec19da187d3405c707b294cd4cc42bedca
- crates/prism-core/src/plugin/runtime.rs:
  6caf8fcf0b7e9ebdec13089ea19f92acf9d7dc59b05f1f5ea1eb25bc31e5c724
- .github/workflows/plugin-stage3d-isolation.yml:
  ddaf630f878e15fe35523bad1f225ca38fda0c32023977d18cf0290025b39ff7
- .github/workflows/plugin-stage4a-check.yml:
  9b72e8348e98d4b86e54e8baa4bfb04703dfac35da341107886a124f105510b0
如远端工作流仅有 CI 触发注释，请保留注释并合入本批 paths/steps。
如发现任何其他实际逻辑差异，先合并核对，不盲目覆盖。
建议 commit: feat(plugin): add pinned candidate installation and runtime leases

首选一次提交全部七个文件。
网页分批上传：先两份 workflow，再其余文件（含本说明、Python 脚本），
最后单独上传 installation.rs 或最后覆盖 plugin.rs，使两套专项工作流均触发。
Stage 2A / Windows build 原配置监听该分支 push。
中间提交不齐全时失败不计入最终门禁；以最终完整提交为准。

## CI 门禁
原四套工作流必须回归，保持 Cloud #13 记录；Stage 3D 原步骤全部保留。
新步骤 `Stage 04B-02 approved installation and installed lifecycle`：
- 官方 Node 固定摘要及 canonical 候选双摘要；
- 非法 ZIP/选择记录、目录 junction 和独占 store；
- 实际批准包结构、路径穿越/绝对路径/ADS/大小写、重复条目及非普通文件；
- 错误 manifest/payload/Node 拒绝、两代安装、实际 selection 切换失败保留旧版；
- 非清单 DLL 拒绝、实际从安装目录启动/注册；
- 运行中拒绝安装/回滚/写入/改名，停止后篡改检测，已验证上一代回滚；
- 回滚后真实启动及 Core restart 清理，检查下列实际 PASS 标记：
  PASS: canonical approved cloud payload and manifest
  PASS: approved archive and rejected unsafe names
  PASS: pinned installation, leased files, rollback and installed AppContainer lifecycle
如失败，回收首个有效错误，不降低摘要或路径防护以取得绿色 CI。
本批门禁通过后进入 04B-03 正式凭证与授权管理；GUI/生产运行锁继续保持。
