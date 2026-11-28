# PRISM-PLUGIN-V1 / STAGE-04A — 插件设置与 IDM 迁移候选

前置：先回收 Stage 03D；本包独立交付，勿把 Stage 03D 的失败与本包混在同一批提交。
不改原版下载引擎、原 UI 样式、语言选择、浏览器接管逻辑；只新增设置分区和 IDM 迁移引导。

## 投放

解压到 feature 分支根目录，执行 `node scripts/apply-plugin-stage4a.mjs`。
脚本在写入前核对全部源文件锚点并追加缺失的 locale keys。
提交新增文件、改动后的 plugin.rs、main.rs、SettingsSheet.tsx 和 app/src/locales/*.json。
网页端上传：先下载现有 feature 分支源码 ZIP，在本地解压目录覆盖本包并执行脚本，
再上传生成的改动文件和所有新增文件。脚本本身不依赖 Git、不联网。
工作流最后提交或通过受监控文件的注释提交触发。
新工作流 `Prism plugin stage 4a settings` 验证接线已提交、Rust catalog/IDM 测试、
前端 typecheck 和测试。原 Windows build 负责完整 Tauri/NSIS 构建。

## 设置 → 插件

使用原 SettingsSheet、Row、Switch、NumberField、TextField、card 和 banner 样式，
沿用原简体中文 locale，新增 63 个条目；其他语言新增条目暂以英文回退，原翻译不覆盖。
一个聚合插件、八盘偏好和 1–32 线程预设，初始阿里 16，其余 8，均默认关闭。
启用意向和分盘偏好本地持久化；**运行能力未开放，这些值暂不驱动下载**。
UI 明确显示“开发候选版 · 未运行”。

候选管理：
1. “检查远端版本”只访问固定云仓库 GitHub latest Release 元数据，无 token；
   404 显示“暂无公开正式发布”，不宣称已经最新。
2. “打开候选文件夹”：把候选 CI artifact 里的 manifest.json 与 cloud-payload.zip 放入。
3. “检查本地候选”：校验 manifest 身份和 payload SHA-256。
4. 填写通过独立可信渠道获得的 SHA-256；“暂存已校验候选”保存内容寻址的 ZIP 和状态。
5. 可回滚上一暂存版本。原下载队列完全不参与。
暂存不是正式安装，不解压、不运行、不将哈希当成发布者签名。
正式一键下载/安装签名包、自动升级、运行状态和启停接线尚未完成。

## 设置 → 浏览器集成 → IDM 迁移

Windows 只读检查常见 IDM 注册表/卸载项，以及 Chrome/Edge 标准用户数据目录的
Preferences/Secure Preferences 和已知官方扩展 ID；Firefox 标准配置目录 extensions.json
检查名称/ID 与 active 标记。只回传归纳状态，不回传配置文件、路径、账号或 token。
浏览器状态是缓存线索，不能保证实时状态或覆盖自定义配置目录；无法确认时显示未知/无法检测。
发现 IDM 桌面程序或疑似启用扩展时展示中文冲突警告。
按钮使用固定浏览器 exe 路径和 chrome://extensions/、edge://extensions/、about:addons，
不改扩展、注册表、IDM 设置，不伪装 IDM native host。
找不到浏览器时，页面保留手动地址与迁移指引。
暂未实现安装向导提醒、全局实时冲突检测或 IDM 队列导入。

## 手工验收

- 安装本批 Windows CI 产物（开发测试包，签名/更新源仍待正式发布配置），设置切换简体中文。
- 设置→插件：检查空列表/未运行，八盘偏好重启后仍保存。
- 准备两份可信测试候选，错误 SHA-256 应拒绝，正确 SHA-256 暂存后版本变化，回滚恢复。
- 破坏 incoming 包应明确报无效；确认普通下载不受设置操作影响。
- 安装/停用 IDM 扩展前后分别打开浏览器集成，重新检测；用实际浏览器扩展管理页核对，
  截图冲突提示和迁移指引，不包含账号、路径、token 或签名链接。
- Chrome/Edge/Firefox 实际下载接管、Alt 放回、视频、m3u8、抓取器与原工单完整回归另验。

本地只有 Node/TypeScript 静态语法与接线夹具检查通过。
Rust/C#/Windows/完整 React typecheck、GUI、真实 IDM 状态、真实网盘均待验收。
