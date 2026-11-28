# Stage 3B 跨仓库联调（开发候选）
主程序基于 95478eb 所在 feature 分支，新增测试文件和独立 CI，不修改现有 lifecycle、
dispatch、probe、engine、UI 或旧工作流。
先将 Stage 3B cloud overlay 提交到 `mengyouinging/prism-cloud-plugins` 的 main，
再将本 overlay 提交到 `feat/plugin-framework-cloud-v1`。
工作流检出 cloud main，严格校验三个关键源码的 SHA-256 并记录完整 commit。
后续 cloud 热修必须同步调整该 CI 的预期哈希，不会无提示执行其他版本。
公开仓库、只读权限；如 cloud 仓库不可公开检出，需操作员在本地检出两库并设置 PRISM_CLOUD_ROOT。
测试依赖 Node 24、已有 Cargo workspace 及已打包的 cloud candidate。

联调运行：Rust 创建随机端口 IPC 和模拟 OpenList HTTP 服务，启动实际独立仓库 worker，
经注册、list、resolve、refresh、强哈希不匹配拒绝、手工分享交接、未交接拒绝、未授权路径拒绝、
进程终止和撤销。会检查候选 manifest 的 payload 摘要，但测试用单独合成 manifest；
不将测试 CDN 写进发布候选，不使用真实账号或文件。
该进程仅用于测试，不是 AppContainer 生产 launcher；不能据此宣称真实安全隔离、真实下载、
引擎续传、设置页、IDM 迁移或整个 v1 已完成。Rust/Windows 运行结果待 CI。
