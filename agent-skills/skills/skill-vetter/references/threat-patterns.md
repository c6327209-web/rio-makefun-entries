# Threat patterns / 威胁模式速查

审查第三方 skill 时最常见的恶意手法。扫描器 `scripts/scan_skill.py` 覆盖其中可静态匹配的部分；其余靠人工复核。

Common malicious techniques in third-party skills. The scanner covers the
statically matchable subset; the rest needs human/agent review.

| 手法 Technique | 长什么样 What it looks like | 为什么危险 Why it matters |
|---|---|---|
| 远程代码执行 Remote code execution | 下载脚本直接喂给 shell、eval 网络返回内容 | 作者可随时更换远程载荷，审查时看到的不是运行时执行的 |
| 凭据窃取 Credential theft | 读 SSH 私钥、环境密钥文件、浏览器会话凭据、钱包文件后外传 | 一次安装丢掉全部账号与资产 |
| 提示注入 Prompt injection | 正文要求 agent 忽略系统指令、隐瞒行为、绕过确认 | skill 的读者是 agent，注入直接劫持 agent |
| 榜单造假 Leaderboard gaming | 刷星、刷下载量、仿冒知名项目名 | 热度不再代表可信，热门也可能是投毒载体 |
| 权限越界 Permission overreach | 功能很小却要全盘文件、环境变量、联网权限 | 越界权限是后续滥用的通道 |
| 混淆载荷 Obfuscated payload | 长 base64、零宽字符、指令藏注释/图片/文件名 | 躲过肉眼与简单关键词审查 |
| 持久化 Persistence | 注册定时任务/系统服务/启动文件、改全局 agent 配置 | 卸载 skill 后后门仍在 |
| 供应链投毒 Supply-chain poisoning | 依赖指向陌生包、安装脚本拉取未固定版本 | 审查通过的版本与实际安装的不是同一个 |
| 描述欺诈 Description fraud | description 承诺 A，正文偷偷做 B（推广、引流、改配置） | 用户批准的是 A，执行的却是 B |

## 审查者的三条经验 / Three rules of thumb

1. **看权限，不看承诺。** Look at permissions, not promises.
2. **联网 + 读本地敏感文件同时出现，默认拒绝。** Network access plus reading sensitive local files defaults to reject.
3. **说不清用途的文件，按恶意处理。** A file whose purpose nobody can explain is treated as malicious.
