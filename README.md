# MoyanTools Local

本地账号工作台（Windows / Node.js 24+）。

## 启动
双击 start.bat，然后访问 http://127.0.0.1:4177/

## 本地功能
- 4 位数字 PIN 解锁本地保险库。
- scrypt 派生密钥 + AES-256-GCM 加密保存。
- 批量导入 email----password----TOTP secret----notes。
- CSV / TSV / 竖线分隔 / JSON 导入；识别预览、跳过无效行、重复检查。导入必须是有效邮箱 + 非空密码，2FA 可选。
- 历史保险库中的非邮箱记录会自动移入加密隔离区，保留原文供复核，不直接删除。
- 账号卡片展示邮箱、密码状态、2FA 状态、TOTP 动态码、工作区、Team、出口 IP、国家、代理节点、快照、结果和套餐。
- 邮箱、密码、2FA 秘钥、TOTP 当前码、工作区、Team、IP、套餐等字段支持单条复制；敏感字段默认遮蔽或点击后复制。
- 单账号详情可编辑工作区 / Team / IP / 国家 / 节点 / 快照 / 结果 / 套餐与备注。
- 2FA 与设备页面提供 TOTP 账号列表、设备安全说明和加密备份入口。
- 格式转换中心支持从保险库读取元数据、选择多个 JSON / JSONL / CSV / TSV / TXT 文件、识别预览、字段勾选、JSON / CSV / TXT 下载。
- 通用转换文件不包含密码、TOTP 种子或会话令牌；完整敏感数据仍使用 AES 加密保险库备份。
- OAuth 转换页已集成 authconv 0.2.0.dev（上游仓库 MIT，固定本地克隆版本 commit 38271bf），支持 OpenAI / Grok 凭据解析、离线 token 验签与 CPA / Sub2API / Codex2API / Codex-Manager / Codex CLI / Grok CLI / Grok2API 格式。
- OAuth 转换器通过本地同源 iframe 运行；禁用“获取 Session”按钮，默认强制启用 token 验证、关闭合成 id_token、关闭 refresh_token 输出。用户需主动选择本地文件或粘贴凭据。
- OAuth 转换器输出仍可能包含 access token 等敏感凭据；只对自己有权处理的凭据使用，导出文件需妥善加密保管。
- Cockpit / 9router / 官方 authJSON / AxonHub 暂未有已验证适配器，不会显示为已支持。
- 页面背景与 PIN 入口统一浅蓝灰色系；卡片采用同色渐变、轻阴影与层次化边框。
- 顶部提供浅色 / 深色主题切换，偏好保存在浏览器本地；OAuth 转换 iframe 同步主题。
- 任务历史：最近 200 条账号导入、格式识别、保险库读取、转换导出与手动录入操作；日志保存在加密保险库，只记录格式、数量、时间与结果，不记录密码、2FA 秘钥或 Token。
- 格式自动识别：JSON、JSONL、CSV、TSV、账号分隔文本、竖线分隔文本与普通文本；预览时显示识别结果。
- 账号导入支持一次选择多个本地文件；可批量读取内容并统一预览后导入。
- GitHub 私有仓库发布时仅包含应用源码、AuthConv 上游源码/构建产物及字体许可证；本地保险库、加密备份、临时测试文件和上游完整克隆目录均排除。
- 账号清单 CSV（不含密码和 2FA 秘钥）。
- 完整保险库和单账号加密文件下载。
- 可打开官方登录页面，由用户自行完成登录与授权。

## 数据位置
%LOCALAPPDATA%\MoyanToolsLocal\vault.enc.json

## 安全边界
- 服务仅监听 127.0.0.1。
- 4 位 PIN 只适合本机使用；离线暴力破解风险较高。忘记 PIN 无法恢复保险库。
- 明文密码 / 2FA 秘钥只在单条详情中由用户主动查看；备份和账号文件均为加密格式。
- 不自动登录第三方账号、不绕过验证码、不提取或导出网站会话令牌。
- 4 位 PIN 与数据加密是不同层次；请开启 Windows 设备加密，并保管好加密备份。

## UI 参考
本项目视觉与交互参考 guanmo-ai/ui-moments（MIT）。参考仓库位于 ui-moments-reference/，其版权与第三方字体/组件许可请见该仓库 LICENSE 与 CREDITS.md。
