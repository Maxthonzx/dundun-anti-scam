# 安全政策（Security Policy）

## 报告安全漏洞

如果你在本项目中发现了安全隐患（例如提示词注入绕过、微信验签缺陷、权限控制绕过或潜在的敏感信息泄露），请**不要**直接在公开 Issue 中披露细节。

请通过 **GitHub Security Advisories** 私密提交漏洞报告：

- 进入本仓库的 **Security** 标签页 -> **Advisories** -> **Report a vulnerability**。

收到报告后，维护者会尽快确认并修复问题，在发布修复方案后再协调公开披露。

## 部署安全建议

- 始终通过环境变量或本地 `.env` 文件注入所有密钥，切勿将 `.env` 或运行期 `data/` 目录提交到版本库。
- 生产环境务必保持 `WECHAT_VERIFY_SIGNATURE=1`，并为 `ACCESS_ADMIN_TOKEN` 设置高强度随机令牌。
- 避免将 `/admin/invites` 与 `/admin/api/*` 直接暴露到公网；如需远程管理，建议通过反向代理加访问限制或内网穿透鉴权保护。
- 本项目默认面向家庭与小范围熟人使用，建议保持 `ACCESS_CONTROL_ENABLED=1` 并合理设置 `MAX_WHITELIST_USERS`。
