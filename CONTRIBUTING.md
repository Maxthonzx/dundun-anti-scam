# 参与贡献

感谢你关注并愿意改进 `dundun-anti-scam`！欢迎提交 Issue、补充新的反诈规则或提示词注入测试用例、扩展搜索核查 Provider 或优化文档。

## 本地开发流程

1. Fork 本仓库并创建新分支（如 `feat/add-provider` 或 `fix/guardrail-rule`）。
2. 安装开发依赖：
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -e ".[dev]"
   ```
3. 提交代码前请确保通过代码检查与单元测试：
   ```bash
   make lint
   make test
   ```

## 提交规范与安全要求

- **禁止提交真实密钥与隐私数据**：请勿在代码、配置或测试样例中包含任何真实 API Key、Token、微信 OpenID、手机号、个人邮箱或真实第三方聊天截图。
- **测试样例必须虚构**：新增反诈或提示词注入测试时，请使用明显虚构的文本样例，并确保测试全部采用 Mock，不依赖外部付费接口。
- **保持改动聚焦**：每个 PR 尽量只解决一个清晰的问题，并在 PR 描述中说明改动动机与验证方式。
