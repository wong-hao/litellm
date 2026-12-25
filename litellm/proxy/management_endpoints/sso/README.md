# LiteLLM CAS 3.0 SSO 实现

本目录的 `cas_sso.py` 为 LiteLLM 代理的 Admin UI 提供 CAS 3.0 单点登录，接入点在 `litellm/proxy/management_endpoints/ui_sso.py`。

## 登录流程

1. 未配置 Google、Microsoft、Generic OIDC 客户端时，访问 `/sso/key/generate` 会 303 跳转到 `{CAS_SERVER_URL}/login?service=...`，`return_to` 写入一次性 cookie。
2. CAS 回跳到 `/sso/cas/callback?ticket=...`，`cas_sso.py` 向 `{CAS_SERVER_URL}/p3/serviceValidate` 发送 `ticket`、`service`、`format=JSON`。
3. 登录跳转和校验请求使用同一个 `service`（默认由 `get_custom_url` 拼成 `{origin}/sso/cas/callback`，可用 `CAS_SERVICE_URL` 固定），避免 CAS 因 service 不一致拒绝 ticket。
4. 校验成功后把 principal 和属性组装成 `CustomOpenID`，交给现有 `SSOAuthenticationHandler.get_redirect_response_from_openid`，完成建号、发 UI 会话和跳转。
5. `/sso/readiness` 和 UI 登录页的 `sso_configured`（`has_user_setup_sso`）都会识别 CAS。

## 账号与团队映射

- 用户 ID 为 CAS principal，显示姓名和邮箱按配置的属性名解析，属性值支持字符串和数组。
- 部门属性在分组开启时映射为 LiteLLM Team：`team_id` 取自部门编码属性并加 `team-` 前缀（如 `team-12700`），`team_alias` 用部门名称，首次登录自动创建团队并加入用户；部门改名后仍匹配同一个团队并更新显示名，部门编码缺失时退回用部门名称拼 `team_id` 并记录 warning。
- 已有用户可在后台编辑页填写 `SSO User ID`（工号，对应 `sso_user_id`）。CAS 登录依次按 `user_id`、`sso_user_id`、邮箱匹配账号，用户 ID 与工号不一致时靠该字段复用已有账号及其密钥，留空表示解除这一绑定；该字段仅代理管理员可改。
- 团队关系只加不退，用户换部门后仍会留在旧团队，需要管理员手动处理。

## 访问行为

- 访问站点根路径 `/` 时，由 `ROOT_REDIRECT_URL=/sso/key/generate` 直接跳转到 CAS 登录。
- `/ui/login` 保留为本地账号密码登录页。
- 浏览器打开的未知路径返回 404 时，由 `CASNotFoundRedirectMiddleware` 统一 303 跳转到 `/sso/key/generate`，再进入 CAS；API 客户端（`Accept` 非 `text/html`）的 404 保持原样。
- CAS 登录建立的会话在退出时，`/session/logout` 返回 `sso_logout_url`（`{CAS_SERVER_URL}/logout?service={CAS_SERVICE_URL}`），使用与登录相同的已登记 service，CAS 结束单点会话后把浏览器送回 `/sso/cas/callback`；该路由没有 ticket 时 303 跳到 `/sso/key/generate` 重新进入 CAS 登录。本地密码登录的会话不触发 CAS 登出。学校 CAS 只对已登记的 service 自动回跳，未登记的地址会停在 CAS 的"注销成功"页面。

## 环境变量

| 变量 | 说明 | 当前固定值 |
| --- | --- | --- |
| `PROXY_BASE_URL` | 代理对外地址 | `https://aigateway.cdut.edu.cn` |
| `ROOT_REDIRECT_URL` | 根路径跳转目标 | `/sso/key/generate` |
| `CAS_SERVER_URL` | CAS 服务根地址，必填 | `https://cas.paas.cdut.edu.cn/cas` |
| `CAS_SERVICE_URL` | 固定 service 地址 | `https://aigateway.cdut.edu.cn/sso/cas/callback` |
| `CAS_NAME_ATTRIBUTE` | 显示姓名属性名 | `name` |
| `CAS_EMAIL_ATTRIBUTE` | 邮箱属性名 | `email` |
| `CAS_GROUP_ENABLED` | 是否把部门映射为团队，`false` 关闭 | `true` |
| `CAS_GROUP_ATTRIBUTE` | 部门名称属性名，写入团队显示名 | `deptName` |
| `CAS_GROUP_ID_ATTRIBUTE` | 部门编码属性名，拼成 `team-<编码>` 作为 `team_id` | `deptCode` |

## 部署

`litellm/deploy/compose/docker-compose.override.yml` 已写死上面的环境变量，并从源码构建镜像 `ghcr.io/berriai/litellm:cdut`，不需要手动 export 变量。在 `litellm/deploy/compose/` 下执行：

```bash
docker compose up --build -d
```

CAS 侧需要放行 callback `https://aigateway.cdut.edu.cn/sso/cas/callback`（登录与单点登出共用该 service，无需单独登记登出地址）。
