# Tailscale 零暴露私有部署指南（MVP 官方默认方案）

本部署方案实现 **0 公网入站端口 + 数据面/管理面双端口本机隔离 + 自动合法私有 HTTPS 证书**，省去域名备案、Nginx 反代与自签名证书维护成本。

---

## Step 1：封死服务器公网入站防火墙（只出不进）

在云厂商安全组与宿主机防火墙（例如 `ufw`）中：
- **入站（Inbound）**：关闭 `80`、`443`、`8080`、`8081` 等全部业务入站端口（开启 Tailscale SSH 后可一并关闭公网 `22`）。
- **出站（Outbound）**：放行 `443/TCP`（访问上游官方 AI API）与 `41641/UDP`（Tailscale P2P 直连）。

---

## Step 2：初始化密钥与配置文件

```bash
cd deploy
mkdir -p data

# 1. 生成环境变量文件（重启宿主机不会丢失，Docker Compose 会自动加载）
cp .env.example .env
chmod 600 .env

# 分别生成 64 位随机 hex 填入 .env 中的 NOSIGNAL_MASTER_KEY 与 NOSIGNAL_ADMIN_TOKEN
openssl rand -hex 32
openssl rand -hex 32

# 2. 复制配置模板并填入上游 API Key 环境变量名
cp config.example.yaml data/config.yaml
```

构建并启动容器（严格仅绑定宿主机 `127.0.0.1:8080` 与 `127.0.0.1:8081`）：

```bash
docker compose up -d --build
```

为每位成员生成独立的合规 Access Key（`sk-ns-<random>_<crc32>`）并写入 `deploy/data/config.yaml`（保存即热重载）：

```bash
docker compose exec nosignal-token-port /usr/local/bin/nosignal-token-port keygen
```

---

## Step 3：通过 `tailscale serve` 暴露私有 HTTPS 数据面

在网关宿主机登录 Tailscale（假设主机名设为 `nosignal-token-port`），在 Tailscale 管理台开启 **MagicDNS** 与 **HTTPS Certificates**，然后执行：

```bash
# 仅在当前 Tailnet 私有网络内通过 HTTPS 443 暴露数据面 127.0.0.1:8080（原生透传 SSE）
tailscale serve --bg --https=443 http://127.0.0.1:8080
```

> **安全红线**：必须使用 **`tailscale serve`**（仅限 Tailnet 内部可见），**严禁使用 `tailscale funnel`**（`funnel` 会向全球公网公开端口）。

### 管理面 `:8081` 隔离运维访问（内嵌 Web 控制台 + API）

管理面默认不执行 `tailscale serve`。管理员通过 SSH 本地隧道接入后，可直接在浏览器打开内嵌的 React 19 管理控制台（输入 `NOSIGNAL_ADMIN_TOKEN` 登录后签发 `HttpOnly` Cookie），也可继续使用 `Authorization: Bearer` 调接口：

```bash
ssh -L 8081:127.0.0.1:8081 root@nosignal-token-port

# 浏览器直接访问内嵌管理控制台：
#   http://127.0.0.1:8081

# 或在终端继续使用 Bearer Token 调管理面 API：
curl -s http://127.0.0.1:8081/healthz
curl -s -H "Authorization: Bearer ${NOSIGNAL_ADMIN_TOKEN}" http://127.0.0.1:8081/admin/v1/status
curl -s -H "Authorization: Bearer ${NOSIGNAL_ADMIN_TOKEN}" http://127.0.0.1:8081/admin/v1/usage/summary
curl -s -X POST -H "Authorization: Bearer ${NOSIGNAL_ADMIN_TOKEN}" http://127.0.0.1:8081/admin/v1/reload
curl -s -X POST -H "Authorization: Bearer ${NOSIGNAL_ADMIN_TOKEN}" http://127.0.0.1:8081/admin/v1/credentials/<cred_id>/reset
```

---

## Step 4：Tailscale ACL 最小权限与客户端接入

参考 Tailscale ACL 策略片段（普通成员仅能访问网关 `443`，管理员额外可 SSH）：

```json
{
  "acls": [
    {
      "action": "accept",
      "src": ["group:team"],
      "dst": ["tag:nosignal-token-port:443"]
    },
    {
      "action": "accept",
      "src": ["group:admin"],
      "dst": ["tag:nosignal-token-port:22,443"]
    }
  ]
}
```

成员终端加入同一 Tailnet 后，使用同一私有 HTTPS 域名与各自 `sk-ns-..._<crc32>` Key 接入三大主流客户端：

```bash
# 1. Claude Code (Anthropic 原生同构)
export ANTHROPIC_BASE_URL="https://nosignal-token-port.<your-tailnet>.ts.net"
export ANTHROPIC_AUTH_TOKEN="sk-ns-xxxxxxxx_xxxxxxxx"

# 2. Codex CLI / Cursor / OpenAI SDK (OpenAI 原生同构)
export OPENAI_BASE_URL="https://nosignal-token-port.<your-tailnet>.ts.net/v1"
export OPENAI_API_KEY="sk-ns-xxxxxxxx_xxxxxxxx"

# 3. Gemini CLI / Google GenAI SDK (Gemini 原生同构)
export GOOGLE_GEMINI_BASE_URL="https://nosignal-token-port.<your-tailnet>.ts.net"
export GEMINI_API_KEY="sk-ns-xxxxxxxx_xxxxxxxx"
```
