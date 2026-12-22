# @xid-kit/remix

XID 不向 npm 发布任何包，`@xid-kit/remix` 以源码形式在 XID 仓库中分发。

Remix SDK for the XID identity platform: loader/action server authentication helpers, server-side session integration, an OAuth callback helper, and re-exports of the `@xid-kit/core` / `@xid-kit/react` client APIs.

## 安装

在 XID 仓库内，通过 workspace 引用：

```json
{
  "dependencies": {
    "@xid-kit/remix": "workspace:^"
  }
}
```

在其他仓库中，从固定的 XID commit 构建，并打包完整依赖闭包：

```bash
git clone https://github.com/StringKe/xid.git
cd xid
git checkout <commit>
pnpm install --frozen-lockfile
pnpm --filter @xid-kit/remix... build
for pkg in types crypto protocol core backend react remix; do
  pnpm --dir "packages/$pkg" pack --pack-destination /path/to/your-app/vendor/xid
done
```

在应用的 `package.json` 中引用全部 tarball：

```json
{
  "dependencies": {
    "@xid-kit/types": "file:vendor/xid/xid-kit-types-0.1.0-alpha.0.tgz",
    "@xid-kit/crypto": "file:vendor/xid/xid-kit-crypto-0.1.0-alpha.0.tgz",
    "@xid-kit/protocol": "file:vendor/xid/xid-kit-protocol-0.1.0-alpha.0.tgz",
    "@xid-kit/core": "file:vendor/xid/xid-kit-core-0.1.0-alpha.0.tgz",
    "@xid-kit/backend": "file:vendor/xid/xid-kit-backend-0.1.0-alpha.0.tgz",
    "@xid-kit/react": "file:vendor/xid/xid-kit-react-0.1.0-alpha.0.tgz",
    "@xid-kit/remix": "file:vendor/xid/xid-kit-remix-0.1.0-alpha.0.tgz"
  }
}
```

Remix 与 React peer 依赖照常安装：

```bash
pnpm add @remix-run/node @remix-run/react react
```

详见 [SDK 分发指南](../../docs/sdks/distribution.md)。

## 快速上手

### 1. 初始化 Session Storage (app/sessions.server.ts)

An ML-DSA-65 access token exceeds the 4,096-byte browser cookie limit, so session data must live
server-side: the cookie carries only a signed session ID, and the application must supply a
`strategy`. There is no in-memory or cookie fallback. This is a setup change in the breaking PQ
release: every `createXidSessionStorage` call must pass `strategy`, and `secret` must contain at
least one non-blank value.

Migrating from the cookie-storage release: existing cookies carry the session data itself, not an
ID. Before deploying, either replace `secret` with a new value (do not keep the old secret in the
array) or set a new `cookieName`. Every existing cookie is then rejected and users sign in again.

```ts
import { createXidSessionStorage } from '@xid-kit/remix/server'
import { db } from '~/db.server' // the application's own server-side store

export const sessionStorage = createXidSessionStorage({
  secret: process.env.SESSION_SECRET!, // 必填:cookie 签名 secret
  strategy: {
    async createData(data, expires) {
      const id = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url')
      await db.sessions.insert({ id, data, expires })
      return id
    },
    async readData(id) {
      const row = await db.sessions.findLive(id) // null when expired or revoked
      return row?.data ?? null
    },
    async updateData(id, data, expires) {
      const updated = await db.sessions.updateLive(id, { data, expires })
      if (!updated) throw new Error('session record not found') // never recreate a deleted record
    },
    async deleteData(id) {
      await db.sessions.delete(id)
    },
  },
  // cookieName: '__xid_session',             // 默认值
  // maxAge: 2592000,                         // 默认 30 天
  // secure: true,                            // 生产默认 true
})
```

`strategy` requirements:

- `createData`: generate a new ID of at least 128 bits from a CSPRNG; never reuse an ID or derive it
  from user data.
- `readData`: return `null` when the record is missing, expired or revoked; `expires` is the record
  TTL.
- `updateData`: update only a live record; throw when the record does not exist.
- `deleteData`: delete durably; a revoked ID must never be readable again.
- Records hold bearer and refresh tokens: keep them in access-controlled server-side storage, and
  never log them or return them to the browser.

### 2. getAuth - 读取认证态 (loader)

```ts
import { getAuth } from '@xid-kit/remix/server'
import { redirect, json } from '@remix-run/node'
import type { LoaderFunctionArgs } from '@remix-run/node'
import { sessionStorage } from '~/sessions.server'

export async function loader({ request }: LoaderFunctionArgs) {
  const auth = await getAuth(request, {
    jwtKey: JSON.parse(process.env.XID_JWKS_PUBLIC_KEY!), // public JWK 或 JWKS
    // Issuer whose /token endpoint handleCallback uses (default https://xid.dev/token).
    issuer: 'https://xid.dev',
    // handleCallback sends no resource, so the access token audience is the client ID.
    audience: process.env.XID_CLIENT_ID!,
    sessionStorage, // 可选:从 session cookie 读取 token
  })

  if (!auth.userId) return redirect('/login')
  return json({ userId: auth.userId, orgId: auth.orgId })
}
```

These options verify the OIDC access token that `handleCallback` stores. A JWT from a same-origin
Core `/v1/sessions/token` exchange has `aud` equal to the issuer, so configure
`sessionTokenExchange` in a separate `getAuth` call with `audience: 'https://xid.dev'`. One call
verifies one audience.

### 3. requireAuth - 未登录自动重定向 (loader)

```ts
import { requireAuth } from '@xid-kit/remix/server'
import { json } from '@remix-run/node'
import type { LoaderFunctionArgs } from '@remix-run/node'
import { sessionStorage } from '~/sessions.server'

export async function loader({ request }: LoaderFunctionArgs) {
  // 未认证时自动 throw 302 redirect 到 /login?return_to=<当前 URL>
  const auth = await requireAuth(
    request,
    {
      jwtKey: JSON.parse(process.env.XID_JWKS_PUBLIC_KEY!),
      issuer: 'https://xid.dev',
      audience: process.env.XID_CLIENT_ID!,
      sessionStorage,
    },
    { redirectPath: '/login' }, // 默认值
  )

  return json({ userId: auth.userId })
}
```

### 4. OAuth Callback Handler (routes/auth.callback.ts)

```ts
import { handleCallback } from '@xid-kit/remix/server'
import type { ActionFunctionArgs } from '@remix-run/node'
import { sessionStorage } from '~/sessions.server'

export async function action({ request }: ActionFunctionArgs) {
  const result = await handleCallback(request, {
    clientId: process.env.XID_CLIENT_ID!,
    redirectUri: process.env.XID_REDIRECT_URI!,
    sessionStorage,
    defaultReturnTo: '/dashboard',
    // 自托管实例使用其 issuer 根路径:
    // tokenEndpoint: 'https://identity.example.com/token',
  })

  if (!result.ok) {
    throw new Response(result.error, { status: 400 })
  }

  return result.response // 302 redirect + Set-Cookie
}
```

`tokenEndpoint` 默认是 `https://xid.dev/token`,与 Core discovery 公布的根 `/token` route
一致。自托管或自定义 instance issuer 必须显式传入该 issuer 的
`https://<issuer>/token`;Core 不提供 `/oauth/token` route。

### 5. 客户端 Provider (root.tsx)

```tsx
import { XidProvider } from '@xid-kit/remix' // re-export from @xid-kit/react
import { Outlet } from '@remix-run/react'

export default function App() {
  return (
    <XidProvider
      mode="oidc"
      issuer="https://auth.example.com"
      clientId="client_abc123"
      redirectUri="https://app.example.com/auth/callback"
    >
      <Outlet />
    </XidProvider>
  )
}
```

### 6. Server 端 Management API (action/loader)

```ts
import { xidClient } from '@xid-kit/remix'

const client = xidClient({ secretKey: process.env.XID_SECRET_KEY! })

export async function loader() {
  const result = await client.getUser('user_abc')
  if (!result.ok) throw new Response(result.error.message, { status: result.error.status })
  return json(result.value)
}
```

## Session 工具函数

```ts
import {
  getTokenFromSession,
  getRefreshTokenFromSession,
  setTokensInSession,
  clearTokensFromSession,
} from '@xid-kit/remix'

// 读取
const token = getTokenFromSession(session)
const refresh = getRefreshTokenFromSession(session)

// 写入(handleCallback 内部使用,一般不需要手调)
setTokensInSession(session, { accessToken: 'at.xxx', refreshToken: 'rt.xxx' })

// 清除(sign out)
clearTokensFromSession(session)
const setCookie = await sessionStorage.destroySession(session)
```

## 认证优先级

请求认证按以下顺序尝试:

1. `Authorization: Bearer <token>` header
2. 应用自己持有的短期 JWT cookie(仅当显式配置 `jwtCookieName`)
   - Deprecated, non-browser callers only: an ML-DSA-65 signature alone exceeds 4,096 bytes.
     Browsers use the session from `createXidSessionStorage`: tokens live in the app-supplied
     server-side `strategy`, the browser holds only a signed HttpOnly session-ID cookie, and nothing
     is written to Web Storage (`localStorage` or `sessionStorage`).
3. 同源 Core exchange(仅当配置 `sessionTokenExchange`)
4. `sessionStorage`(若传入)中的 `xid:access_token`

Every source is verified against the same `issuer` and `audience`. Do not combine
`sessionTokenExchange` (audience is the issuer) with `sessionStorage` tokens from `handleCallback`
(audience is the client ID) in one call.

## PKCE & 安全

- 公开客户端无 client secret;OAuth 使用 Authorization Code + PKCE S256。
- `handleCallback` 验证 `state` 参数防 CSRF(存入 session `xid:oauth_state`)。
- access_token lives in the application's server-side `strategy`; the HttpOnly cookie carries only
  the signed session ID, and nothing is stored in `localStorage`.
- A cookie ID without a live record is unauthenticated and yields a new session without an ID; a
  later commit always creates a new record and never writes a missing, expired or attacker-chosen
  ID.
- `handleCallback` rotates the session ID after a successful sign-in: the remaining state is copied
  to a new record, previous access and refresh tokens are not, and the pre-login record is deleted,
  preventing session fixation. If storage fails, the callback fails and issues no cookie.
- `commitSession` and `destroySession` accept only sessions returned by the same storage instance's
  `getSession`.
- Core `__Host-xid.rt.*` 是 opaque refresh credential,不得作为 JWT 本地验签。只有
  exact same-origin `/v1/sessions/token` 可以接收它;跨域应用必须使用 Bearer/JWT handoff。
- `requireAuth` 生成的 redirect URL 携带 `return_to` 参数,方便登录后回跳原页面。

## Peer Dependencies

| 包                | 版本要求   |
| ----------------- | ---------- |
| `@remix-run/node` | `>=2.0.0`  |
| `react`           | `>=18.0.0` |

## 开发

```bash
pnpm --filter @xid-kit/remix typecheck
pnpm --filter @xid-kit/remix test
```
