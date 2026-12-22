// 协议测试从 TenantContext 取 issuer,验证内核不依赖全局单例。

import type { TenantContext } from '@xid-kit/types'

export type TestTenant = {
  ctx: TenantContext
}

export async function buildTestTenant(
  options: { tenantId?: string; issuer?: string } = {},
): Promise<TestTenant> {
  const ctx: TenantContext = {
    tenantId: options.tenantId ?? 'tenant_test',
    issuer: options.issuer ?? 'https://test.xid.dev',
    rpId: 'test.xid.dev',
    policy: {},
  }
  return { ctx }
}
