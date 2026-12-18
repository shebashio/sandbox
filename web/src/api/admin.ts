// The hosted admin API (docs/web-api.md, "Admin (hosted)"). Only people
// listed as admins in sbx-api's configuration get anything but 403.

import { request } from './client'
import type { ListTenantsResponse, QuotaRequest, Tenant, UsageResponse } from './types'

const BASE = '/api/v1/admin'

/** The day ranges the server accepts for usage. */
export const MIN_USAGE_DAYS = 1
export const MAX_USAGE_DAYS = 366

const tenantPath = (id: string, action: string) => `${BASE}/tenants/${encodeURIComponent(id)}/${action}`

/** `GET /api/v1/admin/tenants`: every tenant, its quota, what the meter saw last and its last 30 days' use. */
export function listTenants(opts: { signal?: AbortSignal } = {}): Promise<ListTenantsResponse> {
  return request<ListTenantsResponse>('GET', `${BASE}/tenants`, undefined, opts)
}

/** `PUT /api/v1/admin/tenants/{id}/quota` with the whole quota; returns the tenant. */
export function setQuota(id: string, quota: QuotaRequest): Promise<Tenant> {
  const body: QuotaRequest = {
    maxSandboxes: quota.maxSandboxes,
    maxRunning: quota.maxRunning,
    maxCpus: quota.maxCpus,
    maxMemoryMib: quota.maxMemoryMib,
  }
  return request<Tenant>('PUT', tenantPath(id, 'quota'), body)
}

/** `POST …/suspend`: refuses the tenant's calls and stops (saves) its running sandboxes. */
export function suspendTenant(id: string): Promise<Tenant> {
  return request<Tenant>('POST', tenantPath(id, 'suspend'))
}

/** `POST …/resume`: lets a suspended tenant back in. */
export function resumeTenant(id: string): Promise<Tenant> {
  return request<Tenant>('POST', tenantPath(id, 'resume'))
}

/** `GET /api/v1/admin/usage?days=N`: metered use per tenant over the last N days (1–366). */
export function getUsage(days: number, opts: { signal?: AbortSignal } = {}): Promise<UsageResponse> {
  if (!Number.isInteger(days) || days < MIN_USAGE_DAYS || days > MAX_USAGE_DAYS) {
    return Promise.reject(new RangeError(`days must be a whole number from ${MIN_USAGE_DAYS} to ${MAX_USAGE_DAYS}`))
  }
  return request<UsageResponse>('GET', `${BASE}/usage?days=${days}`, undefined, opts)
}
