// TypeScript shapes of the proto3 JSON messages the web API speaks
// (crates/sbx-proto/proto/sbx/v1/*.proto, mapped per docs/web-api.md).
//
// proto3 JSON leaves out every field at its default value, so every field
// here is optional; read them through the helpers in ./proto.ts. int64 and
// uint64 arrive as decimal strings; (u)int32 as numbers.

/** A 64-bit integer in proto3 JSON: a decimal string. */
export type Int64 = string

// ---- sandbox.proto ------------------------------------------------------

export type State =
  | 'STATE_UNSPECIFIED'
  | 'STATE_CREATED'
  | 'STATE_STARTING'
  | 'STATE_RUNNING'
  | 'STATE_STOPPING'
  | 'STATE_STOPPED'
  | 'STATE_ERROR'

export const ALL_STATES: readonly State[] = [
  'STATE_UNSPECIFIED',
  'STATE_CREATED',
  'STATE_STARTING',
  'STATE_RUNNING',
  'STATE_STOPPING',
  'STATE_STOPPED',
  'STATE_ERROR',
]

export interface Mount {
  hostPath?: string
  target?: string
  readOnly?: boolean
}

export interface PublishedPort {
  hostIp?: string
  hostPort?: number
  sandboxPort?: number
  protocol?: string
  /** "active", "inactive" or "failed". */
  state?: string
  boundPort?: number
  error?: string
}

export interface Sandbox {
  id?: string
  name?: string
  workspace?: string
  template?: string
  state?: State
  cpus?: number
  memoryMib?: Int64
  driver?: string
  createdAtUnix?: Int64
  error?: string
  mounts?: Mount[]
  gitClone?: boolean
  ports?: PublishedPort[]
  image?: string
  policy?: string
  monitor?: string
  idleStop?: string
  idleStopSecs?: Int64
  idleStopAtUnix?: Int64
  reused?: boolean
}

export interface CreateRequest {
  name?: string
  workspace?: string
  template?: string
  cpus?: number
  memoryMib?: Int64
  mounts?: Mount[]
  gitClone?: boolean
  publish?: string[]
  policy?: string
  idleStop?: string
}

export interface SandboxRef {
  /** Id, id prefix, or name. */
  sandbox: string
}

export interface StopRequest extends SandboxRef {
  force?: boolean
}

export interface RemoveRequest extends SandboxRef {
  force?: boolean
}

export interface PortsRequest extends SandboxRef {
  specs: string[]
}

export interface PortsResponse {
  ports?: PublishedPort[]
}

export interface ListRequest {
  search?: string
  state?: State
  policy?: string
  template?: string
}

export interface ListResponse {
  sandboxes?: Sandbox[]
}

export interface GuestStats {
  cpuBusyTicks?: Int64
  cpuTotalTicks?: Int64
  memTotalBytes?: Int64
  memAvailableBytes?: Int64
}

export interface SandboxStats {
  sandboxId?: string
  stats?: GuestStats
}

export interface SandboxStatsResponse {
  sandboxes?: SandboxStats[]
}

export interface SetIdleStopRequest extends SandboxRef {
  idleStop: string
}

export interface Checkpoint {
  id?: string
  label?: string
  createdAtUnix?: Int64
  sizeBytes?: Int64
  vmState?: boolean
  sandboxId?: string
  sandboxName?: string
}

export interface CreateCheckpointRequest extends SandboxRef {
  label?: string
}

export interface CheckpointRequest extends SandboxRef {
  checkpoint: string
}

export interface ListCheckpointsResponse {
  checkpoints?: Checkpoint[]
}

export interface Check {
  name?: string
  ok?: boolean
  detail?: string
}

export interface InfoResponse {
  version?: string
  driver?: string
  checks?: Check[]
}

export type SandboxLogSource =
  | 'SANDBOX_LOG_SOURCE_UNSPECIFIED'
  | 'SANDBOX_LOG_SOURCE_CONSOLE'
  | 'SANDBOX_LOG_SOURCE_DAEMON'

export interface SandboxLogEntry {
  timeUnixMs?: Int64
  source?: SandboxLogSource
  text?: string
  kind?: string
  level?: string
  fields?: Record<string, string>
}

/** One `snapshot` event of /api/v1/stream/stats. */
export interface StatsSnapshot {
  sandboxes?: Sandbox[]
  stats?: SandboxStatsResponse
}

// ---- guest.proto (ProcessEvent) ------------------------------------------

export interface ProcessExec {
  pid?: number
  ppid?: number
  uid?: number
  session?: string
  sessionPid?: number
  exe?: string
  argv?: string[]
  cwd?: string
  omittedArgs?: number
}

export interface ProcessExit {
  pid?: number
  execSeq?: Int64
  code?: number
  signal?: number
  durationMs?: Int64
}

export interface ActivityLost {
  count?: Int64
  reason?: string
}

/** `kind` is a oneof: exactly one of exec, exit, lost is set. */
export interface ProcessEvent {
  seq?: Int64
  bootId?: string
  unixNanos?: Int64
  exec?: ProcessExec
  exit?: ProcessExit
  lost?: ActivityLost
  sandbox?: string
}

// ---- policy.proto ---------------------------------------------------------

export type Decision = 'DECISION_UNSPECIFIED' | 'DECISION_ALLOW' | 'DECISION_DENY'

export interface PolicyRule {
  id?: string
  decision?: Decision
  resource?: string
  sandboxId?: string
  sandboxName?: string
  origin?: string
  policy?: string
}

export interface Policy {
  name?: string
  rules?: PolicyRule[]
  builtin?: boolean
  from?: string
  default?: string
}

export interface GetPolicyRequest {
  sandbox?: string
  policy?: string
}

export interface NamedPolicy {
  name?: string
  builtin?: boolean
  from?: string
  ruleCount?: number
  sandboxes?: string[]
  default?: boolean
}

export interface ListPoliciesResponse {
  policies?: NamedPolicy[]
}

export interface CreatePolicyRequest {
  name: string
  from: string
}

export interface DeletePolicyRequest {
  name: string
}

/** `target` is a oneof: set exactly one of sandbox or default. */
export type UsePolicyRequest = { name: string } & ({ sandbox: string } | { default: true })

export interface UsePolicyResponse {
  previous?: string
}

export interface AddRulesRequest {
  decision: Decision
  resources: string[]
  sandbox?: string
  policy?: string
}

export interface AddRulesResponse {
  rules?: PolicyRule[]
}

/** `by` is a oneof: set exactly one of id or resource. */
export type RemoveRulesRequest = ({ id: string } | { resource: string }) & {
  sandbox?: string
  policy?: string
}

export interface RemoveRulesResponse {
  removed?: PolicyRule[]
}

export interface CheckPolicyRequest {
  target: string
  sandbox?: string
}

export interface CheckPolicyResponse {
  allowed?: boolean
  rule?: PolicyRule
  reason?: string
  destination?: string
  port?: number
}

export interface LogEntry {
  sandboxId?: string
  sandboxName?: string
  allowed?: boolean
  host?: string
  port?: number
  sni?: string
  ruleId?: string
  rule?: string
  reason?: string
  count?: Int64
  firstSeenMs?: Int64
  lastSeenMs?: Int64
  bytesUp?: Int64
  bytesDown?: Int64
  durationMs?: Int64
  secrets?: string[]
}

export interface LogResponse {
  entries?: LogEntry[]
}

// ---- secret.proto -------------------------------------------------------

export interface SetSecretRequest {
  service: string
  sandbox?: string
  value: string
  force?: boolean
}

export interface SetSecretResponse {
  replaced?: boolean
}

export interface SetCustomSecretRequest {
  hosts: string[]
  env: string
  headers?: string[]
  sandbox?: string
  value: string
  force?: boolean
}

export interface SetCustomSecretResponse {
  replaced?: boolean
  name?: string
  placeholder?: string
  hosts?: string[]
  headers?: string[]
  blocked?: string[]
}

export interface StoredSecret {
  sandboxId?: string
  sandboxName?: string
  service?: string
  hosts?: string[]
  env?: string[]
  headers?: string[]
  custom?: boolean
  defaultHeaders?: boolean
  placeholder?: string
}

export interface ServiceInfo {
  name?: string
  hosts?: string[]
  env?: string[]
}

export interface ListSecretsResponse {
  secrets?: StoredSecret[]
  services?: ServiceInfo[]
}

export interface RemoveSecretRequest {
  service: string
  sandbox?: string
}

// ---- web API ------------------------------------------------------------

export type Mode = 'local' | 'hosted'

/** GET /api/v1/me */
export interface Me {
  standalone?: boolean
  mode?: Mode
  email?: string
  tenant?: string
  admin?: boolean
  /** Hosted: the tenant is suspended, and every call but this one is refused. */
  suspended?: boolean
  version?: string
}

/** Error body of a failed call or an `error` stream event. */
export interface ErrorBody {
  code?: string
  message?: string
}

/** Text control frames the terminal socket sends. */
export type TerminalServerMessage =
  | { type: 'started'; pid?: number }
  | { type: 'exit'; code?: number; signal?: number }
  | { type: 'error'; message?: string }

// ---- admin API (hosted) ----------------------------------------------------

export type TenantState = 'active' | 'suspended'

/** A tenant's limits; 0 (or absent) means none. */
export interface Quota {
  maxSandboxes?: number
  maxRunning?: number
  maxCpus?: number
  maxMemoryMib?: Int64
}

/** The body of `PUT /api/v1/admin/tenants/{id}/quota`: the whole quota, every field set. */
export interface QuotaRequest {
  maxSandboxes: number
  maxRunning: number
  maxCpus: number
  maxMemoryMib: Int64
}

/** What the meter saw last (every 15 s). */
export interface TenantNow {
  sandboxes?: number
  running?: number
  cpus?: number
  memoryMib?: Int64
  seenUnix?: Int64
}

/** Metered use, summed over a tenant's sandboxes. */
export interface TenantUsage {
  runningSeconds?: Int64
  cpuSeconds?: Int64
  mibSeconds?: Int64
}

export interface Tenant {
  id?: string
  email?: string
  state?: TenantState
  createdUnix?: Int64
  quota?: Quota
  /** Absent until the meter has run. */
  now?: TenantNow
  usage30d?: TenantUsage
}

/** GET /api/v1/admin/tenants */
export interface ListTenantsResponse {
  tenants?: Tenant[]
}

export interface TenantUsageRow extends TenantUsage {
  tenant?: string
  email?: string
}

/** GET /api/v1/admin/usage?days=N */
export interface UsageResponse {
  from?: Int64
  to?: Int64
  usage?: TenantUsageRow[]
}

// Empty replies.
export type RemoveResponse = Record<string, never>
export type DeletePolicyResponse = Record<string, never>
export type RemoveSecretResponse = Record<string, never>
