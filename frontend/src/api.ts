import type {
  AllowlistEntry,
  BrowseResponse,
  FileResultRow,
  GuardStatus,
  HostAuditReport,
  RulesResponse,
  ScanIOCSummary,
  ScanRecord,
  StartScanPayload,
  SystemStatus,
} from './types'

async function req<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(init?.headers || {}) },
    ...init,
  })
  if (!res.ok) {
    let msg = `HTTP ${res.status}`
    try {
      const body = await res.json()
      if (body?.detail) msg = String(body.detail)
    } catch {
      // ignore
    }
    throw new Error(msg)
  }
  return (await res.json()) as T
}

export const api = {
  getSystemStatus: () => req<SystemStatus>('/api/system/status'),
  getRules: () => req<RulesResponse>('/api/rules'),
  browseFs: (path?: string) =>
    req<BrowseResponse>(`/api/fs/browse${path ? `?path=${encodeURIComponent(path)}` : ''}`),
  listScans: () => req<ScanRecord[]>('/api/scans?limit=50'),
  getScan: (scanId: string) => req<ScanRecord>(`/api/scans/${encodeURIComponent(scanId)}`),
  getScanIocs: (scanId: string) => req<ScanIOCSummary>(`/api/scans/${encodeURIComponent(scanId)}/iocs`),
  startScan: (payload: StartScanPayload) =>
    req<ScanRecord>('/api/scans', { method: 'POST', body: JSON.stringify(payload) }),
  pauseScan: (scanId: string) =>
    req<{ status: string }>(`/api/scans/${encodeURIComponent(scanId)}/pause`, { method: 'POST' }),
  resumeScan: (scanId: string) =>
    req<{ status: string }>(`/api/scans/${encodeURIComponent(scanId)}/resume`, { method: 'POST' }),
  cancelScan: (scanId: string) =>
    req<{ status: string }>(`/api/scans/${encodeURIComponent(scanId)}/cancel`, { method: 'POST' }),
  deleteScan: (scanId: string) =>
    req<{ deleted: boolean }>(`/api/scans/${encodeURIComponent(scanId)}`, { method: 'DELETE' }),
  listScanFiles: (
    scanId: string,
    params: {
      min_score?: number
      risk_levels?: string
      category?: string
      search?: string
      limit?: number
      offset?: number
    },
  ) => {
    const qs = new URLSearchParams()
    if (params.min_score !== undefined) qs.set('min_score', String(params.min_score))
    if (params.risk_levels) qs.set('risk_levels', params.risk_levels)
    if (params.category) qs.set('category', params.category)
    if (params.search) qs.set('search', params.search)
    if (params.limit !== undefined) qs.set('limit', String(params.limit))
    if (params.offset !== undefined) qs.set('offset', String(params.offset))
    return req<{ items: FileResultRow[]; total: number; limit: number; offset: number }>(
      `/api/scans/${encodeURIComponent(scanId)}/files?${qs.toString()}`,
    )
  },
  getFileDetail: (fileId: number) => req<FileResultRow>(`/api/files/${fileId}`),
  runDefenderCheck: (fileId: number) =>
    req<Record<string, unknown>>(`/api/files/${fileId}/defender`, { method: 'POST' }),
  runDeepAnalyze: (fileId: number) =>
    req<Record<string, unknown>>(`/api/files/${fileId}/deep-analyze`, { method: 'POST' }),
  runEmulate: (fileId: number) =>
    req<Record<string, unknown>>(`/api/files/${fileId}/emulate`, { method: 'POST' }),
  runDeepLab: (payload: {
    file_path: string
    run_emulation: boolean
    run_disasm_capa: boolean
    run_defender: boolean
  }) => req<FileResultRow>('/api/lab/analyze', { method: 'POST', body: JSON.stringify(payload) }),
  uploadDeepLab: async (
    file: File,
    opts: { run_emulation: boolean; run_disasm_capa: boolean; run_defender: boolean },
  ) => {
    const qs = new URLSearchParams({
      filename: file.name || 'uploaded_sample.bin',
      run_emulation: String(opts.run_emulation),
      run_disasm_capa: String(opts.run_disasm_capa),
      run_defender: String(opts.run_defender),
    })
    const res = await fetch(`/api/lab/upload?${qs.toString()}`, {
      method: 'POST',
      body: file,
    })
    if (!res.ok) {
      const body = await res.json().catch(() => ({}))
      throw new Error(body?.detail || `HTTP ${res.status}`)
    }
    return (await res.json()) as FileResultRow
  },
  runThreatIntel: (fileId: number, provider: 'malwarebazaar' | 'virustotal', vtKey?: string) =>
    req<Record<string, unknown>>(`/api/files/${fileId}/threat-intel`, {
      method: 'POST',
      body: JSON.stringify({ provider, virustotal_api_key: vtKey || null }),
    }),
  // Rules manager
  validateRule: (source: string) =>
    req<{ valid: boolean; rule_count: number; error: string | null }>('/api/rules/validate', {
      method: 'POST',
      body: JSON.stringify({ source }),
    }),
  saveCustomRule: (filename: string, source: string) =>
    req<Record<string, unknown>>('/api/rules/custom', {
      method: 'POST',
      body: JSON.stringify({ filename, source }),
    }),
  deleteCommunityRule: (relPath: string) =>
    req<{ deleted: boolean }>(`/api/rules/community/${encodeURIComponent(relPath)}`, {
      method: 'DELETE',
    }),
  importRulesZip: async (packName: string, file: File) => {
    const res = await fetch(`/api/rules/import-zip?pack_name=${encodeURIComponent(packName)}`, {
      method: 'POST',
      body: file,
    })
    if (!res.ok) {
      const body = await res.json().catch(() => ({}))
      throw new Error(body?.detail || `HTTP ${res.status}`)
    }
    return (await res.json()) as Record<string, unknown>
  },
  syncYaraForge: () => req<Record<string, unknown>>('/api/rules/sync/yara-forge', { method: 'POST' }),
  syncCapaRules: () => req<Record<string, unknown>>('/api/rules/sync/capa', { method: 'POST' }),
  // Optional GPLv2 Unicorn subprocess plugin
  getUnicornPluginStatus: () => req<Record<string, unknown>>('/api/plugins/unicorn'),
  installUnicornPlugin: () => req<Record<string, unknown>>('/api/plugins/unicorn/install', { method: 'POST' }),
  importUnicornPluginZip: async (file: File) => {
    const res = await fetch('/api/plugins/unicorn/import-zip?verify_sha256=true', {
      method: 'POST',
      body: file,
    })
    if (!res.ok) {
      const body = await res.json().catch(() => ({}))
      throw new Error(body?.detail || `HTTP ${res.status}`)
    }
    return (await res.json()) as Record<string, unknown>
  },
  uninstallUnicornPlugin: () => req<Record<string, unknown>>('/api/plugins/unicorn', { method: 'DELETE' }),
  // Native MCP Server (AI Agent Integration)
  getMcpConfig: () => req<Record<string, unknown>>('/api/mcp/config'),
  // Live Guard & Host Audit
  getGuardStatus: () => req<GuardStatus>('/api/guard/status'),
  startGuard: (dirs: string[], enable_defender: boolean) =>
    req<GuardStatus>('/api/guard/start', {
      method: 'POST',
      body: JSON.stringify({ dirs, enable_defender }),
    }),
  stopGuard: () => req<GuardStatus>('/api/guard/stop', { method: 'POST' }),
  clearGuardEvents: () => req<GuardStatus>('/api/guard/clear', { method: 'POST' }),
  runHostAudit: () => req<HostAuditReport>('/api/guard/host-audit', { method: 'POST' }),
  // Allowlist
  listAllowlist: () => req<AllowlistEntry[]>('/api/allowlist'),
  addAllowlist: (entry_type: 'sha256' | 'path_prefix', value: string, reason: string) =>
    req<AllowlistEntry>('/api/allowlist', {
      method: 'POST',
      body: JSON.stringify({ entry_type, value, reason }),
    }),
  deleteAllowlist: (id: number) =>
    req<{ deleted: boolean }>(`/api/allowlist/${id}`, { method: 'DELETE' }),
}

export function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let idx = 0
  let val = bytes
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024
    idx++
  }
  return `${val >= 100 || idx === 0 ? val.toFixed(0) : val.toFixed(2)} ${units[idx]}`
}
