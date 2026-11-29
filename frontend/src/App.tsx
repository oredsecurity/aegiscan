import React, { useCallback, useEffect, useState } from 'react'
import {
  Activity,
  Bot,
  CheckCircle2,
  Download,
  ExternalLink,
  FileCode,
  FileSearch,
  FlaskConical,
  Info,
  Lock,
  Pause,
  Play,
  Plus,
  Radio,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Square,
  Trash2,
} from 'lucide-react'
import { api, formatBytes } from './api'
import { AboutOredView } from './components/AboutOredView'
import { AllowlistView } from './components/AllowlistView'
import { DeepLabView } from './components/DeepLabView'
import { FileInspectorDrawer } from './components/FileInspectorDrawer'
import { IntegrationsView } from './components/IntegrationsView'
import { LiveGuardView } from './components/LiveGuardView'
import { NewScanModal } from './components/NewScanModal'
import { RulesAndTrustView } from './components/RulesAndTrustView'
import type { FileResultRow, LiveProgress, MLReport, RiskLevel, ScanIOCSummary, ScanRecord, SystemStatus } from './types'

type NavTab = 'console' | 'guard' | 'lab' | 'integrations' | 'rules' | 'allowlist' | 'about'

const SEV_PILL: Record<RiskLevel, string> = {
  critical: 'bg-red-500/20 text-red-300 border-red-500/40',
  high: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
  medium: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
  low: 'bg-sky-500/20 text-sky-300 border-sky-500/40',
  info: 'bg-slate-700/60 text-slate-300 border-slate-600/50',
  clean: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
}

export default function App() {
  const [tab, setTab] = useState<NavTab>('console')
  const [status, setStatus] = useState<SystemStatus | null>(null)
  const [scans, setScans] = useState<ScanRecord[]>([])
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null)
  const [live, setLive] = useState<LiveProgress | null>(null)
  const [modalOpen, setModalOpen] = useState(false)
  const [labInitialPath, setLabInitialPath] = useState('')

  // Findings table state
  const [files, setFiles] = useState<FileResultRow[]>([])
  const [totalFiles, setTotalFiles] = useState(0)
  const [search, setSearch] = useState('')
  const [levelFilter, setLevelFilter] = useState<string>('critical,high,medium,low')
  const [categoryFilter, setCategoryFilter] = useState<string>('')
  const [offset, setOffset] = useState(0)
  const [inspectFileId, setInspectFileId] = useState<number | null>(null)
  const [iocSummary, setIocSummary] = useState<ScanIOCSummary | null>(null)
  const [showIocDrawer, setShowIocDrawer] = useState(false)

  const refreshSystemAndScans = useCallback(async () => {
    try {
      const [sys, list] = await Promise.all([api.getSystemStatus(), api.listScans()])
      setStatus(sys)
      setScans(list)
      setSelectedScanId((prev) => prev || (list[0]?.scan_id ?? null))
    } catch {
      // ignore initial boot transient
    }
  }, [])

  useEffect(() => {
    refreshSystemAndScans()
    const heartbeat = setInterval(() => {
      api.getSystemStatus().then(setStatus).catch(() => {})
    }, 8000)
    return () => clearInterval(heartbeat)
  }, [refreshSystemAndScans])

  const selectedScan = scans.find((s) => s.scan_id === selectedScanId) || null

  const refreshFiles = useCallback(async () => {
    if (!selectedScanId) {
      setFiles([])
      setTotalFiles(0)
      return
    }
    try {
      const res = await api.listScanFiles(selectedScanId, {
        min_score: levelFilter === '' ? 0 : 1,
        risk_levels: levelFilter || undefined,
        category: categoryFilter || undefined,
        search: search.trim() || undefined,
        limit: 75,
        offset,
      })
      setFiles(res.items)
      setTotalFiles(res.total)
    } catch {
      // ignore
    }
  }, [selectedScanId, levelFilter, categoryFilter, search, offset])

  useEffect(() => {
    refreshFiles()
  }, [refreshFiles])

  useEffect(() => {
    if (!selectedScanId) {
      setIocSummary(null)
      setShowIocDrawer(false)
      return
    }
    api.getScanIocs(selectedScanId).then(setIocSummary).catch(() => setIocSummary(null))
  }, [selectedScanId, selectedScan?.status, selectedScan?.files_scanned])

  // Subscribe to SSE stream when selected scan is running/paused
  useEffect(() => {
    if (!selectedScanId || !selectedScan) {
      setLive(null)
      return
    }
    if (selectedScan.status !== 'running' && selectedScan.status !== 'paused') {
      setLive(null)
      return
    }

    const es = new EventSource(`/api/scans/${encodeURIComponent(selectedScanId)}/stream`)
    es.onmessage = (ev) => {
      try {
        const data = JSON.parse(ev.data) as LiveProgress
        setLive(data)
        if (data.status === 'completed' || data.status === 'cancelled' || data.status === 'failed') {
          es.close()
          refreshSystemAndScans()
          refreshFiles()
        }
      } catch {
        // ignore
      }
    }
    es.onerror = () => {
      es.close()
    }
    const pollFiles = setInterval(() => refreshFiles(), 2500)
    return () => {
      es.close()
      clearInterval(pollFiles)
    }
  }, [selectedScanId, selectedScan?.status, refreshSystemAndScans, refreshFiles])

  const activeStats = live && live.scan_id === selectedScanId ? live : selectedScan
  const isRunning = selectedScan?.status === 'running' || live?.status === 'running'
  const isPaused = selectedScan?.status === 'paused' || live?.status === 'paused'

  const handleDeleteScan = async (scanId: string, e: React.MouseEvent) => {
    e.stopPropagation()
    await api.deleteScan(scanId)
    if (selectedScanId === scanId) setSelectedScanId(null)
    refreshSystemAndScans()
  }

  const openInDeepLab = (filePath: string) => {
    setLabInitialPath(filePath)
    setTab('lab')
  }

  const navItems: Array<{ id: NavTab; label: string; icon: React.ElementType; badge?: string; liveDot?: boolean }> = [
    { id: 'console', label: 'Triage Console', icon: ShieldCheck, badge: scans.length ? String(scans.length) : undefined },
    { id: 'guard', label: 'Live Guard', icon: Radio, liveDot: Boolean(status?.guard_running) },
    { id: 'lab', label: 'Deep Lab', icon: FlaskConical },
    { id: 'integrations', label: 'AI & Plugins', icon: Bot, badge: 'MCP' },
    {
      id: 'rules',
      label: 'Rules & Intel',
      icon: FileCode,
      badge: status?.rule_count ? String(status.rule_count) : undefined,
    },
    {
      id: 'allowlist',
      label: 'Allowlist',
      icon: CheckCircle2,
      badge: status?.allowlist_count ? String(status.allowlist_count) : undefined,
    },
    { id: 'about', label: 'About ORED', icon: Info },
  ]

  return (
    <div className="min-h-screen flex bg-[#060911] text-slate-100">
      {/* Persistent Desktop Left Navigation Rail */}
      <aside className="w-60 shrink-0 border-r border-slate-800/80 bg-[#090e1a] flex flex-col sticky top-0 h-screen">
        {/* Brand Header */}
        <div className="px-5 pt-5 pb-4 border-b border-slate-800/70">
          <div className="flex items-center gap-3">
            <img
              src="/aegiscan-icon.png"
              alt="AegiScan"
              className="w-10 h-10 rounded-xl shadow-lg shadow-[#00E5FF]/20 border border-[#00E5FF]/25 object-cover shrink-0"
            />
            <div className="min-w-0">
              <div className="text-base font-bold tracking-tight text-white leading-tight flex items-center gap-1.5">
                AegiScan
                <span className="text-[9px] font-mono px-1.5 py-0.5 rounded bg-slate-800 text-[#00E5FF]">
                  v{status?.version || '2.0'}
                </span>
              </div>
              <div className="text-[11px] font-semibold ored-gradient-text leading-tight mt-0.5">
                by ORED Security
              </div>
            </div>
          </div>

          <button
            onClick={() => setModalOpen(true)}
            className="mt-4 w-full flex items-center justify-center gap-2 rounded-xl ored-gradient-bg px-3.5 py-2.5 text-xs font-bold text-[#060911] shadow-lg shadow-[#00E5FF]/15 hover:opacity-95 transition"
          >
            <Plus className="w-4 h-4 stroke-[2.5]" /> New Folder Scan
          </button>
        </div>

        {/* Navigation Links */}
        <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
          {navItems.map((item) => {
            const Icon = item.icon
            const active = tab === item.id
            return (
              <button
                key={item.id}
                onClick={() => setTab(item.id)}
                className={`w-full flex items-center justify-between gap-2.5 rounded-xl px-3 py-2.5 text-xs font-medium transition ${
                  active
                    ? 'bg-gradient-to-r from-[#00E5FF]/15 to-[#2DD48F]/10 text-white border border-[#00E5FF]/30 shadow-sm'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/50 border border-transparent'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon className={`w-4 h-4 ${active ? 'text-[#00E5FF]' : 'text-slate-400'}`} />
                  {item.label}
                </span>
                <span className="flex items-center gap-1.5">
                  {item.liveDot && (
                    <span className="w-2 h-2 rounded-full bg-[#2DD48F] shadow-[0_0_8px_#2DD48F] animate-pulse" />
                  )}
                  {item.badge && (
                    <span className="px-1.5 py-0.5 rounded-md bg-slate-800/90 font-mono text-[10px] text-slate-300 tabular-nums">
                      {item.badge}
                    </span>
                  )}
                </span>
              </button>
            )
          })}
        </nav>

        {/* Engine Trust & Brand Footer */}
        <div className="p-4 border-t border-slate-800/70 space-y-3 bg-[#070b14]/60">
          <div className="space-y-1.5 text-[10px]">
            <div className="flex items-center justify-between text-slate-400">
              <span className="flex items-center gap-1.5">
                <Lock className="w-3 h-3 text-[#2DD48F]" /> Read-Only &bull; Offline
              </span>
              <span className="font-mono text-[#2DD48F]">LOCAL</span>
            </div>
            <div className="flex flex-wrap gap-1 pt-0.5">
              {['YARA-X', status?.unicorn_available ? 'Unicorn' : '', 'PE Scorer', 'capa', status?.defender_available ? 'Defender' : ''].filter(Boolean).map((tag) => (
                <span
                  key={tag}
                  className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 font-mono text-[9px] text-slate-400"
                >
                  {tag}
                </span>
              ))}
            </div>
          </div>

          <a
            href={status?.website || 'https://oredsecurity.com'}
            target="_blank"
            rel="noopener noreferrer"
            className="flex items-center justify-between rounded-lg border border-slate-800/90 bg-slate-900/50 px-2.5 py-1.5 text-[11px] text-slate-400 hover:text-[#00E5FF] hover:border-[#00E5FF]/40 transition"
          >
            <span className="font-mono">oredsecurity.com</span>
            <ExternalLink className="w-3 h-3" />
          </a>
        </div>
      </aside>

      {/* Main Content Stage */}
      <div className="flex-1 min-w-0 flex flex-col ored-ambient-canvas">
        {/* Sleek Top Context Strip */}
        <header className="sticky top-0 z-20 h-14 px-6 border-b border-slate-800/70 bg-[#060911]/85 backdrop-blur-md flex items-center justify-between gap-4">
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <span className="font-semibold text-white">
              {tab === 'console'
                ? 'Triage Console'
                : tab === 'guard'
                ? 'Live Guard & Host Audit'
                : tab === 'lab'
                ? 'Deep Lab Workbench'
                : tab === 'integrations'
                ? 'AI Agent (MCP) & Optional Plugins'
                : tab === 'rules'
                ? 'YARA-X & Mandiant capa Rulesets'
                : tab === 'allowlist'
                ? 'Trusted Allowlist'
                : 'About ORED Security'}
            </span>
            <span className="text-slate-700">/</span>
            <span className="font-mono text-[11px] text-slate-500">
              {status?.rule_count?.toLocaleString() ?? 0} YARA-X rules &bull; {status?.capa_rules_count?.toLocaleString() ?? 0} capa rules
            </span>
          </div>

          <div className="flex items-center gap-2.5 text-[11px]">
            {status?.guard_running && (
              <button
                onClick={() => setTab('guard')}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full border border-[#2DD48F]/35 bg-[#2DD48F]/10 text-[#2DD48F] font-medium"
              >
                <span className="w-1.5 h-1.5 rounded-full bg-[#2DD48F] animate-pulse" />
                Live Guard Active
              </button>
            )}
            {status?.defender_available && (
              <span className="hidden sm:inline-flex items-center gap-1 px-2.5 py-1 rounded-full border border-slate-800 bg-slate-900/70 text-slate-300">
                <Shield className="w-3 h-3 text-[#00E5FF]" /> Defender Read-Only Bridge
              </span>
            )}
          </div>
        </header>

        <main className="flex-1 p-6 max-w-[1520px] w-full mx-auto">
          {tab === 'about' && <AboutOredView status={status} />}
          {tab === 'guard' && (
            <LiveGuardView
              defenderAvailable={Boolean(status?.defender_available)}
              onInspectPath={openInDeepLab}
            />
          )}
          {tab === 'lab' && (
            <DeepLabView
              initialPath={labInitialPath}
              defenderAvailable={Boolean(status?.defender_available)}
            />
          )}
          {tab === 'integrations' && (
            <IntegrationsView status={status} onStatusChanged={refreshSystemAndScans} />
          )}
          {tab === 'rules' && <RulesAndTrustView status={status} />}
          {tab === 'allowlist' && <AllowlistView />}

          {tab === 'console' && (
            <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
              {/* Scan History Panel */}
              <div className="xl:col-span-3 space-y-3">
                <div className="flex items-center justify-between">
                  <h2 className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Scan History ({scans.length})
                  </h2>
                  <button
                    onClick={refreshSystemAndScans}
                    className="p-1 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800"
                    title="Refresh"
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                  </button>
                </div>

                <div className="space-y-2 max-h-[calc(100vh-140px)] overflow-y-auto pr-1">
                  {scans.map((s) => {
                    const active = s.scan_id === selectedScanId
                    const flaggedCount = s.critical_count + s.high_count + s.medium_count
                    return (
                      <div
                        key={s.scan_id}
                        onClick={() => {
                          setSelectedScanId(s.scan_id)
                          setOffset(0)
                        }}
                        className={`group rounded-xl p-3.5 cursor-pointer transition border ${
                          active
                            ? 'border-[#00E5FF]/60 bg-[#00E5FF]/[0.06] shadow-md shadow-[#00E5FF]/5'
                            : 'surface-card hover:border-slate-700'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span
                            className={`text-[10px] font-bold uppercase px-2 py-0.5 rounded-md ${
                              s.status === 'running'
                                ? 'bg-[#00E5FF]/20 text-[#00E5FF]'
                                : s.status === 'completed'
                                ? 'bg-[#2DD48F]/15 text-[#2DD48F]'
                                : s.status === 'paused'
                                ? 'bg-amber-500/20 text-amber-300'
                                : 'bg-slate-800 text-slate-400'
                            }`}
                          >
                            {s.status}
                          </span>
                          <button
                            onClick={(e) => handleDeleteScan(s.scan_id, e)}
                            className="opacity-0 group-hover:opacity-100 p-1 rounded text-slate-500 hover:text-red-400"
                            title="Delete scan"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                        <div className="mt-2 text-xs font-mono text-slate-100 truncate" title={s.target_path}>
                          {s.target_path}
                        </div>
                        <div className="mt-2 flex items-center justify-between text-[11px] text-slate-400 tabular-nums">
                          <span>
                            {s.files_scanned.toLocaleString()} files &bull; {formatBytes(s.bytes_scanned)}
                          </span>
                          {flaggedCount > 0 ? (
                            <span className="font-semibold text-amber-300">{flaggedCount} review</span>
                          ) : (
                            <span className="text-[#2DD48F]">Clean</span>
                          )}
                        </div>
                      </div>
                    )
                  })}

                  {scans.length === 0 && (
                    <div className="rounded-2xl border border-dashed border-slate-800 p-6 text-center space-y-3">
                      <FileSearch className="w-8 h-8 text-slate-600 mx-auto" />
                      <p className="text-xs text-slate-400">
                        No scans yet. Start a read-only scan across any folder or large archive.
                      </p>
                      <button
                        onClick={() => setModalOpen(true)}
                        className="rounded-lg bg-[#00E5FF]/15 border border-[#00E5FF]/40 px-3 py-1.5 text-xs font-semibold text-[#00E5FF]"
                      >
                        Launch First Scan
                      </button>
                    </div>
                  )}
                </div>
              </div>

              {/* Primary Scan Workspace */}
              <div className="xl:col-span-9 space-y-5">
                {!selectedScan ? (
                  <div className="rounded-3xl surface-card p-12 text-center space-y-5">
                    <img
                      src="/aegiscan-icon.png"
                      alt="AegiScan"
                      className="w-20 h-20 rounded-2xl mx-auto shadow-2xl shadow-[#00E5FF]/20 border border-[#00E5FF]/30 object-cover"
                    />
                    <div className="space-y-2">
                      <h1 className="text-2xl font-bold text-white">
                        AegiScan <span className="font-normal text-slate-400">by</span>{' '}
                        <span className="ored-gradient-text">ORED Security</span>
                      </h1>
                      <p className="text-sm text-slate-400 max-w-xl mx-auto leading-relaxed">
                        Multi-engine static malware triage, logistic PE anomaly scoring,
                        Mandiant <code className="text-[#00E5FF]">capa</code>, optional Unicorn CPU emulation,
                        and read-only folder monitoring — built to audit large directory trees locally.
                      </p>
                    </div>
                    <div className="flex flex-wrap justify-center gap-3">
                      <button
                        onClick={() => setModalOpen(true)}
                        className="inline-flex items-center gap-2 rounded-xl ored-gradient-bg px-5 py-2.5 text-xs font-bold text-[#060911] shadow-lg shadow-[#00E5FF]/20"
                      >
                        <Plus className="w-4 h-4" /> Start Folder Scan
                      </button>
                      <button
                        onClick={() => setTab('lab')}
                        className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-slate-900 px-5 py-2.5 text-xs font-semibold text-slate-200 hover:border-[#00E5FF]/50"
                      >
                        <FlaskConical className="w-4 h-4 text-[#00E5FF]" /> Open Deep Lab
                      </button>
                    </div>
                  </div>
                ) : (
                  <>
                    {/* Scan Telemetry Header */}
                    <div className="rounded-2xl surface-card p-5 space-y-4">
                      <div className="flex flex-wrap items-start justify-between gap-4">
                        <div className="min-w-0">
                          <div className="flex items-center gap-2 text-[11px] text-slate-400 font-mono">
                            <span className="text-[#00E5FF]">#{selectedScan.scan_id}</span>
                            <span>&bull;</span>
                            <span className="uppercase">{selectedScan.profile.replace('_', ' ')}</span>
                            <span>&bull;</span>
                            <span>Ruleset {selectedScan.ruleset_sha256.slice(0, 12)}</span>
                          </div>
                          <h1
                            className="mt-1 text-base font-mono font-semibold text-white break-all"
                            title={selectedScan.target_path}
                          >
                            {selectedScan.target_path}
                          </h1>
                        </div>

                        <div className="flex flex-wrap items-center gap-2">
                          {isRunning && (
                            <button
                              onClick={() => api.pauseScan(selectedScan.scan_id).then(refreshSystemAndScans)}
                              className="flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-950/40 px-3 py-1.5 text-xs font-medium text-amber-200"
                            >
                              <Pause className="w-3.5 h-3.5" /> Pause
                            </button>
                          )}
                          {isPaused && (
                            <button
                              onClick={() => api.resumeScan(selectedScan.scan_id).then(refreshSystemAndScans)}
                              className="flex items-center gap-1.5 rounded-lg border border-[#2DD48F]/40 bg-[#2DD48F]/15 px-3 py-1.5 text-xs font-medium text-[#2DD48F]"
                            >
                              <Play className="w-3.5 h-3.5" /> Resume
                            </button>
                          )}
                          {(isRunning || isPaused) && (
                            <button
                              onClick={() => api.cancelScan(selectedScan.scan_id).then(refreshSystemAndScans)}
                              className="flex items-center gap-1.5 rounded-lg border border-red-500/40 bg-red-950/40 px-3 py-1.5 text-xs font-medium text-red-200"
                            >
                              <Square className="w-3.5 h-3.5" /> Stop
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => setShowIocDrawer((v) => !v)}
                            className={`flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-[11px] font-medium transition ${
                              showIocDrawer
                                ? 'border-[#00E5FF] bg-[#00E5FF]/15 text-[#00E5FF]'
                                : 'border-slate-700/90 bg-slate-900/90 text-slate-200 hover:border-[#00E5FF]/60 hover:text-white'
                            }`}
                          >
                            IOCs ({iocSummary?.total_unique ?? 0})
                          </button>
                          {(['sarif', 'html', 'json', 'csv'] as const).map((fmt) => (
                            <a
                              key={fmt}
                              href={`/api/scans/${encodeURIComponent(selectedScan.scan_id)}/export/${fmt}`}
                              className="flex items-center gap-1 rounded-lg border border-slate-700/90 bg-slate-900/90 px-2.5 py-1.5 text-[11px] font-medium text-slate-200 hover:border-[#00E5FF]/60 hover:text-white uppercase"
                            >
                              <Download className="w-3 h-3 text-[#00E5FF]" /> {fmt}
                            </a>
                          ))}
                        </div>
                      </div>

                      {(isRunning || isPaused) && live && (
                        <div className="space-y-2 pt-3 border-t border-slate-800/80">
                          <div className="flex flex-wrap items-center justify-between text-xs">
                            <span className="flex items-center gap-2 text-[#00E5FF] font-semibold">
                              <Activity className="w-3.5 h-3.5 animate-pulse" />
                              {live.phase.toUpperCase()} &bull; {live.progress_percent.toFixed(1)}%
                            </span>
                            <span className="font-mono text-slate-300 tabular-nums">
                              {live.files_per_sec.toFixed(1)} files/s &bull; {live.mb_per_sec.toFixed(1)} MB/s
                              {live.eta_seconds ? ` • ETA ${Math.ceil(live.eta_seconds)}s` : ''}
                            </span>
                          </div>
                          <div className="h-2 w-full rounded-full bg-slate-900 overflow-hidden">
                            <div
                              className="h-full ored-gradient-bg transition-all duration-300"
                              style={{ width: `${Math.max(2, live.progress_percent)}%` }}
                            />
                          </div>
                          {live.current_file && (
                            <div className="text-[11px] font-mono text-slate-500 truncate">
                              Inspecting: {live.current_file}
                            </div>
                          )}
                        </div>
                      )}

                      {/* Severity KPI Cards */}
                      {activeStats && (
                        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5">
                          <button
                            onClick={() => {
                              setLevelFilter('critical')
                              setOffset(0)
                            }}
                            className="rounded-xl border border-red-500/25 bg-red-950/20 p-3 text-left hover:border-red-500/60 transition"
                          >
                            <div className="text-[10px] uppercase tracking-wider text-red-300">Critical</div>
                            <div className="text-2xl font-bold font-mono tabular-nums text-red-400 mt-0.5">
                              {activeStats.critical_count.toLocaleString()}
                            </div>
                          </button>
                          <button
                            onClick={() => {
                              setLevelFilter('high')
                              setOffset(0)
                            }}
                            className="rounded-xl border border-orange-500/25 bg-orange-950/20 p-3 text-left hover:border-orange-500/60 transition"
                          >
                            <div className="text-[10px] uppercase tracking-wider text-orange-300">High</div>
                            <div className="text-2xl font-bold font-mono tabular-nums text-orange-400 mt-0.5">
                              {activeStats.high_count.toLocaleString()}
                            </div>
                          </button>
                          <button
                            onClick={() => {
                              setLevelFilter('medium')
                              setOffset(0)
                            }}
                            className="rounded-xl border border-amber-500/25 bg-amber-950/20 p-3 text-left hover:border-amber-500/60 transition"
                          >
                            <div className="text-[10px] uppercase tracking-wider text-amber-300">Medium</div>
                            <div className="text-2xl font-bold font-mono tabular-nums text-amber-400 mt-0.5">
                              {activeStats.medium_count.toLocaleString()}
                            </div>
                          </button>
                          <button
                            onClick={() => {
                              setLevelFilter('low,info')
                              setOffset(0)
                            }}
                            className="rounded-xl border border-sky-500/25 bg-sky-950/20 p-3 text-left hover:border-sky-500/60 transition"
                          >
                            <div className="text-[10px] uppercase tracking-wider text-sky-300">Low / Info</div>
                            <div className="text-2xl font-bold font-mono tabular-nums text-sky-400 mt-0.5">
                              {(activeStats.low_count + activeStats.info_count).toLocaleString()}
                            </div>
                          </button>
                          <button
                            onClick={() => {
                              setLevelFilter('')
                              setOffset(0)
                            }}
                            className="rounded-xl border border-[#2DD48F]/25 bg-[#2DD48F]/[0.07] p-3 text-left hover:border-[#2DD48F]/60 transition"
                          >
                            <div className="text-[10px] uppercase tracking-wider text-[#2DD48F]">Clean</div>
                            <div className="text-2xl font-bold font-mono tabular-nums text-[#2DD48F] mt-0.5">
                              {activeStats.clean_count.toLocaleString()}
                            </div>
                          </button>
                          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
                            <div className="text-[10px] uppercase tracking-wider text-slate-400">
                              Data Audited
                            </div>
                            <div className="text-xl font-bold font-mono tabular-nums text-white mt-1">
                              {formatBytes(activeStats.bytes_scanned)}
                            </div>
                            <div className="text-[10px] text-slate-500 tabular-nums">
                              {activeStats.files_scanned.toLocaleString()} files ({activeStats.files_cached} cached)
                            </div>
                          </div>
                        </div>
                      )}
                    </div>

                    {/* Collapsible Clean-Scan Observed Domains & IOCs Inventory */}
                    {showIocDrawer && iocSummary && (
                      <div className="rounded-2xl surface-card p-5 space-y-3">
                        <div className="flex items-center justify-between">
                          <h3 className="text-xs font-semibold uppercase tracking-wider text-white">
                            Observed Domains &amp; IOCs Inventory ({iocSummary.total_unique} unique, auto-defanged)
                          </h3>
                          <button
                            type="button"
                            onClick={() => setShowIocDrawer(false)}
                            className="text-xs text-slate-400 hover:text-white"
                          >
                            Close
                          </button>
                        </div>
                        {iocSummary.total_unique === 0 ? (
                          <p className="text-xs text-slate-400">
                            No external URLs, public IPs, or IOCs observed across scanned files.
                          </p>
                        ) : (
                          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                            {(
                              [
                                ['code_and_binaries', 'Code, Scripts & Binaries'],
                                ['manifests_and_lockfiles', 'Manifests & Lockfiles'],
                                ['documentation', 'Documentation'],
                                ['other', 'Other'],
                              ] as const
                            ).map(([key, title]) => {
                              const items = iocSummary.buckets[key] || []
                              if (items.length === 0) return null
                              return (
                                <div
                                  key={key}
                                  className="rounded-xl border border-slate-800 bg-[#070b14] p-3.5 space-y-2"
                                >
                                  <div className="flex items-center justify-between text-[11px]">
                                    <span className="font-semibold text-[#00E5FF]">{title}</span>
                                    <span className="font-mono text-slate-400">{items.length} unique</span>
                                  </div>
                                  <div className="max-h-44 overflow-y-auto divide-y divide-slate-800/70">
                                    {items.slice(0, 30).map((it, idx) => (
                                      <div key={idx} className="py-1.5 flex items-center justify-between gap-2 text-[11px]">
                                        <code className="font-mono text-amber-200 truncate" title={it.value_defanged}>
                                          {it.value_defanged}
                                        </code>
                                        <span className="text-slate-500 font-mono shrink-0">
                                          &times;{it.occurrences} &bull; {it.files[0] || ''}
                                        </span>
                                      </div>
                                    ))}
                                  </div>
                                </div>
                              )
                            })}
                          </div>
                        )}
                      </div>
                    )}

                    {/* Filter Bar + Findings Table */}
                    <div className="rounded-2xl surface-card overflow-hidden">
                      <div className="p-4 border-b border-slate-800/80 flex flex-wrap items-center gap-2.5">
                        <div className="relative flex-1 min-w-[200px]">
                          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
                          <input
                            type="text"
                            value={search}
                            onChange={(e) => {
                              setSearch(e.target.value)
                              setOffset(0)
                            }}
                            placeholder="Search path, filename, SHA-256, or verdict..."
                            className="w-full rounded-xl border border-slate-700/80 bg-[#070b14] pl-9 pr-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:border-[#00E5FF] focus:outline-none"
                          />
                        </div>

                        <select
                          value={levelFilter}
                          onChange={(e) => {
                            setLevelFilter(e.target.value)
                            setOffset(0)
                          }}
                          className="rounded-xl border border-slate-700/80 bg-[#070b14] px-3 py-2 text-xs text-slate-200"
                        >
                          <option value="critical,high,medium,low">All Flagged (Low+)</option>
                          <option value="critical,high">Critical &amp; High Only</option>
                          <option value="critical">Critical Only</option>
                          <option value="high">High Only</option>
                          <option value="medium">Medium Only</option>
                          <option value="low,info">Low &amp; Info</option>
                          <option value="">All Scanned Files (incl. Clean)</option>
                        </select>

                        <select
                          value={categoryFilter}
                          onChange={(e) => {
                            setCategoryFilter(e.target.value)
                            setOffset(0)
                          }}
                          className="rounded-xl border border-slate-700/80 bg-[#070b14] px-3 py-2 text-xs text-slate-200"
                        >
                          <option value="">All Categories</option>
                          <option value="executable">Executables</option>
                          <option value="script">Scripts</option>
                          <option value="document">Documents</option>
                          <option value="shortcut">Shortcuts (.lnk)</option>
                          <option value="archive">Archives</option>
                          <option value="media">Media</option>
                        </select>

                        <button
                          type="button"
                          onClick={() => {
                            setLevelFilter('')
                            setCategoryFilter('executable')
                            setOffset(0)
                          }}
                          className="rounded-xl border border-[#00E5FF]/35 bg-[#00E5FF]/10 px-2.5 py-2 text-[11px] font-medium text-[#00E5FF] hover:bg-[#00E5FF]/20"
                        >
                          All Executables
                        </button>

                        <button
                          type="button"
                          onClick={() => {
                            setLevelFilter('')
                            setCategoryFilter('script')
                            setOffset(0)
                          }}
                          className="rounded-xl border border-slate-700 bg-slate-900 px-2.5 py-2 text-[11px] font-medium text-slate-300 hover:border-[#00E5FF]/50"
                        >
                          All Scripts
                        </button>

                        <span className="text-xs text-slate-400 ml-auto tabular-nums">
                          {totalFiles.toLocaleString()} matching
                        </span>
                      </div>

                      <div className="overflow-x-auto">
                        <table className="w-full text-left text-xs">
                          <thead className="bg-[#070b14]/90 text-slate-400 uppercase text-[10px] tracking-wider">
                            <tr>
                              <th className="px-4 py-3 w-24">Risk</th>
                              <th className="px-4 py-3">Artifact &amp; Path</th>
                              <th className="px-4 py-3 w-24">PE Anomaly</th>
                              <th className="px-4 py-3 w-28">Signature</th>
                              <th className="px-4 py-3 w-24 text-right">Size</th>
                              <th className="px-4 py-3 w-20 text-right">Signals</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-800/70">
                            {files.map((f) => {
                              const ml = (f.metadata?.ml as MLReport | undefined) || undefined
                              return (
                                <tr
                                  key={f.id}
                                  onClick={() => setInspectFileId(f.id)}
                                  className="hover:bg-[#141e33]/75 cursor-pointer transition"
                                >
                                  <td className="px-4 py-3">
                                    <span
                                      className={`inline-flex items-center justify-center min-w-[66px] px-2 py-1 rounded-md text-[11px] font-bold font-mono border ${SEV_PILL[f.risk_level]}`}
                                    >
                                      {f.risk_score} &bull; {f.risk_level.slice(0, 4).toUpperCase()}
                                    </span>
                                  </td>
                                  <td className="px-4 py-3 max-w-md">
                                    <div className="font-mono text-slate-100 truncate" title={f.file_path}>
                                      {f.file_name}
                                    </div>
                                    <div className="text-[11px] text-slate-500 truncate" title={f.file_path}>
                                      {f.file_path}
                                    </div>
                                  </td>
                                  <td className="px-4 py-3 font-mono text-[11px] tabular-nums">
                                    {ml ? (
                                      <span
                                        className={
                                          ml.malicious_percent >= 65
                                            ? 'text-red-400 font-bold'
                                            : ml.malicious_percent >= 35
                                            ? 'text-amber-300'
                                            : 'text-[#2DD48F]'
                                        }
                                      >
                                        {ml.malicious_percent.toFixed(0)}%
                                      </span>
                                    ) : (
                                      <span className="text-slate-600">—</span>
                                    )}
                                  </td>
                                  <td className="px-4 py-3 text-[11px]">
                                    {f.signature?.is_valid ? (
                                      <span className="inline-flex items-center gap-1 text-[#2DD48F]">
                                        <CheckCircle2 className="w-3.5 h-3.5" /> Valid
                                      </span>
                                    ) : f.signature?.status === 'unsigned' ? (
                                      <span className="text-slate-500">Unsigned</span>
                                    ) : f.signature?.status && f.signature.status !== 'not_checked' ? (
                                      <span className="text-orange-300">{f.signature.status}</span>
                                    ) : (
                                      <span className="text-slate-600">—</span>
                                    )}
                                  </td>
                                  <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-300">
                                    {formatBytes(f.file_size)}
                                  </td>
                                  <td className="px-4 py-3 text-right">
                                    {f.finding_count ? (
                                      <span className="inline-flex items-center gap-1 font-semibold text-orange-300 tabular-nums">
                                        <ShieldAlert className="w-3.5 h-3.5" /> {f.finding_count}
                                      </span>
                                    ) : (
                                      <span className="text-slate-600">0</span>
                                    )}
                                  </td>
                                </tr>
                              )
                            })}
                            {files.length === 0 && (
                              <tr>
                                <td colSpan={6} className="px-4 py-10 text-center text-slate-500">
                                  No files match the current filter. Click &quot;All Executables&quot; or switch
                                  severity to &quot;All Scanned Files&quot; to inspect clean artifacts.
                                </td>
                              </tr>
                            )}
                          </tbody>
                        </table>
                      </div>

                      {totalFiles > 75 && (
                        <div className="px-4 py-3 border-t border-slate-800/80 flex items-center justify-between text-xs text-slate-400">
                          <span className="tabular-nums">
                            Showing {offset + 1}–{Math.min(offset + 75, totalFiles)} of {totalFiles}
                          </span>
                          <div className="flex gap-2">
                            <button
                              disabled={offset === 0}
                              onClick={() => setOffset(Math.max(0, offset - 75))}
                              className="px-3 py-1 rounded-lg border border-slate-700 hover:bg-slate-800 disabled:opacity-40"
                            >
                              Previous
                            </button>
                            <button
                              disabled={offset + 75 >= totalFiles}
                              onClick={() => setOffset(offset + 75)}
                              className="px-3 py-1 rounded-lg border border-slate-700 hover:bg-slate-800 disabled:opacity-40"
                            >
                              Next
                            </button>
                          </div>
                        </div>
                      )}
                    </div>
                  </>
                )}
              </div>
            </div>
          )}
        </main>
      </div>

      <NewScanModal
        open={modalOpen}
        status={status}
        onClose={() => setModalOpen(false)}
        onStarted={(scanId) => {
          setSelectedScanId(scanId)
          setTab('console')
          setOffset(0)
          refreshSystemAndScans()
        }}
      />

      <FileInspectorDrawer
        fileId={inspectFileId}
        defenderAvailable={Boolean(status?.defender_available)}
        onClose={() => setInspectFileId(null)}
        onUpdated={() => {
          refreshFiles()
          refreshSystemAndScans()
        }}
      />
    </div>
  )
}
