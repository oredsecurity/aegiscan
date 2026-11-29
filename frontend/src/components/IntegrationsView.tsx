import React, { useEffect, useState } from 'react'
import {
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  CloudDownload,
  Copy,
  Cpu,
  Lock,
  Sparkles,
  Terminal,
  Trash2,
  Upload,
} from 'lucide-react'
import { api } from '../api'
import type { SystemStatus } from '../types'

interface Props {
  status: SystemStatus | null
  onStatusChanged?: () => void
}

interface McpToolSummary {
  name: string
  description: string
}

interface McpPromptSummary {
  name: string
  description: string
}

export const IntegrationsView: React.FC<Props> = ({ status, onStatusChanged }) => {
  const [mcpConfig, setMcpConfig] = useState<Record<string, unknown> | null>(null)
  const [uniStatus, setUniStatus] = useState<Record<string, unknown> | null>(null)
  const [copiedKey, setCopiedKey] = useState<string | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  const [banner, setBanner] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null)
  const [showManualConfig, setShowManualConfig] = useState(false)
  const [showAllTools, setShowAllTools] = useState(false)

  const refresh = () => {
    api.getMcpConfig().then(setMcpConfig).catch(() => {})
    api.getUnicornPluginStatus().then(setUniStatus).catch(() => {})
  }

  useEffect(() => {
    refresh()
  }, [])

  const copyText = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text)
      setCopiedKey(key)
      setTimeout(() => setCopiedKey(null), 2000)
    } catch {
      // ignore clipboard restrictions
    }
  }

  const handleInstallUnicorn = async () => {
    setBusy('unicorn-install')
    setBanner(null)
    try {
      const res = await api.installUnicornPlugin()
      setBanner({
        kind: 'ok',
        text: `Installed optional GPLv2 Unicorn CPU Emulation plugin (SHA-256 verified) -> ${String(res.plugin_path || 'active')}`,
      })
      refresh()
      onStatusChanged?.()
    } catch (err) {
      setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'Unicorn plugin install failed' })
    } finally {
      setBusy(null)
    }
  }

  const handleImportUnicornZip = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    setBusy('unicorn-zip')
    setBanner(null)
    try {
      const res = await api.importUnicornPluginZip(file)
      setBanner({
        kind: 'ok',
        text: `Verified SHA-256 & installed offline Unicorn plugin -> ${String(res.plugin_path || 'active')}`,
      })
      refresh()
      onStatusChanged?.()
    } catch (err) {
      setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'Offline plugin import failed' })
    } finally {
      setBusy(null)
      e.target.value = ''
    }
  }

  const handleUninstallUnicorn = async () => {
    setBusy('unicorn-remove')
    setBanner(null)
    try {
      await api.uninstallUnicornPlugin()
      setBanner({ kind: 'ok', text: 'Removed local optional Unicorn subprocess plugin.' })
      refresh()
      onStatusChanged?.()
    } catch (err) {
      setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'Uninstall failed' })
    } finally {
      setBusy(null)
    }
  }

  const uni = uniStatus || status?.unicorn_plugin
  const tools = (mcpConfig?.tools as McpToolSummary[] | undefined) || []
  const prompts = (mcpConfig?.prompts as McpPromptSummary[] | undefined) || []
  const cliCommand = mcpConfig
    ? `"${String(mcpConfig.command || 'aegiscan.exe')}" ${((mcpConfig.args as string[] | undefined) || ['mcp']).join(' ')}`
    : 'aegiscan.exe mcp'

  return (
    <div className="max-w-6xl mx-auto space-y-6">
      {banner && (
        <div
          className={`rounded-xl border px-4 py-3 text-xs ${
            banner.kind === 'ok'
              ? 'border-emerald-500/40 bg-emerald-950/40 text-emerald-200'
              : 'border-red-500/40 bg-red-950/40 text-red-200'
          }`}
        >
          {banner.text}
        </div>
      )}

      {/* Section 1: AI Agent Control — Built-in MCP Server */}
      <div className="rounded-2xl surface-card p-6 space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1">
            <h1 className="text-lg font-bold text-white flex items-center gap-2.5">
              <Bot className="w-5 h-5 text-[#00E5FF]" />
              AI Agent Control — Built-in MCP Server
            </h1>
            <p className="text-xs text-slate-400 max-w-2xl leading-relaxed">
              Let your AI assistant (Claude, Cursor, Antigravity, Windsurf, Codex, or custom MCP bots) connect directly
              to AegiScan to triage downloads, audit cloned repos, and reverse-engineer suspicious files — strictly
              read-only and 100% offline.
            </p>
          </div>
          <span className="inline-flex items-center gap-1.5 text-[10px] font-mono px-2.5 py-1 rounded-lg bg-[#00E5FF]/12 border border-[#00E5FF]/35 text-[#00E5FF]">
            <Lock className="w-3 h-3" /> READ-ONLY &bull; STDIO MCP
          </span>
        </div>

        {mcpConfig && (
          <div className="space-y-4">
            {/* PRIMARY OPTION: All-in-One AI Onboarding Prompt */}
            <div className="rounded-xl border border-[#00E5FF]/35 bg-[#070b14] p-5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="space-y-0.5">
                  <div className="flex items-center gap-2">
                    <Sparkles className="w-4 h-4 text-[#00E5FF]" />
                    <span className="text-sm font-semibold text-white">
                      Quick Setup Prompt — Paste Into Your AI Agent
                    </span>
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-[#2DD48F]/15 border border-[#2DD48F]/35 text-[#2DD48F]">
                      RECOMMENDED
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-400">
                    Self-contained prompt with your exact local <code className="text-slate-200">aegiscan</code> MCP
                    connection, all 8 tools, proactive triage triggers, and prompt-injection rules. Most modern AI
                    agents will wire up the MCP connection automatically when you paste this.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => copyText('mcp_prompt', String(mcpConfig.recommended_ai_prompt || ''))}
                  className="flex items-center gap-2 rounded-xl ored-gradient-bg px-4 py-2 text-xs font-bold text-[#060911] shadow-lg shadow-[#00E5FF]/15 hover:opacity-95 shrink-0"
                >
                  <Copy className="w-3.5 h-3.5" />
                  {copiedKey === 'mcp_prompt' ? 'Prompt Copied!' : 'Copy AI Setup Prompt'}
                </button>
              </div>

              <pre className="rounded-lg bg-[#050810] border border-slate-800/80 p-3.5 text-[11px] font-mono text-slate-200 whitespace-pre-wrap leading-relaxed max-h-56 overflow-y-auto">
                {String(mcpConfig.recommended_ai_prompt || '')}
              </pre>
            </div>

            {/* OPTIONAL SECONDARY: Manual MCP Client JSON / Command */}
            <div className="rounded-xl border border-slate-800 bg-[#070b14]/80 overflow-hidden">
              <div className="px-4 py-3 flex flex-wrap items-center justify-between gap-2">
                <button
                  type="button"
                  onClick={() => setShowManualConfig((v) => !v)}
                  className="flex items-center gap-2 text-xs font-semibold text-slate-200 hover:text-white"
                >
                  {showManualConfig ? (
                    <ChevronDown className="w-4 h-4 text-[#00E5FF]" />
                  ) : (
                    <ChevronRight className="w-4 h-4 text-slate-400" />
                  )}
                  Manual MCP Client Config (Optional — JSON / CLI Command)
                </button>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => copyText('mcp_cli', cliCommand)}
                    className="flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-slate-300 hover:text-white"
                    title="Copy direct shell command"
                  >
                    <Terminal className="w-3 h-3" /> {copiedKey === 'mcp_cli' ? 'Copied!' : 'Copy Cmd'}
                  </button>
                  <button
                    type="button"
                    onClick={() => copyText('mcp_json', JSON.stringify(mcpConfig.mcp_servers_json, null, 2))}
                    className="flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-cyan-200 hover:border-[#00E5FF]/50"
                  >
                    <Copy className="w-3 h-3" /> {copiedKey === 'mcp_json' ? 'Copied!' : 'Copy JSON'}
                  </button>
                </div>
              </div>

              {showManualConfig && (
                <div className="px-4 pb-4 pt-1 border-t border-slate-800/80 space-y-2.5">
                  <pre className="rounded-lg bg-[#050810] border border-slate-800/80 p-3 text-[11px] font-mono text-[#2DD48F] overflow-x-auto leading-relaxed">
                    {JSON.stringify(mcpConfig.mcp_servers_json, null, 2)}
                  </pre>
                  <p className="text-[11px] text-slate-500">
                    For clients that require manual config editing (e.g. <code className="text-slate-300">claude_desktop_config.json</code> or <code className="text-slate-300">.cursor/mcp.json</code>). AegiScan also sends server-level instructions automatically on <code className="text-slate-300">initialize</code>.
                  </p>
                </div>
              )}
            </div>

            {/* Compact Capabilities Overview */}
            <div className="rounded-xl border border-slate-800/80 bg-[#070b14]/70 p-4 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div className="text-xs font-semibold text-slate-200">
                  Exposed MCP Capabilities ({tools.length} Tools &bull; {prompts.length} Prompt Workflows)
                </div>
                <button
                  type="button"
                  onClick={() => setShowAllTools((v) => !v)}
                  className="text-[11px] font-medium text-[#00E5FF] hover:underline"
                >
                  {showAllTools ? 'Hide descriptions' : 'Show tool descriptions'}
                </button>
              </div>

              {!showAllTools ? (
                <div className="flex flex-wrap gap-1.5">
                  {tools.map((t) => (
                    <span
                      key={t.name}
                      title={t.description}
                      className="px-2.5 py-1 rounded-lg bg-slate-900 border border-slate-800 font-mono text-[11px] text-cyan-200"
                    >
                      {t.name}
                    </span>
                  ))}
                </div>
              ) : (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                  {tools.map((t) => (
                    <div
                      key={t.name}
                      className="rounded-lg border border-slate-800 bg-[#050810] p-3 space-y-1"
                    >
                      <div className="font-mono text-[11px] font-semibold text-[#00E5FF]">{t.name}</div>
                      <p className="text-[11px] text-slate-400 leading-relaxed">{t.description}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Section 2: Optional External Plugins */}
      <div className="rounded-2xl surface-card p-6 space-y-4">
        <div>
          <h2 className="text-base font-semibold text-white flex items-center gap-2">
            <Cpu className="w-5 h-5 text-[#2DD48F]" />
            Optional Plugins
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Separate opt-in modules kept outside AegiScan Core to preserve strict Apache-2.0 licensing and minimal footprint.
          </p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#070b14] p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-2 max-w-2xl">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-sm font-semibold text-white">Unicorn CPU Emulation Plugin</h3>
              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">
                GPL-2.0-only (Subprocess)
              </span>
              <span
                className={`inline-flex items-center gap-1 text-[10px] font-mono px-2 py-0.5 rounded border ${
                  uni?.available
                    ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                    : 'bg-slate-800/80 text-slate-400 border-slate-700'
                }`}
              >
                {Boolean(uni?.available) && <CheckCircle2 className="w-3 h-3" />}
                {uni?.mode === 'subprocess_plugin'
                  ? 'INSTALLED & ACTIVE'
                  : uni?.mode === 'python_native'
                  ? 'ACTIVE (PYTHON)'
                  : 'NOT INSTALLED'}
              </span>
            </div>
            <p className="text-xs text-slate-400 leading-relaxed">
              Adds isolated synthetic-RAM x86/x64 CPU emulation for self-modifying packers and OEP jump unpacking via a
              separate <code className="text-[#2DD48F]">aegiscan-unicorn.exe</code> subprocess. Verified against a pinned
              SHA-256 checksum before extraction.
            </p>
            {Boolean(uni?.pinned_sha256) && (
              <div className="text-[11px] font-mono text-slate-500 truncate">
                Pinned SHA-256: <span className="text-slate-400">{String(uni?.pinned_sha256)}</span>
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {!uni?.plugin_installed ? (
              <>
                <button
                  type="button"
                  onClick={handleInstallUnicorn}
                  disabled={busy !== null}
                  className="flex items-center gap-1.5 rounded-xl bg-[#2DD48F]/20 border border-[#2DD48F]/40 px-4 py-2 text-xs font-semibold text-emerald-200 hover:bg-[#2DD48F]/30 disabled:opacity-50"
                >
                  <CloudDownload className="w-3.5 h-3.5" />
                  {busy === 'unicorn-install' ? 'Downloading & Verifying...' : 'Install Plugin (GPLv2)'}
                </button>
                <label className="flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs text-slate-200 hover:border-[#2DD48F]/50 cursor-pointer">
                  <Upload className="w-3.5 h-3.5 text-[#2DD48F]" />
                  Import Offline .zip
                  <input
                    type="file"
                    accept=".zip"
                    onChange={handleImportUnicornZip}
                    className="hidden"
                  />
                </label>
              </>
            ) : (
              <button
                type="button"
                onClick={handleUninstallUnicorn}
                disabled={busy !== null}
                className="flex items-center gap-1.5 rounded-xl border border-red-500/40 bg-red-950/30 px-4 py-2 text-xs font-medium text-red-200 hover:bg-red-900/40 disabled:opacity-50"
              >
                <Trash2 className="w-3.5 h-3.5" />
                {busy === 'unicorn-remove' ? 'Removing...' : 'Uninstall Plugin'}
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
