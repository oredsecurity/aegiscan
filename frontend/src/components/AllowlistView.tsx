import React, { useEffect, useState } from 'react'
import { CheckCircle2, Plus, Trash2 } from 'lucide-react'
import { api } from '../api'
import type { AllowlistEntry } from '../types'

export const AllowlistView: React.FC = () => {
  const [entries, setEntries] = useState<AllowlistEntry[]>([])
  const [entryType, setEntryType] = useState<'sha256' | 'path_prefix'>('sha256')
  const [value, setValue] = useState('')
  const [reason, setReason] = useState('')
  const [error, setError] = useState<string | null>(null)

  const refresh = () => {
    api.listAllowlist().then(setEntries).catch(() => {})
  }

  useEffect(() => {
    refresh()
  }, [])

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!value.trim()) return
    setError(null)
    try {
      await api.addAllowlist(entryType, value.trim(), reason.trim())
      setValue('')
      setReason('')
      refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to add allowlist entry')
    }
  }

  const handleDelete = async (id: number) => {
    await api.deleteAllowlist(id)
    refresh()
  }

  return (
    <div className="space-y-6">
      <div className="rounded-2xl border border-slate-800 bg-[#0d1424] p-6">
        <h2 className="text-base font-semibold text-white flex items-center gap-2 mb-1">
          <CheckCircle2 className="w-5 h-5 text-emerald-400" />
          Trusted Allowlist (False-Positive Suppression)
        </h2>
        <p className="text-xs text-slate-400 mb-4">
          Suppress recurring alerts for verified internal tools by exact SHA-256 hash or folder prefix.
        </p>

        {error && (
          <div className="mb-3 rounded-lg border border-red-500/40 bg-red-950/40 px-3 py-2 text-xs text-red-200">
            {error}
          </div>
        )}

        <form onSubmit={handleAdd} className="grid grid-cols-1 md:grid-cols-12 gap-2.5">
          <select
            value={entryType}
            onChange={(e) => setEntryType(e.target.value as 'sha256' | 'path_prefix')}
            className="md:col-span-2 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
          >
            <option value="sha256">SHA-256 Hash</option>
            <option value="path_prefix">Path Prefix</option>
          </select>
          <input
            type="text"
            value={value}
            onChange={(e) => setValue(e.target.value)}
            placeholder={entryType === 'sha256' ? '64-character SHA-256 hex digest' : 'e.g. D:\\TrustedTools\\'}
            className="md:col-span-5 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-mono text-slate-100"
          />
          <input
            type="text"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder="Audit reason (e.g. Signed NirSoft admin utility)"
            className="md:col-span-3 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
          />
          <button
            type="submit"
            className="md:col-span-2 flex items-center justify-center gap-1.5 rounded-lg bg-cyan-500 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
          >
            <Plus className="w-4 h-4" /> Add
          </button>
        </form>
      </div>

      <div className="rounded-2xl border border-slate-800 bg-[#0d1424] overflow-hidden">
        <table className="w-full text-left text-xs">
          <thead className="bg-slate-900/90 text-slate-400 uppercase text-[11px]">
            <tr>
              <th className="px-4 py-3">Type</th>
              <th className="px-4 py-3">Value</th>
              <th className="px-4 py-3">Reason</th>
              <th className="px-4 py-3 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/80">
            {entries.map((e) => (
              <tr key={e.id} className="hover:bg-slate-900/40">
                <td className="px-4 py-3">
                  <span className="px-2 py-0.5 rounded bg-slate-800 font-mono text-[11px] text-cyan-300">
                    {e.entry_type}
                  </span>
                </td>
                <td className="px-4 py-3 font-mono text-slate-200 break-all">{e.value}</td>
                <td className="px-4 py-3 text-slate-400">{e.reason || '-'}</td>
                <td className="px-4 py-3 text-right">
                  <button
                    onClick={() => handleDelete(e.id)}
                    className="p-1.5 rounded text-slate-400 hover:text-red-400 hover:bg-red-950/30"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </td>
              </tr>
            ))}
            {entries.length === 0 && (
              <tr>
                <td colSpan={4} className="px-4 py-8 text-center text-slate-500">
                  No allowlist entries configured.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  )
}
