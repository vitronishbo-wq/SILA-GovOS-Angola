import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { Archive, History, Lock, RefreshCw } from 'lucide-react';
import { apiClient, ApiError } from '../api/client';
import { fetchBackendRuntime, type BackendRuntime } from '../api/runtime';
import { useAccessControl } from './AccessControl';
import type { MetadataRecord, MetadataVersionEntry } from '../types/sinse';

export type MetadataPanelMode = 'read' | 'write';

export function resolveMetadataMode(
  canWrite: boolean,
  requested: MetadataPanelMode,
): MetadataPanelMode {
  return requested === 'write' && canWrite ? 'write' : 'read';
}

export function parseOptionalIsoDate(
  raw: string,
): { ok: true; value: string | null } | { ok: false } {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: true, value: null };
  }
  const parsed = new Date(trimmed);
  if (Number.isNaN(parsed.getTime())) {
    return { ok: false };
  }
  return { ok: true, value: parsed.toISOString() };
}

export function describeMetadataPersistence(runtime: BackendRuntime | null): {
  label: string;
  tone: 'durable' | 'preview' | 'unknown';
} {
  if (runtime === 'fastapi-postgresql') {
    return {
      label: 'Persistência durável (fastapi-postgresql)',
      tone: 'durable',
    };
  }
  if (runtime === 'node-preview') {
    return {
      label: 'Pré-visualização em memória (node-preview — não durável)',
      tone: 'preview',
    };
  }
  return {
    label: 'Runtime não confirmado (fail-closed — persistência indeterminada)',
    tone: 'unknown',
  };
}

export function MetadataRegistryPanel() {
  const { authenticated, hasPermission } = useAccessControl();
  const canRead = authenticated && hasPermission('metadata:read');
  const canWrite = authenticated && hasPermission('metadata:write');

  const [mode, setMode] = useState<MetadataPanelMode>('read');
  const [runtime, setRuntime] = useState<BackendRuntime | null>(null);
  const [records, setRecords] = useState<MetadataRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [historyRecordId, setHistoryRecordId] = useState<string | null>(null);
  const [history, setHistory] = useState<MetadataVersionEntry[]>([]);

  const [recordKey, setRecordKey] = useState('');
  const [entityType, setEntityType] = useState('');
  const [entityRef, setEntityRef] = useState('');
  const [provenance, setProvenance] = useState('');
  const [sourceRef, setSourceRef] = useState('');
  const [tagsText, setTagsText] = useState('');
  const [windowStart, setWindowStart] = useState('');
  const [windowEnd, setWindowEnd] = useState('');

  const listSeqRef = useRef(0);
  const historySeqRef = useRef(0);
  const runtimeSeqRef = useRef(0);

  const resetForm = useCallback(() => {
    setEditingId(null);
    setRecordKey('');
    setEntityType('');
    setEntityRef('');
    setProvenance('');
    setSourceRef('');
    setTagsText('');
    setWindowStart('');
    setWindowEnd('');
  }, []);

  const clearReadState = useCallback(() => {
    setRecords([]);
    setHistoryRecordId(null);
    setHistory([]);
  }, []);

  const loadRuntime = useCallback(async (forceRefresh = false) => {
    const seq = ++runtimeSeqRef.current;
    const detected = await fetchBackendRuntime({ forceRefresh });
    if (seq !== runtimeSeqRef.current) return;
    setRuntime(detected);
  }, []);

  const loadRecords = useCallback(async () => {
    const seq = ++listSeqRef.current;
    if (!canRead) {
      clearReadState();
      setError(null);
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await apiClient.listMetadata(undefined, false);
      if (seq !== listSeqRef.current) return;
      setRecords(res.data);
    } catch (err) {
      if (seq !== listSeqRef.current) return;
      // Fail-closed: clear stale records and history on refresh failure or denial
      clearReadState();
      setError(err instanceof ApiError ? err.message : 'Falha ao consultar metadados.');
    } finally {
      if (seq === listSeqRef.current) {
        setLoading(false);
      }
    }
  }, [canRead, clearReadState]);

  useEffect(() => {
    if (!canRead) {
      listSeqRef.current += 1;
      historySeqRef.current += 1;
      runtimeSeqRef.current += 1;
      clearReadState();
      resetForm();
      setMode('read');
      setRuntime(null);
      setError(null);
      setStatusMessage(null);
      setLoading(false);
      setSaving(false);
      return;
    }
    void loadRuntime(false);
    void loadRecords();
    return () => {
      listSeqRef.current += 1;
      historySeqRef.current += 1;
      runtimeSeqRef.current += 1;
    };
  }, [canRead, loadRuntime, loadRecords, clearReadState, resetForm]);

  useEffect(() => {
    if (!canWrite) {
      setMode('read');
      resetForm();
    }
  }, [canWrite, resetForm]);

  const effectiveMode = resolveMetadataMode(canWrite, mode);
  const persistenceInfo = describeMetadataPersistence(runtime);

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault();
    if (!canWrite || saving) return;

    setError(null);
    setStatusMessage(null);

    const parsedStart = parseOptionalIsoDate(windowStart);
    if (!parsedStart.ok) {
      setError('Data de início inválida.');
      return;
    }
    const parsedEnd = parseOptionalIsoDate(windowEnd);
    if (!parsedEnd.ok) {
      setError('Data de fim inválida.');
      return;
    }

    const payload = {
      recordKey: recordKey.trim(),
      entityType: entityType.trim(),
      entityRef: entityRef.trim(),
      provenance: provenance.trim(),
      sourceRef: sourceRef.trim(),
      tags: tagsText
        .split(',')
        .map((t) => t.trim())
        .filter(Boolean),
      windowStart: parsedStart.value,
      windowEnd: parsedEnd.value,
    };

    setSaving(true);
    try {
      const wasEditing = Boolean(editingId);
      if (editingId) {
        await apiClient.updateMetadata(editingId, payload);
      } else {
        await apiClient.createMetadata(payload);
      }
      resetForm();
      setMode('read');
      setStatusMessage(
        wasEditing ? 'Nova versão de metadado registada.' : 'Metadado registado.',
      );
      await loadRecords();
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
        clearReadState();
        resetForm();
        setMode('read');
      }
      setError(err instanceof ApiError ? err.message : 'Falha ao gravar metadado.');
    } finally {
      setSaving(false);
    }
  };

  const handleEdit = (rec: MetadataRecord) => {
    if (!canWrite || saving) return;
    setError(null);
    setStatusMessage(null);
    setEditingId(rec.id);
    setRecordKey(rec.recordKey);
    setEntityType(rec.entityType);
    setEntityRef(rec.entityRef);
    setProvenance(rec.provenance);
    setSourceRef(rec.sourceRef);
    setTagsText(rec.tags.join(', '));
    setWindowStart(rec.windowStart ? rec.windowStart.slice(0, 16) : '');
    setWindowEnd(rec.windowEnd ? rec.windowEnd.slice(0, 16) : '');
    setMode('write');
  };

  const handleArchive = async (id: string) => {
    if (!canWrite || saving) return;
    setError(null);
    setStatusMessage(null);
    setSaving(true);
    try {
      await apiClient.archiveMetadata(id);
      if (editingId === id) resetForm();
      if (historyRecordId === id) {
        setHistoryRecordId(null);
        setHistory([]);
      }
      setStatusMessage('Registo arquivado.');
      await loadRecords();
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
        clearReadState();
        resetForm();
        setMode('read');
      }
      setError(err instanceof ApiError ? err.message : 'Falha ao arquivar registo.');
    } finally {
      setSaving(false);
    }
  };

  const handleShowHistory = async (id: string) => {
    if (!canRead) return;
    if (historyRecordId === id) {
      historySeqRef.current += 1;
      setHistoryRecordId(null);
      setHistory([]);
      return;
    }
    const seq = ++historySeqRef.current;
    setError(null);
    try {
      const res = await apiClient.getMetadataHistory(id);
      if (seq !== historySeqRef.current) return;
      setHistoryRecordId(id);
      setHistory(res.data);
    } catch (err) {
      if (seq !== historySeqRef.current) return;
      setHistoryRecordId(null);
      setHistory([]);
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
        clearReadState();
      }
      setError(err instanceof ApiError ? err.message : 'Falha ao consultar histórico.');
    }
  };

  if (!canRead) {
    return (
      <div className="flex-1 flex flex-col items-center justify-center p-6 text-center text-zinc-400 text-[11px]">
        <Lock className="w-5 h-5 mb-2 text-zinc-500" aria-hidden="true" />
        <p>Acesso restrito a perfis autenticados com permissão metadata:read.</p>
      </div>
    );
  }

  return (
    <div
      className="flex-1 min-h-0 flex flex-col overflow-hidden text-[11px]"
      data-metadata-mode={effectiveMode}
    >
      {/* Explicit Read vs Write mode bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 px-2.5 py-1.5 border-b border-[#23262c] bg-[#111215] shrink-0">
        <div className="flex items-center gap-1">
          <button
            type="button"
            onClick={() => {
              setError(null);
              setMode('read');
            }}
            className={`px-2 py-0.5 text-[11px] rounded transition-colors cursor-pointer whitespace-nowrap ${
              effectiveMode === 'read'
                ? 'bg-zinc-800 text-zinc-100'
                : 'text-zinc-500 hover:text-zinc-300'
            }`}
          >
            Consulta &amp; Histórico
          </button>
          {canWrite && (
            <button
              type="button"
              onClick={() => {
                setError(null);
                setStatusMessage(null);
                setMode('write');
              }}
              className={`px-2 py-0.5 text-[11px] rounded transition-colors cursor-pointer whitespace-nowrap ${
                effectiveMode === 'write'
                  ? 'bg-zinc-800 text-zinc-100'
                  : 'text-zinc-500 hover:text-zinc-300'
              }`}
            >
              Registo / Edição
            </button>
          )}
        </div>

        <button
          type="button"
          disabled={loading}
          onClick={() => {
            void loadRuntime(true);
            void loadRecords();
          }}
          className="inline-flex items-center gap-1 text-zinc-400 hover:text-zinc-100 disabled:opacity-50 disabled:cursor-not-allowed cursor-pointer whitespace-nowrap"
        >
          <RefreshCw className={`w-3 h-3 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>Actualizar</span>
        </button>
      </div>

      {/* Explicit auth + persistence state banner */}
      <div
        className={`px-2.5 py-1.5 border-b border-[#23262c] font-mono text-[10px] flex flex-wrap items-center justify-between gap-2 shrink-0 ${
          persistenceInfo.tone === 'durable'
            ? 'bg-[#0f1713] text-emerald-300'
            : 'bg-[#1a160f] text-[#e0bd6d]'
        }`}
      >
        <span>{persistenceInfo.label}</span>
        <span className="text-zinc-400">
          {canWrite ? 'Sessão autenticada · leitura e escrita' : 'Sessão autenticada · só leitura'}
        </span>
      </div>

      {statusMessage && (
        <div role="status" className="px-2.5 py-1.5 text-emerald-400 border-b border-[#23262c] shrink-0">
          {statusMessage}
        </div>
      )}

      {error && (
        <div role="alert" className="px-2.5 py-1.5 text-red-400 border-b border-[#23262c] shrink-0">
          {error}
        </div>
      )}

      {effectiveMode === 'write' && canWrite ? (
        <form
          onSubmit={(e) => void handleSubmit(e)}
          className="flex-1 overflow-auto sinse-scroll p-3 space-y-2.5"
          aria-label="Formulário de registo ou edição de metadados"
        >
          <p className="text-[10px] font-mono text-zinc-500">
            {editingId
              ? 'Modo edição: a submissão cria uma nova versão auditada.'
              : 'Modo registo: preencha os campos obrigatórios para criar um novo metadado.'}
          </p>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            <input
              required
              disabled={saving}
              value={recordKey}
              onChange={(e) => setRecordKey(e.target.value)}
              placeholder="Chave (recordKey)"
              className="h-7 px-2 bg-[#0e0f12] border border-[#2c3038] focus:border-[#c9a24b]/70 focus:outline-none rounded text-zinc-100 placeholder:text-zinc-600 font-mono disabled:opacity-50"
            />
            <input
              required
              disabled={saving}
              value={entityType}
              onChange={(e) => setEntityType(e.target.value)}
              placeholder="Tipo entidade"
              className="h-7 px-2 bg-[#0e0f12] border border-[#2c3038] focus:border-[#c9a24b]/70 focus:outline-none rounded text-zinc-100 placeholder:text-zinc-600 font-mono disabled:opacity-50"
            />
            <input
              required
              disabled={saving}
              value={entityRef}
              onChange={(e) => setEntityRef(e.target.value)}
              placeholder="Ref. entidade"
              className="h-7 px-2 bg-[#0e0f12] border border-[#2c3038] focus:border-[#c9a24b]/70 focus:outline-none rounded text-zinc-100 placeholder:text-zinc-600 font-mono disabled:opacity-50"
            />
            <input
              required
              disabled={saving}
              value={provenance}
              onChange={(e) => setProvenance(e.target.value)}
              placeholder="Proveniência"
              className="h-7 px-2 bg-[#0e0f12] border border-[#2c3038] focus:border-[#c9a24b]/70 focus:outline-none rounded text-zinc-100 placeholder:text-zinc-600 disabled:opacity-50"
            />
            <input
              required
              disabled={saving}
              value={sourceRef}
              onChange={(e) => setSourceRef(e.target.value)}
              placeholder="Ref. origem"
              className="h-7 px-2 bg-[#0e0f12] border border-[#2c3038] focus:border-[#c9a24b]/70 focus:outline-none rounded text-zinc-100 placeholder:text-zinc-600 font-mono disabled:opacity-50"
            />
            <input
              disabled={saving}
              value={tagsText}
              onChange={(e) => setTagsText(e.target.value)}
              placeholder="Tags (csv)"
              className="h-7 px-2 bg-[#0e0f12] border border-[#2c3038] focus:border-[#c9a24b]/70 focus:outline-none rounded text-zinc-100 placeholder:text-zinc-600 font-mono disabled:opacity-50"
            />
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
            <div className="flex flex-wrap items-center gap-1.5">
              <input
                type="datetime-local"
                disabled={saving}
                value={windowStart}
                onChange={(e) => setWindowStart(e.target.value)}
                aria-label="Início da janela"
                className="h-7 px-1.5 bg-[#0e0f12] border border-[#2c3038] rounded text-[10px] text-zinc-300 font-mono disabled:opacity-50"
              />
              <input
                type="datetime-local"
                disabled={saving}
                value={windowEnd}
                onChange={(e) => setWindowEnd(e.target.value)}
                aria-label="Fim da janela"
                className="h-7 px-1.5 bg-[#0e0f12] border border-[#2c3038] rounded text-[10px] text-zinc-300 font-mono disabled:opacity-50"
              />
            </div>

            <div className="flex items-center gap-1.5">
              <button
                type="button"
                disabled={saving}
                onClick={() => {
                  resetForm();
                  setError(null);
                  setMode('read');
                }}
                className="h-7 px-2.5 text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800/70 disabled:opacity-50 rounded cursor-pointer"
              >
                Cancelar
              </button>
              <button
                type="submit"
                disabled={saving}
                className="h-7 px-3 font-medium bg-zinc-100 text-zinc-950 hover:bg-white disabled:opacity-50 disabled:cursor-not-allowed rounded cursor-pointer whitespace-nowrap"
              >
                {saving ? 'A gravar…' : editingId ? 'Guardar versão' : 'Registar'}
              </button>
            </div>
          </div>
        </form>
      ) : (
        <div className="flex-1 min-h-0 flex flex-col overflow-hidden">
          <div className="px-2.5 py-1 border-b border-[#23262c] text-zinc-500 font-mono tabular-nums shrink-0">
            Registos: {records.length}
          </div>

          <div className="flex-1 overflow-auto sinse-scroll">
            {records.length === 0 ? (
              <div className="p-4 text-zinc-500">
                {loading ? 'A consultar metadados…' : 'Sem registos de metadados activos.'}
              </div>
            ) : (
              <table className="w-full text-left border-collapse">
                <thead className="sticky top-0 bg-[#14161a]">
                  <tr className="border-b border-[#23262c] text-zinc-500">
                    <th className="py-1.5 px-2.5 font-medium">Chave</th>
                    <th className="py-1.5 px-2 font-medium">Entidade</th>
                    <th className="py-1.5 px-2 font-medium">Ver</th>
                    <th className="py-1.5 px-2 font-medium">Proveniência</th>
                    <th className="py-1.5 px-2 font-medium text-right">Acções</th>
                  </tr>
                </thead>
                <tbody>
                  {records.map((rec) => (
                    <tr key={rec.id} className="border-b border-[#1c1f24] hover:bg-zinc-800/30">
                      <td className="py-1.5 px-2.5 font-mono text-zinc-100 whitespace-nowrap">
                        {rec.recordKey}
                      </td>
                      <td className="py-1.5 px-2 font-mono text-zinc-300 whitespace-nowrap">
                        {rec.entityType}:{rec.entityRef}
                      </td>
                      <td className="py-1.5 px-2 font-mono text-zinc-400 tabular-nums">
                        v{rec.version}
                      </td>
                      <td
                        className="py-1.5 px-2 text-zinc-400 truncate max-w-[140px]"
                        title={`${rec.provenance} / ${rec.sourceRef}`}
                      >
                        {rec.provenance}
                      </td>
                      <td className="py-1.5 px-2 text-right whitespace-nowrap space-x-1">
                        <button
                          type="button"
                          onClick={() => void handleShowHistory(rec.id)}
                          title="Histórico"
                          aria-label={`Histórico de ${rec.recordKey}`}
                          className="p-1 text-zinc-400 hover:text-zinc-100 cursor-pointer"
                        >
                          <History className="w-3 h-3 inline" aria-hidden="true" />
                        </button>
                        {canWrite && (
                          <>
                            <button
                              type="button"
                              disabled={saving}
                              onClick={() => handleEdit(rec)}
                              className="text-zinc-400 hover:text-zinc-100 disabled:opacity-50 cursor-pointer"
                            >
                              Editar
                            </button>
                            <button
                              type="button"
                              disabled={saving}
                              onClick={() => void handleArchive(rec.id)}
                              title="Arquivar"
                              aria-label={`Arquivar ${rec.recordKey}`}
                              className="p-1 text-zinc-500 hover:text-red-300 disabled:opacity-50 cursor-pointer"
                            >
                              <Archive className="w-3 h-3 inline" aria-hidden="true" />
                            </button>
                          </>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}

            {historyRecordId && history.length > 0 && (
              <div className="border-t border-[#23262c] p-2.5 space-y-1 bg-[#111215]">
                <div className="flex items-center justify-between text-zinc-400 font-medium">
                  <span>Histórico de versões</span>
                  <button
                    type="button"
                    onClick={() => {
                      historySeqRef.current += 1;
                      setHistoryRecordId(null);
                      setHistory([]);
                    }}
                    className="text-zinc-500 hover:text-zinc-200 cursor-pointer"
                  >
                    Fechar
                  </button>
                </div>
                {history.map((entry) => (
                  <div
                    key={entry.id}
                    className="font-mono text-[10px] text-zinc-400 flex items-center justify-between gap-2"
                  >
                    <span>
                      v{entry.version} · {entry.changeType} · {entry.changedBy}
                    </span>
                    <span className="tabular-nums text-zinc-500">
                      {new Date(entry.changedAt).toLocaleString('pt-AO', { hour12: false })}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
