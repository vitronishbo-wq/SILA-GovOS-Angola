import { useCallback, useEffect, useRef, useState, type FormEvent, type PointerEvent as ReactPointerEvent } from 'react';
import {
  Archive,
  ChevronDown,
  ChevronRight,
  FileText,
  FolderOpen,
  History,
  Maximize2,
  Minimize2,
  Minus,
  RefreshCw,
  Search,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import { apiClient, ApiError, type CorrelationResponse } from '../api/client';
import { AccessControlView, useAccessControl } from './AccessControl';
import { AuditServiceView } from './AuditService';
import { ConnectorsPanel } from './ConnectorsPanel';
import { DossiersWorkspacePanel } from './DossiersWorkspacePanel';
import { SystemStatusView } from './SystemStatus';
import type {
  DocumentRecord,
  MetadataRecord,
  MetadataVersionEntry,
  OperationalWindow,
  SearchResponse,
} from '../types/sinse';

interface WindowManagerProps {
  windows: OperationalWindow[];
  activeWindowId: string | null;
  workspaceWidth: number;
  workspaceHeight: number;
  onFocus: (id: string) => void;
  onClose: (id: string) => void;
  onMinimize: (id: string) => void;
  onToggleMaximize: (id: string) => void;
  onUpdateGeometry: (id: string, patch: Partial<Pick<OperationalWindow, 'x' | 'y' | 'width' | 'height'>>) => void;
}

const MIN_WIDTH = 300;
const MIN_HEIGHT = 200;

type SearchWindowTab = 'search' | 'metadata' | 'crosslink' | 'connectors';

function MetadataRegistryPanel() {
  const { hasPermission } = useAccessControl();
  const canWrite = hasPermission('metadata:write');
  const [records, setRecords] = useState<MetadataRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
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

  const loadRecords = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiClient.listMetadata(undefined, false);
      setRecords(res.data);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Falha ao consultar metadados.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadRecords();
  }, [loadRecords]);

  const resetForm = () => {
    setEditingId(null);
    setRecordKey('');
    setEntityType('');
    setEntityRef('');
    setProvenance('');
    setSourceRef('');
    setTagsText('');
    setWindowStart('');
    setWindowEnd('');
  };

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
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
      windowStart: windowStart.trim() ? new Date(windowStart).toISOString() : null,
      windowEnd: windowEnd.trim() ? new Date(windowEnd).toISOString() : null,
    };
    try {
      if (editingId) {
        await apiClient.updateMetadata(editingId, payload);
      } else {
        await apiClient.createMetadata(payload);
      }
      resetForm();
      await loadRecords();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Falha ao gravar metadado.');
    }
  };

  const handleEdit = (rec: MetadataRecord) => {
    setEditingId(rec.id);
    setRecordKey(rec.recordKey);
    setEntityType(rec.entityType);
    setEntityRef(rec.entityRef);
    setProvenance(rec.provenance);
    setSourceRef(rec.sourceRef);
    setTagsText(rec.tags.join(', '));
    setWindowStart(rec.windowStart ? rec.windowStart.slice(0, 16) : '');
    setWindowEnd(rec.windowEnd ? rec.windowEnd.slice(0, 16) : '');
  };

  const handleArchive = async (id: string) => {
    setError(null);
    try {
      await apiClient.archiveMetadata(id);
      if (editingId === id) resetForm();
      await loadRecords();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Falha ao arquivar registo.');
    }
  };

  const handleShowHistory = async (id: string) => {
    if (historyRecordId === id) {
      setHistoryRecordId(null);
      setHistory([]);
      return;
    }
    setError(null);
    try {
      const res = await apiClient.getMetadataHistory(id);
      setHistoryRecordId(id);
      setHistory(res.data);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Falha ao consultar histórico.');
    }
  };

  return (
    <div className="flex-1 min-h-0 flex flex-col overflow-hidden text-[11px]">
      {canWrite && (
        <form onSubmit={(e) => void handleSubmit(e)} className="p-2.5 border-b border-[#23262c] space-y-1.5 shrink-0">
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-1.5">
            <input
              required
              value={recordKey}
              onChange={(e) => setRecordKey(e.target.value)}
              placeholder="Chave (recordKey)"
              className="h-7 px-2 bg-[#0e0f12] border border-[#2c3038] focus:border-[#c9a24b]/70 focus:outline-none rounded text-zinc-100 placeholder:text-zinc-600 font-mono"
            />
            <input
              required
              value={entityType}
              onChange={(e) => setEntityType(e.target.value)}
              placeholder="Tipo entidade"
              className="h-7 px-2 bg-[#0e0f12] border border-[#2c3038] focus:border-[#c9a24b]/70 focus:outline-none rounded text-zinc-100 placeholder:text-zinc-600 font-mono"
            />
            <input
              required
              value={entityRef}
              onChange={(e) => setEntityRef(e.target.value)}
              placeholder="Ref. entidade"
              className="h-7 px-2 bg-[#0e0f12] border border-[#2c3038] focus:border-[#c9a24b]/70 focus:outline-none rounded text-zinc-100 placeholder:text-zinc-600 font-mono"
            />
            <input
              required
              value={provenance}
              onChange={(e) => setProvenance(e.target.value)}
              placeholder="Proveniência"
              className="h-7 px-2 bg-[#0e0f12] border border-[#2c3038] focus:border-[#c9a24b]/70 focus:outline-none rounded text-zinc-100 placeholder:text-zinc-600"
            />
            <input
              required
              value={sourceRef}
              onChange={(e) => setSourceRef(e.target.value)}
              placeholder="Ref. origem"
              className="h-7 px-2 bg-[#0e0f12] border border-[#2c3038] focus:border-[#c9a24b]/70 focus:outline-none rounded text-zinc-100 placeholder:text-zinc-600 font-mono"
            />
            <input
              value={tagsText}
              onChange={(e) => setTagsText(e.target.value)}
              placeholder="Tags (csv)"
              className="h-7 px-2 bg-[#0e0f12] border border-[#2c3038] focus:border-[#c9a24b]/70 focus:outline-none rounded text-zinc-100 placeholder:text-zinc-600 font-mono"
            />
          </div>
          <div className="flex flex-wrap items-center justify-between gap-1.5">
            <div className="flex items-center gap-1.5">
              <input
                type="datetime-local"
                value={windowStart}
                onChange={(e) => setWindowStart(e.target.value)}
                aria-label="Início da janela"
                className="h-7 px-1.5 bg-[#0e0f12] border border-[#2c3038] rounded text-[10px] text-zinc-300 font-mono"
              />
              <input
                type="datetime-local"
                value={windowEnd}
                onChange={(e) => setWindowEnd(e.target.value)}
                aria-label="Fim da janela"
                className="h-7 px-1.5 bg-[#0e0f12] border border-[#2c3038] rounded text-[10px] text-zinc-300 font-mono"
              />
            </div>
            <div className="flex items-center gap-1.5">
              {editingId && (
                <button
                  type="button"
                  onClick={resetForm}
                  className="h-7 px-2 text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800/70 rounded cursor-pointer"
                >
                  Cancelar
                </button>
              )}
              <button
                type="submit"
                className="h-7 px-2.5 font-medium bg-zinc-100 text-zinc-950 hover:bg-white rounded cursor-pointer whitespace-nowrap"
              >
                {editingId ? 'Guardar versão' : 'Registar'}
              </button>
            </div>
          </div>
        </form>
      )}

      <div className="flex items-center justify-between px-2.5 py-1.5 border-b border-[#23262c] text-zinc-500 shrink-0">
        <span className="font-mono tabular-nums">Registos: {records.length}</span>
        <button
          type="button"
          onClick={() => void loadRecords()}
          className="inline-flex items-center gap-1 text-zinc-400 hover:text-zinc-100 cursor-pointer"
        >
          <RefreshCw className={`w-3 h-3 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>Actualizar</span>
        </button>
      </div>

      {error && (
        <div className="px-2.5 py-1.5 text-red-400 border-b border-[#23262c] shrink-0">{error}</div>
      )}

      <div className="flex-1 overflow-auto sinse-scroll">
        {records.length === 0 ? (
          <div className="p-4 text-zinc-500">Sem registos de metadados activos.</div>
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
                  <td className="py-1.5 px-2.5 font-mono text-zinc-100 whitespace-nowrap">{rec.recordKey}</td>
                  <td className="py-1.5 px-2 font-mono text-zinc-300 whitespace-nowrap">
                    {rec.entityType}:{rec.entityRef}
                  </td>
                  <td className="py-1.5 px-2 font-mono text-zinc-400 tabular-nums">v{rec.version}</td>
                  <td className="py-1.5 px-2 text-zinc-400 truncate max-w-[140px]" title={`${rec.provenance} / ${rec.sourceRef}`}>
                    {rec.provenance}
                  </td>
                  <td className="py-1.5 px-2 text-right whitespace-nowrap space-x-1">
                    <button
                      type="button"
                      onClick={() => void handleShowHistory(rec.id)}
                      title="Histórico"
                      className="p-1 text-zinc-400 hover:text-zinc-100 cursor-pointer"
                    >
                      <History className="w-3 h-3 inline" aria-hidden="true" />
                    </button>
                    {canWrite && (
                      <>
                        <button
                          type="button"
                          onClick={() => handleEdit(rec)}
                          className="text-zinc-400 hover:text-zinc-100 cursor-pointer"
                        >
                          Editar
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleArchive(rec.id)}
                          title="Arquivar"
                          className="p-1 text-zinc-500 hover:text-red-300 cursor-pointer"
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
                onClick={() => setHistoryRecordId(null)}
                className="text-zinc-500 hover:text-zinc-200 cursor-pointer"
              >
                Fechar
              </button>
            </div>
            {history.map((entry) => (
              <div key={entry.id} className="font-mono text-[10px] text-zinc-400 flex items-center justify-between gap-2">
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
  );
}

function CorrelationPanel() {
  const { hasPermission } = useAccessControl();
  const canExecute = hasPermission('crosslink:execute');

  const [keysText, setKeysText] = useState('');
  const [entityType, setEntityType] = useState<'' | 'processo' | 'infraestrutura' | 'documento' | 'evento'>('');
  const [entityRef, setEntityRef] = useState('');
  const [windowStart, setWindowStart] = useState('');
  const [windowEnd, setWindowEnd] = useState('');
  const [maxResults, setMaxResults] = useState('25');
  const [result, setResult] = useState<CorrelationResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleReset = () => {
    setKeysText('');
    setEntityType('');
    setEntityRef('');
    setWindowStart('');
    setWindowEnd('');
    setMaxResults('25');
    setResult(null);
    setError(null);
  };

  const handleRun = async (event: FormEvent) => {
    event.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const parsedMax = Number.parseInt(maxResults, 10);
      const boundedMax = Number.isFinite(parsedMax) ? Math.max(1, Math.min(100, parsedMax)) : 25;
      const res = await apiClient.correlateMetadata({
        keys: keysText
          .split(',')
          .map((k) => k.trim())
          .filter(Boolean),
        entityType: entityType || null,
        entityRef: entityRef.trim() || null,
        windowStart: windowStart.trim() || null,
        windowEnd: windowEnd.trim() || null,
        ruleVersion: 'correlate.v1',
        maxResults: boundedMax,
      });
      setResult(res.data);
    } catch (err) {
      setResult(null);
      setError(err instanceof ApiError ? err.message : 'Falha ao executar correlação.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="flex-1 min-h-0 flex flex-col overflow-hidden text-[11px]">
      {canExecute ? (
        <form onSubmit={(e) => void handleRun(e)} className="p-2.5 border-b border-[#23262c] space-y-1.5 shrink-0">
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-1.5">
            <input
              value={keysText}
              onChange={(e) => setKeysText(e.target.value)}
              placeholder="Chaves (csv)"
              className="h-7 px-2 bg-[#0e0f12] border border-[#2c3038] rounded text-zinc-100 placeholder:text-zinc-600 font-mono"
            />
            <select
              value={entityType}
              onChange={(e) => setEntityType(e.target.value as typeof entityType)}
              aria-label="Tipo de entidade"
              className="h-7 px-2 bg-[#0e0f12] border border-[#2c3038] rounded text-zinc-100 font-mono"
            >
              <option value="">Tipo (qualquer)</option>
              <option value="processo">processo</option>
              <option value="infraestrutura">infraestrutura</option>
              <option value="documento">documento</option>
              <option value="evento">evento</option>
            </select>
            <input
              value={entityRef}
              onChange={(e) => setEntityRef(e.target.value)}
              placeholder="Ref. entidade"
              className="h-7 px-2 bg-[#0e0f12] border border-[#2c3038] rounded text-zinc-100 placeholder:text-zinc-600 font-mono"
            />
            <input
              value={windowStart}
              onChange={(e) => setWindowStart(e.target.value)}
              placeholder="Início ISO (opcional)"
              className="h-7 px-2 bg-[#0e0f12] border border-[#2c3038] rounded text-zinc-100 placeholder:text-zinc-600 font-mono"
            />
            <input
              value={windowEnd}
              onChange={(e) => setWindowEnd(e.target.value)}
              placeholder="Fim ISO (opcional)"
              className="h-7 px-2 bg-[#0e0f12] border border-[#2c3038] rounded text-zinc-100 placeholder:text-zinc-600 font-mono"
            />
            <input
              type="number"
              min="1"
              max="100"
              value={maxResults}
              onChange={(e) => setMaxResults(e.target.value)}
              aria-label="Limite máximo de resultados"
              className="h-7 px-2 bg-[#0e0f12] border border-[#2c3038] rounded text-zinc-100 font-mono tabular-nums"
            />
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] text-zinc-500">Regra: correlate.v1</span>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={handleReset}
                className="h-7 px-2.5 text-zinc-300 border border-[#2c3038] hover:bg-zinc-800/60 rounded cursor-pointer whitespace-nowrap"
              >
                Limpar
              </button>
              <button
                type="submit"
                disabled={loading}
                className="h-7 px-2.5 font-medium bg-zinc-100 text-zinc-950 hover:bg-white disabled:opacity-50 rounded cursor-pointer whitespace-nowrap"
              >
                {loading ? 'A correlacionar…' : 'Correlacionar'}
              </button>
            </div>
          </div>
        </form>
      ) : (
        <div className="p-2.5 border-b border-[#23262c] text-zinc-500 shrink-0">
          Sem permissão para executar correlações (crosslink:execute).
        </div>
      )}

      {error && (
        <div className="px-2.5 py-1.5 text-red-400 border-b border-[#23262c] shrink-0">{error}</div>
      )}

      <div className="flex-1 overflow-auto sinse-scroll p-2.5 space-y-2">
        {result && (
          <div className="font-mono text-[10px] text-zinc-400 pb-1 border-b border-[#23262c]">
            Versão: {result.rule_version} · Avaliados: {result.evaluated_records} · Correspondências:{' '}
            {result.total_matches}
            {result.truncated ? ' (limite atingido)' : ''}
          </div>
        )}

        {result && result.matches.length > 0 ? (
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[#23262c] text-zinc-500">
                <th className="py-1 pr-2 font-medium">Origens</th>
                <th className="py-1 pr-2 font-medium">Regra</th>
                <th className="py-1 pr-2 font-medium">Versão</th>
                <th className="py-1 pr-2 font-medium">Proveniência</th>
                <th className="py-1 font-medium">Motivo</th>
              </tr>
            </thead>
            <tbody>
              {result.matches.map((m) => (
                <tr key={`${m.rule_id}-${m.source_ids.join('-')}`} className="border-b border-[#1c1f24] align-top">
                  <td className="py-1 pr-2 font-mono text-zinc-200">{m.source_ids.join(' ↔ ')}</td>
                  <td className="py-1 pr-2 font-mono text-zinc-300 whitespace-nowrap">{m.rule_id}</td>
                  <td className="py-1 pr-2 font-mono text-zinc-400 whitespace-nowrap">{m.rule_version}</td>
                  <td className="py-1 pr-2 font-mono text-zinc-300">{m.provenance.join(', ') || '—'}</td>
                  <td className="py-1 text-zinc-400">{m.reason}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : result ? (
          <p className="text-zinc-500">
            Sem correspondências determinísticas ({result.evaluated_records} registos avaliados).
          </p>
        ) : (
          <p className="text-zinc-500">
            Defina critérios explícitos para executar correlação síncrona sobre metadados permitidos.
          </p>
        )}
      </div>
    </div>
  );
}

export function SearchWindowBody({ initialQuery = '' }: { initialQuery?: string }) {
  const { hasPermission } = useAccessControl();
  const [tab, setTab] = useState<SearchWindowTab>('search');
  const [query, setQuery] = useState(initialQuery);
  const [scope, setScope] = useState<'all' | 'documents' | 'events'>('all');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<SearchResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [selectedDoc, setSelectedDoc] = useState<DocumentRecord | null>(null);
  const [loadingDocId, setLoadingDocId] = useState<string | null>(null);

  const canMetadata = hasPermission('metadata:read');
  const canCrossLink = hasPermission('crosslink:execute');
  const canConnectors = hasPermission('search:execute');
  const canReadDocs = hasPermission('documents:read');

  const openResultDocument = async (docId: string) => {
    if (!canReadDocs) return;
    setLoadingDocId(docId);
    try {
      const res = await apiClient.getDocument(docId);
      setSelectedDoc(res.document);
    } catch {
      setSelectedDoc(null);
    } finally {
      setLoadingDocId(null);
    }
  };

  const runSearch = async (event?: FormEvent) => {
    event?.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const data = await apiClient.search(query, scope);
      setResult(data);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Falha ao executar pesquisa.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="h-full flex flex-col text-xs text-zinc-200">
      <div className="px-3 pt-2 pb-1.5 border-b border-[#23262c] flex items-center gap-1 shrink-0 bg-[#121418]">
        <button
          type="button"
          onClick={() => setTab('search')}
          className={`px-2 py-0.5 text-[11px] rounded transition-colors cursor-pointer whitespace-nowrap ${
            tab === 'search' ? 'bg-zinc-800 text-zinc-100' : 'text-zinc-500 hover:text-zinc-300'
          }`}
        >
          Pesquisa
        </button>
        {canMetadata && (
          <button
            type="button"
            onClick={() => setTab('metadata')}
            className={`px-2 py-0.5 text-[11px] rounded transition-colors cursor-pointer whitespace-nowrap ${
              tab === 'metadata' ? 'bg-zinc-800 text-zinc-100' : 'text-zinc-500 hover:text-zinc-300'
            }`}
          >
            Metadados
          </button>
        )}
        {canCrossLink && (
          <button
            type="button"
            onClick={() => setTab('crosslink')}
            className={`px-2 py-0.5 text-[11px] rounded transition-colors cursor-pointer whitespace-nowrap ${
              tab === 'crosslink' ? 'bg-zinc-800 text-zinc-100' : 'text-zinc-500 hover:text-zinc-300'
            }`}
          >
            Correlação
          </button>
        )}
        {canConnectors && (
          <button
            type="button"
            onClick={() => setTab('connectors')}
            className={`px-2 py-0.5 text-[11px] rounded transition-colors cursor-pointer whitespace-nowrap ${
              tab === 'connectors' ? 'bg-zinc-800 text-zinc-100' : 'text-zinc-500 hover:text-zinc-300'
            }`}
          >
            Conectores
          </button>
        )}
      </div>

      {tab === 'metadata' && <MetadataRegistryPanel />}
      {tab === 'crosslink' && <CorrelationPanel />}
      {tab === 'connectors' && <ConnectorsPanel />}

      {tab === 'search' && (
        <>
          <form onSubmit={(e) => void runSearch(e)} className="p-3 border-b border-[#23262c] space-y-2 shrink-0">
            <div className="flex items-center gap-2">
              <div className="relative flex-1 min-w-0">
                <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-2.5 top-1/2 -translate-y-1/2" aria-hidden="true" />
                <input
                  type="text"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Termos de pesquisa…"
                  className="w-full h-8 pl-8 pr-2.5 bg-[#0e0f12] border border-[#2c3038] focus:border-[#c9a24b]/70 focus:outline-none rounded text-xs text-zinc-100 placeholder:text-zinc-600"
                />
              </div>
              <button
                type="submit"
                disabled={loading}
                className="h-8 px-3 text-[11px] font-medium bg-zinc-100 text-zinc-950 hover:bg-white disabled:opacity-50 rounded transition-colors cursor-pointer whitespace-nowrap shrink-0"
              >
                {loading ? 'A consultar…' : 'Pesquisar'}
              </button>
            </div>

            <div className="flex items-center gap-1">
              {(['all', 'documents', 'events'] as const).map((key) => {
                const label = key === 'all' ? 'Todos' : key === 'documents' ? 'Documentos' : 'Eventos';
                return (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setScope(key)}
                    className={`px-2 py-0.5 text-[10px] rounded transition-colors cursor-pointer whitespace-nowrap ${
                      scope === key
                        ? 'bg-zinc-800 text-zinc-100'
                        : 'text-zinc-500 hover:text-zinc-300 hover:bg-zinc-800/40'
                    }`}
                  >
                    {label}
                  </button>
                );
              })}
            </div>
          </form>

          <div className="flex-1 overflow-auto sinse-scroll p-3">
            {error && <p className="text-[11px] text-red-400">{error}</p>}

            {!error && !result && !loading && (
              <p className="text-[11px] text-zinc-500">
                Janela de pesquisa independente. Execute uma consulta sem alterar outras janelas abertas.
              </p>
            )}

            {result && (
              <div className="space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono text-zinc-500 border-b border-[#23262c] pb-1.5">
                  <span className="flex items-center gap-2">
                    <span>Âmbito: {result.scope}</span>
                    {result.isSynthetic && (
                      <span className="px-1.5 py-0.5 text-[9px] border border-[#c9a24b]/40 text-[#e0bd6d] bg-[#c9a24b]/10 rounded">
                        {result.sourceBadge ?? 'DADOS FICTÍCIOS'}
                      </span>
                    )}
                  </span>
                  <span className="tabular-nums">Resultados: {result.total}</span>
                </div>
                {result.items.length === 0 ? (
                  <p className="text-[11px] text-zinc-400 pt-1">{result.message}</p>
                ) : (
                  <ul className="divide-y divide-[#1c1f24]">
                    {result.items.map((item) => (
                      <li key={item.id} className="py-2 space-y-0.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <button
                            type="button"
                            disabled={!canReadDocs || loadingDocId === item.id}
                            onClick={() => void openResultDocument(item.id)}
                            className="text-left text-xs text-zinc-100 font-medium hover:text-[#e0bd6d] disabled:hover:text-zinc-100 transition-colors cursor-pointer disabled:cursor-default"
                          >
                            {item.title}
                          </button>
                          <div className="flex items-center gap-1.5 shrink-0">
                            {item.isSynthetic && (
                              <span className="px-1 py-0.5 text-[9px] font-mono border border-[#c9a24b]/40 text-[#e0bd6d] bg-[#c9a24b]/10 rounded">
                                {item.sourceBadge ?? 'DADOS FICTÍCIOS'}
                              </span>
                            )}
                            {item.entityType && (
                              <span className="text-[10px] font-mono text-zinc-500">{item.entityType}</span>
                            )}
                          </div>
                        </div>
                        <p className="text-[11px] text-zinc-400">{item.excerpt}</p>
                        {item.sourceRef && (
                          <p className="text-[10px] font-mono text-zinc-500">
                            Ref: {item.sourceRef} · {item.updatedAt}
                          </p>
                        )}
                      </li>
                    ))}
                  </ul>
                )}

                {selectedDoc && (
                  <div className="mt-3 p-2.5 border border-[#2c3038] bg-[#0e0f12] rounded space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[10px] text-zinc-200 font-medium truncate">
                        {selectedDoc.title}
                      </span>
                      <button
                        type="button"
                        onClick={() => setSelectedDoc(null)}
                        className="text-[10px] text-zinc-500 hover:text-zinc-200 cursor-pointer shrink-0"
                      >
                        Fechar prévia
                      </button>
                    </div>
                    <pre className="whitespace-pre-wrap break-words font-sans text-[11px] leading-relaxed text-zinc-300 max-h-44 overflow-y-auto sinse-scroll">
                      {selectedDoc.content}
                    </pre>
                  </div>
                )}
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}

export function DocumentWindowBody({
  initialName,
  initialContent,
  initialMetadata,
}: {
  initialName?: string;
  initialContent?: string;
  initialMetadata?: Record<string, string>;
}) {
  const [showProperties, setShowProperties] = useState(true);
  const [docName, setDocName] = useState<string | null>(initialName ?? null);
  const [docContent, setDocContent] = useState<string | null>(initialContent ?? null);
  const [docMeta, setDocMeta] = useState<Record<string, string>>(initialMetadata ?? {});
  const [docIsSynthetic, setDocIsSynthetic] = useState(false);
  const [docBadge, setDocBadge] = useState<string | null>(null);
  const [availableDocs, setAvailableDocs] = useState<DocumentRecord[]>([]);
  const [docsLoading, setDocsLoading] = useState(false);
  const [docsError, setDocsError] = useState<string | null>(null);
  const [docsIsSynthetic, setDocsIsSynthetic] = useState(false);
  const [docsBadge, setDocsBadge] = useState<string | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (initialContent !== undefined) return;
    let active = true;
    setDocsLoading(true);
    setDocsError(null);
    apiClient
      .listDocuments('', 'all')
      .then((res) => {
        if (!active) return;
        setAvailableDocs(res.items);
        setDocsIsSynthetic(Boolean(res.isSynthetic));
        setDocsBadge(res.sourceBadge ?? null);
      })
      .catch((err) => {
        if (!active) return;
        setAvailableDocs([]);
        setDocsError(
          err instanceof Error
            ? err.message
            : 'Falha ao carregar o índice documental.',
        );
      })
      .finally(() => {
        if (active) setDocsLoading(false);
      });
    return () => {
      active = false;
    };
  }, [initialContent]);

  const openRemoteDocument = (doc: DocumentRecord) => {
    setFileError(null);
    setDocName(doc.title);
    setDocContent(doc.content);
    setDocIsSynthetic(Boolean(doc.isSynthetic));
    setDocBadge(doc.sourceBadge ?? null);
    setDocMeta({
      Proveniência: doc.provenance,
      Referência: doc.sourceRef,
      Entidade: `${doc.entityType} (${doc.entityRef})`,
      Classificação: doc.classification,
      Actualizado: doc.updatedAt,
    });
  };

  const handleOpenLocalFile = (file: File | undefined) => {
    if (!file) return;
    setFileError(null);
    if (file.size > 1024 * 1024) {
      setFileError('Limite máximo de leitura local: 1 MB.');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const content = typeof reader.result === 'string' ? reader.result : '';
      setDocName(file.name);
      setDocContent(content);
      setDocIsSynthetic(false);
      setDocBadge(null);
      setDocMeta({
        Origem: 'Leitura local em memória (não enviado ao servidor)',
        Tamanho: `${file.size} bytes`,
        Modificado: new Date(file.lastModified).toLocaleString('pt-AO', { hour12: false }),
      });
    };
    reader.onerror = () => {
      setFileError('Não foi possível ler o ficheiro seleccionado.');
    };
    reader.readAsText(file, 'utf-8');
  };

  const wordCount = docContent ? docContent.trim().split(/\s+/).filter(Boolean).length : 0;
  const charCount = docContent ? docContent.length : 0;

  return (
    <div className="h-full flex text-zinc-200">
      {/* Narrow icon action rail inspired by reference document reader */}
      <div className="w-9 shrink-0 border-r border-[#23262c] bg-[#111215] flex flex-col items-center py-2 gap-1">
        <button
          type="button"
          onClick={() => setShowProperties((prev) => !prev)}
          title={showProperties ? 'Ocultar propriedades' : 'Mostrar propriedades'}
          aria-label="Alternar propriedades do documento"
          className={`w-7 h-7 flex items-center justify-center rounded transition-colors cursor-pointer ${
            showProperties
              ? 'bg-zinc-800 text-zinc-100'
              : 'text-zinc-500 hover:text-zinc-200 hover:bg-zinc-800/50'
          }`}
        >
          <SlidersHorizontal className="w-3.5 h-3.5" strokeWidth={1.6} aria-hidden="true" />
        </button>

        <button
          type="button"
          onClick={() => fileInputRef.current?.click()}
          title="Abrir ficheiro local (.txt, .md, .json)"
          aria-label="Abrir ficheiro local"
          className="w-7 h-7 flex items-center justify-center rounded text-zinc-500 hover:text-zinc-200 hover:bg-zinc-800/50 transition-colors cursor-pointer"
        >
          <FolderOpen className="w-3.5 h-3.5" strokeWidth={1.6} aria-hidden="true" />
        </button>

        <input
          ref={fileInputRef}
          type="file"
          accept=".txt,.md,.json,.csv,.log"
          className="hidden"
          onChange={(e) => {
            handleOpenLocalFile(e.target.files?.[0]);
            e.target.value = '';
          }}
        />
      </div>

      {/* Main reading pane */}
      <div className="flex-1 min-w-0 flex flex-col">
        <div className="flex-1 overflow-y-auto sinse-scroll px-6 py-5 space-y-4">
          {showProperties && (
            <div className="border-b border-[#23262c] pb-3">
              <button
                type="button"
                onClick={() => setShowProperties(false)}
                className="inline-flex items-center gap-1 text-[11px] font-medium text-zinc-400 hover:text-zinc-200 cursor-pointer"
              >
                <ChevronDown className="w-3 h-3" aria-hidden="true" />
                <span>Propriedades</span>
              </button>

              <div className="mt-2 grid grid-cols-[110px_1fr] gap-y-1 text-[11px]">
                {Object.keys(docMeta).length === 0 ? (
                  <>
                    <span className="text-zinc-500">Estado</span>
                    <span className="text-zinc-400">Sem documento associado</span>
                    <span className="text-zinc-500">Armazenamento</span>
                    <span className="font-mono text-zinc-500">S3/MinIO pendente de ligação</span>
                  </>
                ) : (
                  Object.entries(docMeta).map(([key, value]) => (
                    <div key={key} className="contents">
                      <span className="text-zinc-500">{key}</span>
                      <span className="text-zinc-300 font-mono truncate">{value}</span>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}

          {!showProperties && (
            <button
              type="button"
              onClick={() => setShowProperties(true)}
              className="inline-flex items-center gap-1 text-[11px] text-zinc-500 hover:text-zinc-300 cursor-pointer"
            >
              <ChevronRight className="w-3 h-3" aria-hidden="true" />
              <span>Propriedades</span>
            </button>
          )}

          {fileError && <p className="text-[11px] text-red-400">{fileError}</p>}

          {docContent === null ? (
            <div className="pt-2 space-y-4 max-w-2xl">
              <div className="space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-zinc-400">
                    <FileText className="w-4 h-4 text-zinc-500" aria-hidden="true" />
                    <h3 className="text-sm font-medium text-zinc-200">Leitura documental</h3>
                  </div>
                  <button
                    type="button"
                    onClick={() => fileInputRef.current?.click()}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] text-zinc-200 bg-zinc-800/80 hover:bg-zinc-700/80 border border-[#343944] rounded transition-colors cursor-pointer"
                  >
                    <FolderOpen className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Abrir ficheiro local</span>
                  </button>
                </div>
                <p className="text-xs text-zinc-500 leading-relaxed">
                  Seleccione um registo documental abaixo ou abra um ficheiro local apenas em memória do navegador.
                </p>
              </div>

              {docsLoading && (
                <p className="text-[11px] font-mono text-zinc-500">A carregar índice documental…</p>
              )}

              {!docsLoading && docsError && (
                <div
                  role="alert"
                  className="p-2 border border-red-900/60 bg-[#1a1314] rounded text-[11px] font-mono text-red-300"
                >
                  {docsError}
                </div>
              )}

              {!docsLoading && availableDocs.length > 0 && (
                <div className="space-y-2">
                  <div className="flex items-center justify-between text-[10px] font-mono text-zinc-500 border-b border-[#23262c] pb-1">
                    <span>Documentos disponíveis ({availableDocs.length})</span>
                    {docsIsSynthetic && (
                      <span className="px-1.5 py-0.5 text-[9px] border border-[#c9a24b]/40 text-[#e0bd6d] bg-[#c9a24b]/10 rounded">
                        {docsBadge ?? 'DADOS FICTÍCIOS'}
                      </span>
                    )}
                  </div>
                  <ul className="divide-y divide-[#1c1f24]">
                    {availableDocs.map((doc) => (
                      <li key={doc.id} className="py-2 flex items-start justify-between gap-3">
                        <div className="min-w-0 space-y-0.5">
                          <button
                            type="button"
                            onClick={() => openRemoteDocument(doc)}
                            className="text-left text-xs font-medium text-zinc-200 hover:text-[#e0bd6d] transition-colors cursor-pointer"
                          >
                            {doc.title}
                          </button>
                          <p className="text-[11px] text-zinc-500 truncate">{doc.excerpt}</p>
                        </div>
                        {doc.isSynthetic && (
                          <span className="px-1 py-0.5 text-[9px] font-mono border border-[#c9a24b]/40 text-[#e0bd6d] bg-[#c9a24b]/10 rounded shrink-0">
                            {doc.sourceBadge ?? 'DADOS FICTÍCIOS'}
                          </span>
                        )}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          ) : (
            <article className="space-y-4 max-w-2xl">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2 min-w-0">
                  <h2 className="text-lg font-semibold text-zinc-100 break-words">{docName}</h2>
                  {docIsSynthetic && (
                    <span className="px-1.5 py-0.5 text-[9px] font-mono border border-[#c9a24b]/40 text-[#e0bd6d] bg-[#c9a24b]/10 rounded">
                      {docBadge ?? 'DADOS FICTÍCIOS'}
                    </span>
                  )}
                </div>
                {availableDocs.length > 0 && (
                  <button
                    type="button"
                    onClick={() => {
                      setDocContent(null);
                      setDocName(null);
                      setDocMeta({});
                      setDocIsSynthetic(false);
                      setDocBadge(null);
                    }}
                    className="text-[11px] text-zinc-400 hover:text-zinc-100 cursor-pointer shrink-0"
                  >
                    Voltar à lista
                  </button>
                )}
              </div>
              <pre className="whitespace-pre-wrap break-words font-sans text-[13px] leading-7 text-zinc-300">
                {docContent}
              </pre>
            </article>
          )}
        </div>

        {docContent !== null && (
          <div className="h-6 shrink-0 px-4 flex items-center justify-end gap-3 border-t border-[#23262c] bg-[#111215] font-mono text-[10px] text-zinc-500 tabular-nums">
            <span>{wordCount} palavras</span>
            <span>{charCount} caracteres</span>
          </div>
        )}
      </div>
    </div>
  );
}

export function WindowManager({
  windows,
  activeWindowId,
  workspaceWidth,
  workspaceHeight,
  onFocus,
  onClose,
  onMinimize,
  onToggleMaximize,
  onUpdateGeometry,
}: WindowManagerProps) {
  const dragState = useRef<{
    id: string;
    mode: 'move' | 'resize';
    startX: number;
    startY: number;
    originX: number;
    originY: number;
    originW: number;
    originH: number;
  } | null>(null);

  const startPointer = (
    event: ReactPointerEvent,
    win: OperationalWindow,
    mode: 'move' | 'resize',
  ) => {
    if (win.maximized) return;
    event.stopPropagation();
    onFocus(win.id);
    (event.currentTarget as HTMLElement).setPointerCapture(event.pointerId);
    dragState.current = {
      id: win.id,
      mode,
      startX: event.clientX,
      startY: event.clientY,
      originX: win.x,
      originY: win.y,
      originW: win.width,
      originH: win.height,
    };
  };

  const handlePointerMove = (event: ReactPointerEvent) => {
    const state = dragState.current;
    if (!state) return;
    const dx = event.clientX - state.startX;
    const dy = event.clientY - state.startY;

    if (state.mode === 'move') {
      const maxX = Math.max(0, workspaceWidth - 120);
      const maxY = Math.max(0, workspaceHeight - 40);
      const nextX = Math.max(0, Math.min(maxX, state.originX + dx));
      const nextY = Math.max(0, Math.min(maxY, state.originY + dy));
      onUpdateGeometry(state.id, { x: nextX, y: nextY });
    } else {
      const maxW = Math.max(MIN_WIDTH, workspaceWidth - state.originX);
      const maxH = Math.max(MIN_HEIGHT, workspaceHeight - state.originY);
      const nextW = Math.max(MIN_WIDTH, Math.min(maxW, state.originW + dx));
      const nextH = Math.max(MIN_HEIGHT, Math.min(maxH, state.originH + dy));
      onUpdateGeometry(state.id, { width: nextW, height: nextH });
    }
  };

  const endPointer = (event: ReactPointerEvent) => {
    if (!dragState.current) return;
    try {
      (event.currentTarget as HTMLElement).releasePointerCapture(event.pointerId);
    } catch {
      // ignore if capture already released
    }
    dragState.current = null;
  };

  const visibleWindows = windows.filter((w) => !w.minimized);

  return (
    <>
      {visibleWindows.map((win) => {
        const isActive = win.id === activeWindowId;
        const style = win.maximized
          ? { top: 0, left: 0, width: '100%', height: '100%', zIndex: win.zIndex }
          : {
              top: win.y,
              left: win.x,
              width: Math.min(win.width, Math.max(MIN_WIDTH, workspaceWidth - 8)),
              height: Math.min(win.height, Math.max(MIN_HEIGHT, workspaceHeight - 8)),
              zIndex: win.zIndex,
            };

        return (
          <section
            key={win.id}
            style={style}
            aria-label={win.title}
            onMouseDown={() => onFocus(win.id)}
            className={`absolute flex flex-col bg-[#14161a] border overflow-hidden transition-[border-color] duration-150 ${
              win.maximized ? 'rounded-none' : 'rounded-md shadow-2xl'
            } ${isActive ? 'border-[#4a5160]' : 'border-[#272b33]'}`}
          >
            {/* Title Bar */}
            <div
              onPointerDown={(e) => startPointer(e, win, 'move')}
              onPointerMove={handlePointerMove}
              onPointerUp={endPointer}
              onDoubleClick={() => onToggleMaximize(win.id)}
              className={`h-8 shrink-0 px-2.5 flex items-center justify-between gap-2 border-b select-none ${
                win.maximized ? 'cursor-default' : 'cursor-move'
              } ${
                isActive
                  ? 'bg-[#17191e] border-[#2e323c] text-zinc-100'
                  : 'bg-[#121418] border-[#23262c] text-zinc-400'
              }`}
            >
              <span className="text-[11px] font-medium truncate">{win.title}</span>

              <div
                className="flex items-center gap-0.5 shrink-0"
                onPointerDown={(e) => e.stopPropagation()}
              >
                <button
                  type="button"
                  onClick={() => onMinimize(win.id)}
                  aria-label="Minimizar janela"
                  title="Minimizar"
                  className="w-6 h-6 flex items-center justify-center rounded text-zinc-500 hover:text-zinc-100 hover:bg-zinc-800/80 transition-colors cursor-pointer"
                >
                  <Minus className="w-3 h-3" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  onClick={() => onToggleMaximize(win.id)}
                  aria-label={win.maximized ? 'Restaurar tamanho' : 'Expandir janela'}
                  title={win.maximized ? 'Restaurar' : 'Expandir'}
                  className="w-6 h-6 flex items-center justify-center rounded text-zinc-500 hover:text-zinc-100 hover:bg-zinc-800/80 transition-colors cursor-pointer"
                >
                  {win.maximized ? (
                    <Minimize2 className="w-3 h-3" aria-hidden="true" />
                  ) : (
                    <Maximize2 className="w-3 h-3" aria-hidden="true" />
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => onClose(win.id)}
                  aria-label="Fechar janela"
                  title="Fechar"
                  className="w-6 h-6 flex items-center justify-center rounded text-zinc-500 hover:text-red-300 hover:bg-zinc-800/80 transition-colors cursor-pointer"
                >
                  <X className="w-3 h-3" aria-hidden="true" />
                </button>
              </div>
            </div>

            {/* Body */}
            <div className="flex-1 min-h-0 overflow-hidden">
              {win.type === 'search' && (
                <SearchWindowBody initialQuery={win.payload?.initialQuery} />
              )}
              {win.type === 'document' && (
                <DocumentWindowBody
                  initialName={win.payload?.documentName}
                  initialContent={win.payload?.documentContent}
                  initialMetadata={win.payload?.documentMetadata}
                />
              )}
              {win.type === 'audit' && <AuditServiceView scope="operational" />}
              {win.type === 'access' && (
                <AccessControlView scope="operational" initialTab="session" />
              )}
              {win.type === 'status' && <SystemStatusView scope="operational" />}
              {win.type === 'connectors' && (
                <div className="h-full flex flex-col overflow-hidden" data-window="ConnectorsTriageWindow">
                  <ConnectorsPanel />
                </div>
              )}
              {win.type === 'workspace' && (
                <div className="h-full flex flex-col overflow-auto sinse-scroll p-2.5" data-window="GothamWorkspaceWindow">
                  <DossiersWorkspacePanel defaultExpanded />
                </div>
              )}
            </div>

            {/* Resize handle */}
            {!win.maximized && (
              <div
                onPointerDown={(e) => startPointer(e, win, 'resize')}
                onPointerMove={handlePointerMove}
                onPointerUp={endPointer}
                aria-hidden="true"
                className="absolute bottom-0 right-0 w-3.5 h-3.5 cursor-nwse-resize"
              />
            )}
          </section>
        );
      })}
    </>
  );
}
