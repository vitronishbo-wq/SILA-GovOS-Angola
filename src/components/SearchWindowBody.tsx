import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Search } from 'lucide-react';
import { apiClient, ApiError } from '../api/client';
import { useAccessControl } from './AccessControl';
import { CorrelationPanel } from './CorrelationPanel';
import { MetadataRegistryPanel } from './MetadataRegistryPanel';
import type {
  DocumentRecord,
  OperationalWindow,
  SearchResponse,
  SearchResultItem,
  WindowType,
} from '../types/sinse';

export type SearchWindowTab = 'search' | 'metadata' | 'crosslink';

export type DocumentOriginState = 'persisted' | 'local-temp' | 'demo';

export type DocumentAssociationState = 'associated' | 'unassociated';

export const OBJECT_STORAGE_STATUS =
  'S3/MinIO pendente / indisponível (sem ligação verificada)';

export function classifyDocumentOrigin(input: {
  isLocalFile?: boolean;
  isSynthetic?: boolean;
  sourceConnected?: boolean;
}): DocumentOriginState {
  if (input.isLocalFile) return 'local-temp';
  // Fail-closed: only treat a document as persisted when the backend explicitly confirms
  // a connected non-synthetic source.
  if (input.sourceConnected === true && input.isSynthetic === false) {
    return 'persisted';
  }
  return 'demo';
}

export function describeDocumentOrigin(origin: DocumentOriginState): {
  label: string;
  shortLabel: string;
  persistenceNote: string;
  tone: 'persisted' | 'local-temp' | 'demo';
} {
  if (origin === 'persisted') {
    return {
      label: 'Persistido (confirmado pelo backend via metadados)',
      shortLabel: 'Persistido',
      persistenceNote: 'Confirmado na fonte de metadados do backend (binário externo não ligado).',
      tone: 'persisted',
    };
  }
  if (origin === 'local-temp') {
    return {
      label: 'Local temporário (memória do navegador)',
      shortLabel: 'Local temporário',
      persistenceNote: 'Sem upload automático nem persistência no servidor.',
      tone: 'local-temp',
    };
  }
  return {
    label: 'Demonstração (DADOS FICTÍCIOS — não persistido)',
    shortLabel: 'Demonstração',
    persistenceNote: 'Registo sintético isolado (fixtures/seed_angola_demo.json) — não persistido.',
    tone: 'demo',
  };
}

export function partitionDocumentsByOrigin<T extends { isSynthetic?: boolean }>(
  items: T[],
  sourceConnected: boolean,
): { operational: T[]; demo: T[] } {
  const operational: T[] = [];
  const demo: T[] = [];
  for (const item of items) {
    if (classifyDocumentOrigin({ isLocalFile: false, sourceConnected, isSynthetic: item.isSynthetic }) === 'persisted') {
      operational.push(item);
    } else {
      demo.push(item);
    }
  }
  return { operational, demo };
}

export function resolveSearchWindowTab(
  tab: SearchWindowTab,
  canMetadata: boolean,
  canCrossLink: boolean,
): SearchWindowTab {
  if (tab === 'metadata' && !canMetadata) return 'search';
  if (tab === 'crosslink' && !canCrossLink) return 'search';
  return tab;
}

export interface SearchWindowBodyProps {
  initialQuery?: string;
  initialTab?: SearchWindowTab;
  initialCorrelationKeys?: string[];
  initialEntityType?: 'processo' | 'infraestrutura' | 'documento' | 'evento' | '';
  initialEntityRef?: string;
  onOpenWindow?: (type: WindowType, payload?: OperationalWindow['payload']) => void;
}

export function SearchWindowBody({
  initialQuery = '',
  initialTab = 'search',
  initialCorrelationKeys,
  initialEntityType,
  initialEntityRef,
  onOpenWindow,
}: SearchWindowBodyProps) {
  const { authenticated, hasPermission } = useAccessControl();
  const [tab, setTab] = useState<SearchWindowTab>(initialTab);
  const [query, setQuery] = useState(initialQuery);
  const [scope, setScope] = useState<'all' | 'documents' | 'events'>('all');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<SearchResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [errorStatus, setErrorStatus] = useState<number | null>(null);
  const [errorCode, setErrorCode] = useState<string | null>(null);
  const [selectedDoc, setSelectedDoc] = useState<DocumentRecord | null>(null);
  const [selectedDocOrigin, setSelectedDocOrigin] = useState<DocumentOriginState | null>(null);
  const [selectedDocStorageStatus, setSelectedDocStorageStatus] = useState<string | null>(null);
  const [docError, setDocError] = useState<string | null>(null);
  const [loadingDocId, setLoadingDocId] = useState<string | null>(null);

  const searchSeqRef = useRef(0);
  const docSeqRef = useRef(0);

  const canSearch = authenticated && hasPermission('search:execute');
  const canMetadata = authenticated && hasPermission('metadata:read');
  const canCrossLink = authenticated && hasPermission('crosslink:execute');
  const canReadDocs = authenticated && hasPermission('documents:read');

  useEffect(() => {
    const resolved = resolveSearchWindowTab(tab, canMetadata, canCrossLink);
    if (resolved !== tab) {
      setTab(resolved);
    }
  }, [tab, canMetadata, canCrossLink]);

  useEffect(() => {
    if (initialQuery !== undefined) {
      setQuery(initialQuery);
    }
  }, [initialQuery]);

  useEffect(() => {
    const resolved = resolveSearchWindowTab(initialTab, canMetadata, canCrossLink);
    setTab(resolved);
  }, [initialTab, canMetadata, canCrossLink]);

  useEffect(() => {
    if (!canSearch) {
      searchSeqRef.current += 1;
      docSeqRef.current += 1;
      setResult(null);
      setSelectedDoc(null);
      setSelectedDocOrigin(null);
      setSelectedDocStorageStatus(null);
      setDocError(null);
      setError(null);
      setErrorStatus(null);
      setErrorCode(null);
      setLoading(false);
      setLoadingDocId(null);
    }
    return () => {
      searchSeqRef.current += 1;
      docSeqRef.current += 1;
    };
  }, [canSearch]);

  useEffect(() => {
    if (!canReadDocs) {
      docSeqRef.current += 1;
      setSelectedDoc(null);
      setSelectedDocOrigin(null);
      setSelectedDocStorageStatus(null);
      setDocError(null);
      setLoadingDocId(null);
    }
  }, [canReadDocs]);

  const openResultDocument = async (docId: string) => {
    if (!canReadDocs) return;
    const seq = ++docSeqRef.current;
    setLoadingDocId(docId);
    setDocError(null);
    try {
      const res = await apiClient.getDocument(docId);
      if (seq !== docSeqRef.current) return;
      setSelectedDoc(res.document);
      // Read provenance strictly from the resource response itself (not from prior search state)
      setSelectedDocOrigin(
        classifyDocumentOrigin({
          isLocalFile: false,
          sourceConnected: res.sourceConnected,
          isSynthetic: res.isSynthetic,
        }),
      );
      setSelectedDocStorageStatus(res.objectStorageStatus);
    } catch (err) {
      if (seq !== docSeqRef.current) return;
      setSelectedDoc(null);
      setSelectedDocOrigin(null);
      setSelectedDocStorageStatus(null);
      setDocError(err instanceof ApiError ? err.message : 'Falha ao carregar documento.');
    } finally {
      if (seq === docSeqRef.current) {
        setLoadingDocId(null);
      }
    }
  };

  const runSearch = async (event?: FormEvent) => {
    event?.preventDefault();
    if (!canSearch || loading) return;
    const seq = ++searchSeqRef.current;
    docSeqRef.current += 1;
    setLoading(true);
    setError(null);
    setErrorStatus(null);
    setErrorCode(null);
    setDocError(null);
    setSelectedDoc(null);
    setSelectedDocOrigin(null);
    setSelectedDocStorageStatus(null);
    try {
      const data = await apiClient.search(query, scope);
      if (seq !== searchSeqRef.current) return;
      setResult(data);
    } catch (err) {
      if (seq !== searchSeqRef.current) return;
      // Fail-closed: clear stale results and preview on search error or denial
      setResult(null);
      setSelectedDoc(null);
      setSelectedDocOrigin(null);
      setSelectedDocStorageStatus(null);
      setErrorStatus(err instanceof ApiError ? err.status : null);
      setErrorCode(err instanceof ApiError ? (err.code ?? null) : null);
      setError(err instanceof ApiError ? err.message : 'Falha ao executar pesquisa.');
    } finally {
      if (seq === searchSeqRef.current) {
        setLoading(false);
      }
    }
  };

  const activeTab = resolveSearchWindowTab(tab, canMetadata, canCrossLink);
  const partitioned = result
    ? partitionDocumentsByOrigin<SearchResultItem>(result.items, result.sourceConnected === true)
    : { operational: [] as SearchResultItem[], demo: [] as SearchResultItem[] };
  const resultIsDemoOnly = Boolean(
    result && (!result.sourceConnected || result.isSynthetic === true),
  );
  const selectedOriginMeta = selectedDocOrigin
    ? describeDocumentOrigin(selectedDocOrigin)
    : null;

  return (
    <div className="h-full flex flex-col text-xs text-zinc-200">
      <div className="px-3 pt-2 pb-1.5 border-b border-[#23262c] flex items-center gap-1 shrink-0 bg-[#121418]">
        <button
          type="button"
          onClick={() => setTab('search')}
          className={`px-2 py-0.5 text-[11px] rounded transition-colors cursor-pointer whitespace-nowrap ${
            activeTab === 'search' ? 'bg-zinc-800 text-zinc-100' : 'text-zinc-500 hover:text-zinc-300'
          }`}
        >
          Pesquisa
        </button>
        {canMetadata && (
          <button
            type="button"
            onClick={() => setTab('metadata')}
            className={`px-2 py-0.5 text-[11px] rounded transition-colors cursor-pointer whitespace-nowrap ${
              activeTab === 'metadata' ? 'bg-zinc-800 text-zinc-100' : 'text-zinc-500 hover:text-zinc-300'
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
              activeTab === 'crosslink' ? 'bg-zinc-800 text-zinc-100' : 'text-zinc-500 hover:text-zinc-300'
            }`}
          >
            Correlação
          </button>
        )}
      </div>

      {activeTab === 'metadata' && <MetadataRegistryPanel />}
      {activeTab === 'crosslink' && (
        <CorrelationPanel
          initialKeys={initialCorrelationKeys}
          initialEntityType={initialEntityType}
          initialEntityRef={initialEntityRef}
          onOpenDossierWithContext={
            onOpenWindow
              ? (correlationContext) =>
                  onOpenWindow('workspace', { correlationContext })
              : undefined
          }
          onOpenConnectors={
            onOpenWindow ? () => onOpenWindow('connectors') : undefined
          }
        />
      )}

      {activeTab === 'search' && (
        <>
          <form onSubmit={(e) => void runSearch(e)} className="p-3 border-b border-[#23262c] space-y-2 shrink-0">
            <div className="flex items-center gap-2">
              <div className="relative flex-1 min-w-0">
                <Search
                  className="w-3.5 h-3.5 text-zinc-500 absolute left-2.5 top-1/2 -translate-y-1/2"
                  aria-hidden="true"
                />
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
                disabled={loading || !canSearch}
                className="h-8 px-3 text-[11px] font-medium bg-zinc-100 text-zinc-950 hover:bg-white disabled:opacity-50 disabled:cursor-not-allowed rounded transition-colors cursor-pointer whitespace-nowrap shrink-0"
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
            {error && (
              <div
                role="alert"
                className={`p-2.5 border rounded text-[11px] font-mono space-y-0.5 ${
                  errorStatus === 503 || errorCode === 'STORAGE_UNAVAILABLE'
                    ? 'border-red-800/70 bg-[#1c1213] text-red-300'
                    : 'border-red-900/60 bg-[#1a1314] text-red-300'
                }`}
              >
                <p className="font-medium">
                  {errorStatus === 503 || errorCode === 'STORAGE_UNAVAILABLE'
                    ? `Indisponibilidade da fonte documental (HTTP ${errorStatus ?? 503} · ${errorCode ?? 'STORAGE_UNAVAILABLE'})`
                    : errorStatus === 401 || errorStatus === 403
                      ? `Acesso negado (HTTP ${errorStatus})`
                      : 'Falha na pesquisa'}
                </p>
                <p className="text-[10px] text-red-200/85">{error}</p>
              </div>
            )}

            {!error && !result && !loading && (
              <p className="text-[11px] text-zinc-500">
                Janela de pesquisa independente. Execute uma consulta sem alterar outras janelas abertas.
              </p>
            )}

            {result && (
              <div className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono text-zinc-500 border-b border-[#23262c] pb-1.5">
                  <span className="flex flex-wrap items-center gap-2">
                    <span>Âmbito: {result.scope}</span>
                    {resultIsDemoOnly ? (
                      <span className="px-1.5 py-0.5 text-[9px] border border-[#c9a24b]/40 text-[#e0bd6d] bg-[#c9a24b]/10 rounded">
                        {result.sourceBadge ?? 'DADOS FICTÍCIOS'} · NÃO PERSISTIDO
                      </span>
                    ) : (
                      <span className="px-1.5 py-0.5 text-[9px] border border-emerald-700/50 text-emerald-300 bg-emerald-950/30 rounded">
                        Persistido (fonte ligada)
                      </span>
                    )}
                  </span>
                  <span className="tabular-nums">Resultados: {result.total}</span>
                </div>

                {result.items.length === 0 ? (
                  <p className="text-[11px] text-zinc-400 pt-1">
                    {resultIsDemoOnly
                      ? `Sem registos no modo de demonstração para esta consulta. ${result.message}`
                      : `Sem resultados persistidos no backend para esta consulta. ${result.message}`}
                  </p>
                ) : (
                  <div className="space-y-3">
                    {partitioned.operational.length > 0 && (
                      <section className="space-y-1.5">
                        <div className="flex items-center justify-between text-[10px] font-mono text-emerald-300/90 border-b border-emerald-900/40 pb-1">
                          <span>Resultados operacionais persistidos ({partitioned.operational.length})</span>
                          <span className="text-[9px] text-zinc-500">Fonte ligada · metadados</span>
                        </div>
                        <ul className="divide-y divide-[#1c1f24]">
                          {partitioned.operational.map((item) => (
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
                                  <span className="px-1 py-0.5 text-[9px] font-mono border border-emerald-700/50 text-emerald-300 bg-emerald-950/30 rounded">
                                    Persistido
                                  </span>
                                  {item.entityType && (
                                    <span className="text-[10px] font-mono text-zinc-500">
                                      {item.entityType}
                                    </span>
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
                      </section>
                    )}

                    {partitioned.demo.length > 0 && (
                      <section className="p-2.5 border border-[#c9a24b]/35 bg-[#191610] rounded space-y-2">
                        <div className="space-y-0.5 border-b border-[#c9a24b]/25 pb-1.5">
                          <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono">
                            <span className="text-[#e0bd6d] font-medium">
                              Modo Demonstração — DADOS FICTÍCIOS ({partitioned.demo.length})
                            </span>
                            <span className="px-1 py-0.5 text-[9px] border border-[#c9a24b]/40 text-[#e0bd6d] bg-[#c9a24b]/10 rounded">
                              Não persistido
                            </span>
                          </div>
                          <p className="text-[10px] text-amber-200/75 leading-snug">
                            Registos sintéticos isolados (fixtures/seed_angola_demo.json) devolvidos por ausência de fonte operacional ligada. Não misturados com resultados persistidos.
                          </p>
                        </div>
                        <ul className="divide-y divide-[#2e291d]">
                          {partitioned.demo.map((item) => (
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
                                  <span className="px-1 py-0.5 text-[9px] font-mono border border-[#c9a24b]/40 text-[#e0bd6d] bg-[#c9a24b]/10 rounded">
                                    {item.sourceBadge ?? 'DADOS FICTÍCIOS'}
                                  </span>
                                  {item.entityType && (
                                    <span className="text-[10px] font-mono text-zinc-500">
                                      {item.entityType}
                                    </span>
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
                      </section>
                    )}
                  </div>
                )}

                {docError && (
                  <div
                    role="alert"
                    className="mt-2 px-2.5 py-1.5 border border-red-900/60 bg-[#1a1314] rounded text-[11px] text-red-300"
                  >
                    {docError}
                  </div>
                )}

                {selectedDoc && selectedOriginMeta && (
                  <div className="mt-3 p-2.5 border border-[#2c3038] bg-[#0e0f12] rounded space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2 min-w-0">
                        <span className="font-mono text-[10px] text-zinc-200 font-medium truncate">
                          {selectedDoc.title}
                        </span>
                        <span
                          className={`px-1.5 py-0.5 text-[9px] font-mono border rounded ${
                            selectedOriginMeta.tone === 'persisted'
                              ? 'border-emerald-700/50 text-emerald-300 bg-emerald-950/30'
                              : selectedOriginMeta.tone === 'local-temp'
                                ? 'border-sky-700/50 text-sky-300 bg-sky-950/30'
                                : 'border-[#c9a24b]/40 text-[#e0bd6d] bg-[#c9a24b]/10'
                          }`}
                        >
                          {selectedOriginMeta.shortLabel}
                        </span>
                      </div>
                      <button
                        type="button"
                        onClick={() => {
                          setSelectedDoc(null);
                          setSelectedDocOrigin(null);
                          setSelectedDocStorageStatus(null);
                        }}
                        className="text-[10px] text-zinc-500 hover:text-zinc-200 cursor-pointer shrink-0"
                      >
                        Fechar prévia
                      </button>
                    </div>
                    <div className="text-[10px] font-mono text-zinc-500 space-y-0.5 border-b border-[#23262c] pb-1.5">
                      <div>Origem / Leitura: {selectedOriginMeta.label}</div>
                      <div>Armazenamento: {selectedDocStorageStatus ?? OBJECT_STORAGE_STATUS}</div>
                    </div>
                    <pre className="whitespace-pre-wrap break-words font-sans text-[11px] leading-relaxed text-zinc-300 max-h-44 overflow-y-auto sinse-scroll">
                      {selectedDoc.content}
                    </pre>
                  </div>
                )}
              </div>
            )}
          </div>

          <div className="px-3 py-1.5 border-t border-[#23262c] bg-[#111215] text-[10px] font-mono text-zinc-500 shrink-0 flex flex-wrap items-center justify-between gap-2">
            <span>Fluxo: OSINT &amp; Triagem → Correlação → Dossiers &amp; Grafo</span>
            {onOpenWindow && canSearch && (
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => onOpenWindow('connectors')}
                  className="text-zinc-400 hover:text-zinc-100 underline cursor-pointer whitespace-nowrap"
                >
                  Conectores &amp; Triagem
                </button>
                <button
                  type="button"
                  onClick={() => onOpenWindow('workspace')}
                  className="text-zinc-400 hover:text-zinc-100 underline cursor-pointer whitespace-nowrap"
                >
                  Dossiers &amp; Grafo →
                </button>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
