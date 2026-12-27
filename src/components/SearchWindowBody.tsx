import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Search } from 'lucide-react';
import { apiClient, ApiError } from '../api/client';
import { useAccessControl } from './AccessControl';
import { CorrelationPanel } from './CorrelationPanel';
import { MetadataRegistryPanel } from './MetadataRegistryPanel';
import type { DocumentRecord, SearchResponse } from '../types/sinse';

export type SearchWindowTab = 'search' | 'metadata' | 'crosslink';

export function resolveSearchWindowTab(
  tab: SearchWindowTab,
  canMetadata: boolean,
  canCrossLink: boolean,
): SearchWindowTab {
  if (tab === 'metadata' && !canMetadata) return 'search';
  if (tab === 'crosslink' && !canCrossLink) return 'search';
  return tab;
}

export function SearchWindowBody({ initialQuery = '' }: { initialQuery?: string }) {
  const { authenticated, hasPermission } = useAccessControl();
  const [tab, setTab] = useState<SearchWindowTab>('search');
  const [query, setQuery] = useState(initialQuery);
  const [scope, setScope] = useState<'all' | 'documents' | 'events'>('all');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<SearchResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [selectedDoc, setSelectedDoc] = useState<DocumentRecord | null>(null);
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
    if (!canSearch) {
      searchSeqRef.current += 1;
      docSeqRef.current += 1;
      setResult(null);
      setSelectedDoc(null);
      setDocError(null);
      setError(null);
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
    } catch (err) {
      if (seq !== docSeqRef.current) return;
      setSelectedDoc(null);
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
    setDocError(null);
    setSelectedDoc(null);
    try {
      const data = await apiClient.search(query, scope);
      if (seq !== searchSeqRef.current) return;
      setResult(data);
    } catch (err) {
      if (seq !== searchSeqRef.current) return;
      // Fail-closed: clear stale results and preview on search error or denial
      setResult(null);
      setSelectedDoc(null);
      setError(err instanceof ApiError ? err.message : 'Falha ao executar pesquisa.');
    } finally {
      if (seq === searchSeqRef.current) {
        setLoading(false);
      }
    }
  };

  const activeTab = resolveSearchWindowTab(tab, canMetadata, canCrossLink);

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
      {activeTab === 'crosslink' && <CorrelationPanel />}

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
              <p role="alert" className="text-[11px] text-red-400">
                {error}
              </p>
            )}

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
                )}

                {docError && (
                  <div
                    role="alert"
                    className="mt-2 px-2.5 py-1.5 border border-red-900/60 bg-[#1a1314] rounded text-[11px] text-red-300"
                  >
                    {docError}
                  </div>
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

          <div className="px-3 py-1.5 border-t border-[#23262c] bg-[#111215] text-[10px] font-mono text-zinc-500 shrink-0">
            Fontes externas e OSINT em Conectores &amp; Triagem · Dossiers, grafo e linha temporal em Dossiers &amp; Grafo.
          </div>
        </>
      )}
    </div>
  );
}
