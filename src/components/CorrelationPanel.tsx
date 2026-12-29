import { useEffect, useRef, useState, type FormEvent } from 'react';
import { apiClient, ApiError, type CorrelationResponse } from '../api/client';
import { useAccessControl } from './AccessControl';
import type { CorrelationHandoffContext, CorrelationHandoffMatch } from '../types/sinse';

export interface CorrelationPanelProps {
  initialKeys?: string[];
  initialEntityType?: 'processo' | 'infraestrutura' | 'documento' | 'evento' | '';
  initialEntityRef?: string;
  onOpenDossierWithContext?: (context: CorrelationHandoffContext) => void;
  onOpenConnectors?: () => void;
}

export function CorrelationPanel({
  initialKeys,
  initialEntityType,
  initialEntityRef,
  onOpenDossierWithContext,
  onOpenConnectors,
}: CorrelationPanelProps = {}) {
  const { authenticated, hasPermission } = useAccessControl();
  const canExecute = authenticated && hasPermission('crosslink:execute');

  const [keysText, setKeysText] = useState(() => (initialKeys ?? []).join(', '));
  const [entityType, setEntityType] = useState<
    '' | 'processo' | 'infraestrutura' | 'documento' | 'evento'
  >(initialEntityType ?? '');
  const [entityRef, setEntityRef] = useState(initialEntityRef ?? '');
  const [windowStart, setWindowStart] = useState('');
  const [windowEnd, setWindowEnd] = useState('');
  const [maxResults, setMaxResults] = useState('25');
  const [result, setResult] = useState<CorrelationResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const requestSeqRef = useRef(0);

  useEffect(() => {
    if (!canExecute) {
      requestSeqRef.current += 1;
      setResult(null);
      setError(null);
      setLoading(false);
    }
    return () => {
      requestSeqRef.current += 1;
    };
  }, [canExecute]);

  const handleReset = () => {
    requestSeqRef.current += 1;
    setKeysText('');
    setEntityType('');
    setEntityRef('');
    setWindowStart('');
    setWindowEnd('');
    setMaxResults('25');
    setResult(null);
    setError(null);
    setLoading(false);
  };

  const handleRun = async (event: FormEvent) => {
    event.preventDefault();
    if (!canExecute || loading) return;
    const seq = ++requestSeqRef.current;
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
      if (seq !== requestSeqRef.current) return;
      setResult(res.data);
    } catch (err) {
      if (seq !== requestSeqRef.current) return;
      setResult(null);
      setError(err instanceof ApiError ? err.message : 'Falha ao executar correlação.');
    } finally {
      if (seq === requestSeqRef.current) {
        setLoading(false);
      }
    }
  };

  return (
    <div className="flex-1 min-h-0 flex flex-col overflow-hidden text-[11px]">
      {canExecute ? (
        <form
          onSubmit={(e) => void handleRun(e)}
          className="p-2.5 border-b border-[#23262c] space-y-1.5 shrink-0"
        >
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
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-mono text-[10px] text-zinc-500">
              Regra: correlate.v1 · Somente leitura (sem persistência)
            </span>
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
        <div role="alert" className="px-2.5 py-1.5 text-red-400 border-b border-[#23262c] shrink-0">
          {error}
        </div>
      )}

      <div className="flex-1 overflow-auto sinse-scroll p-2.5 space-y-2">
        {result && (
          <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[10px] text-zinc-400 pb-1.5 border-b border-[#23262c]">
            <span>
              Versão: {result.rule_version} · Avaliados: {result.evaluated_records} · Correspondências:{' '}
              {result.total_matches}
              {result.truncated ? ' (limite atingido)' : ''}
            </span>
            <div className="flex items-center gap-1.5">
              {onOpenConnectors && (
                <button
                  type="button"
                  onClick={onOpenConnectors}
                  className="px-2 py-0.5 text-[10px] font-mono border border-[#2c3038] text-zinc-300 hover:text-white hover:bg-zinc-800/60 rounded cursor-pointer whitespace-nowrap"
                >
                  ← OSINT &amp; Triagem
                </button>
              )}
              {onOpenDossierWithContext && (
                <button
                  type="button"
                  onClick={() => {
                    const sourceIds: string[] = Array.from(
                      new Set<string>(result.matches.flatMap((m) => m.source_ids)),
                    ).sort();
                    const provenance: string[] = Array.from(
                      new Set<string>(result.matches.flatMap((m) => m.provenance)),
                    ).sort();
                    const matches: CorrelationHandoffMatch[] = result.matches.slice(0, 20).map((m) => ({
                      rule_id: m.rule_id,
                      rule_version: m.rule_version,
                      source_ids: [...m.source_ids],
                      provenance: [...m.provenance],
                      reason: m.reason,
                      score: m.score,
                    }));
                    onOpenDossierWithContext({
                      ruleVersion: result.rule_version,
                      keys: keysText
                        .split(',')
                        .map((k) => k.trim())
                        .filter(Boolean),
                      entityType,
                      entityRef: entityRef.trim(),
                      evaluatedRecords: result.evaluated_records,
                      totalMatches: result.total_matches,
                      matches,
                      sourceIds,
                      provenance,
                      persisted: false,
                      handoffAtUtc: new Date().toISOString(),
                    });
                  }}
                  className="px-2 py-0.5 text-[10px] font-mono border border-[#c9a24b]/50 text-[#e0bd6d] bg-[#c9a24b]/10 hover:bg-[#c9a24b]/20 rounded cursor-pointer whitespace-nowrap"
                >
                  Abrir em Dossiers &amp; Grafo →
                </button>
              )}
            </div>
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
                <th className="py-1 pr-2 font-medium">Motivo</th>
                {onOpenDossierWithContext && <th className="py-1 font-medium text-right">Acção</th>}
              </tr>
            </thead>
            <tbody>
              {result.matches.map((m) => (
                <tr
                  key={`${m.rule_id}-${m.source_ids.join('-')}`}
                  className="border-b border-[#1c1f24] align-top"
                >
                  <td className="py-1 pr-2 font-mono text-zinc-200">{m.source_ids.join(' ↔ ')}</td>
                  <td className="py-1 pr-2 font-mono text-zinc-300 whitespace-nowrap">{m.rule_id}</td>
                  <td className="py-1 pr-2 font-mono text-zinc-400 whitespace-nowrap">
                    {m.rule_version}
                  </td>
                  <td className="py-1 pr-2 font-mono text-zinc-300">
                    {m.provenance.join(', ') || '—'}
                  </td>
                  <td className="py-1 pr-2 text-zinc-400">{m.reason}</td>
                  {onOpenDossierWithContext && (
                    <td className="py-1 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() =>
                          onOpenDossierWithContext({
                            ruleVersion: result.rule_version,
                            keys: keysText
                              .split(',')
                              .map((k) => k.trim())
                              .filter(Boolean),
                            entityType,
                            entityRef: entityRef.trim(),
                            evaluatedRecords: result.evaluated_records,
                            totalMatches: 1,
                            matches: [
                              {
                                rule_id: m.rule_id,
                                rule_version: m.rule_version,
                                source_ids: [...m.source_ids],
                                provenance: [...m.provenance],
                                reason: m.reason,
                                score: m.score,
                              },
                            ],
                            sourceIds: [...m.source_ids],
                            provenance: [...m.provenance],
                            persisted: false,
                            handoffAtUtc: new Date().toISOString(),
                          })
                        }
                        className="px-1.5 py-0.5 text-[9px] font-mono border border-[#2c3038] text-zinc-300 hover:text-white hover:border-[#c9a24b]/60 rounded cursor-pointer"
                      >
                        Ver no Dossier →
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        ) : result ? (
          <p className="text-zinc-500">
            Sem correspondências determinísticas ({result.evaluated_records} registos avaliados).
          </p>
        ) : (
          <div className="space-y-2 text-zinc-500">
            <p>
              Defina critérios explícitos para executar correlação síncrona sobre metadados permitidos.
            </p>
            {(onOpenConnectors || onOpenDossierWithContext) && (
              <div className="flex flex-wrap items-center gap-2 font-mono text-[10px]">
                {onOpenConnectors && (
                  <button
                    type="button"
                    onClick={onOpenConnectors}
                    className="px-2 py-0.5 border border-[#2c3038] text-zinc-300 hover:text-white hover:bg-zinc-800/60 rounded cursor-pointer"
                  >
                    ← OSINT &amp; Triagem
                  </button>
                )}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
