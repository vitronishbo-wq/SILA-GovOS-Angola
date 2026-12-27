import { useEffect, useRef, useState, type FormEvent } from 'react';
import { apiClient, ApiError, type CorrelationResponse } from '../api/client';
import { useAccessControl } from './AccessControl';

export function CorrelationPanel() {
  const { authenticated, hasPermission } = useAccessControl();
  const canExecute = authenticated && hasPermission('crosslink:execute');

  const [keysText, setKeysText] = useState('');
  const [entityType, setEntityType] = useState<
    '' | 'processo' | 'infraestrutura' | 'documento' | 'evento'
  >('');
  const [entityRef, setEntityRef] = useState('');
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
