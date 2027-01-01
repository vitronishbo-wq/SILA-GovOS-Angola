import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  GitMerge,
  Lock,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { parseClearanceRank } from '../services/graphExplorer';
import {
  CLASSIFICATION_LABELS,
  buildLineageFromDossier,
  computeUpstreamLayers,
  findImpactedConclusions,
  redactLineageReportForClearance,
  traceLineageChain,
  type LineageIntegrityStatus,
  type NormalizedLineageNode,
} from '../services/lineageProvenance';
import type { DossierWorkspaceRecord } from '../types/sinse';

interface LineageProvenancePanelProps {
  dossier: DossierWorkspaceRecord;
  viewerClearanceLevel?: string | null;
  onSelectArtifact?: (artifactId: string) => void;
  onSelectNode?: (nodeId: string) => void;
}

const NODE_TYPE_LABELS: Record<string, string> = {
  SOURCE_RECORD: 'FONTE',
  DOCUMENT: 'DOCUMENTO',
  TRANSFORM: 'TRANSFORMAÇÃO',
  ASSERTION: 'ASSERÇÃO',
  CONCLUSION: 'CONCLUSÃO',
};

const STATUS_BADGE_STYLES: Record<LineageIntegrityStatus, string> = {
  CURRENT: 'border-emerald-800/70 text-emerald-300 bg-emerald-950/30',
  STALE: 'border-amber-700/70 text-amber-300 bg-amber-950/30',
  COMPROMISED: 'border-rose-800/80 text-rose-300 bg-rose-950/40',
};

const STATUS_LABELS: Record<LineageIntegrityStatus, string> = {
  CURRENT: 'ÍNTEGRO',
  STALE: 'OBSOLETO',
  COMPROMISED: 'COMPROMETIDO',
};

const FINDING_LABELS: Record<string, string> = {
  STALE_REVOKED_SOURCE: 'Fonte revogada',
  STALE_DISCARDED_SOURCE: 'Fonte descartada',
  STALE_QUARANTINED_SOURCE: 'Fonte em quarentena',
  STALE_SUPERSEDED_SOURCE: 'Fonte substituída',
  STALE_VERSION_DRIFT: 'Desvio de versão',
  MISSING_PROVENANCE: 'Proveniência ausente',
  SYNTHETIC_CONTAMINATION: 'Contaminação sintética',
};

function integrityIcon(status: LineageIntegrityStatus) {
  if (status === 'CURRENT') {
    return <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />;
  }
  if (status === 'STALE') {
    return <AlertTriangle className="w-3.5 h-3.5 text-amber-400" aria-hidden="true" />;
  }
  return <ShieldAlert className="w-3.5 h-3.5 text-rose-400" aria-hidden="true" />;
}

export function LineageProvenancePanel({
  dossier,
  viewerClearanceLevel,
  onSelectArtifact,
  onSelectNode,
}: LineageProvenancePanelProps) {
  const maxAllowedRank = useMemo(
    () => parseClearanceRank(viewerClearanceLevel ?? dossier.clearance_ceiling),
    [viewerClearanceLevel, dossier.clearance_ceiling],
  );

  const lineageGraph = useMemo(() => buildLineageFromDossier(dossier), [dossier]);
  const [selectedTargetId, setSelectedTargetId] = useState<string>(lineageGraph.targetId);
  const [inspectedNodeId, setInspectedNodeId] = useState<string>(lineageGraph.targetId);

  const nodeMap = useMemo(() => {
    const map = new Map<string, NormalizedLineageNode>();
    for (const node of lineageGraph.nodes) {
      map.set(node.nodeId, node);
    }
    return map;
  }, [lineageGraph.nodes]);

  const effectiveTargetId = nodeMap.has(selectedTargetId) ? selectedTargetId : lineageGraph.targetId;
  const effectiveInspectedId = nodeMap.has(inspectedNodeId) ? inspectedNodeId : effectiveTargetId;

  const fullReport = useMemo(
    () => traceLineageChain(effectiveTargetId, lineageGraph.nodes, lineageGraph.edges),
    [effectiveTargetId, lineageGraph.nodes, lineageGraph.edges],
  );

  const redactedReport = useMemo(
    () => redactLineageReportForClearance(fullReport, lineageGraph.nodes, maxAllowedRank),
    [fullReport, lineageGraph.nodes, maxAllowedRank],
  );

  const layers = useMemo(
    () => computeUpstreamLayers(effectiveTargetId, lineageGraph.nodes, lineageGraph.edges),
    [effectiveTargetId, lineageGraph.nodes, lineageGraph.edges],
  );

  const inspectedNode = nodeMap.get(effectiveInspectedId) ?? null;
  const inspectedIsRedacted =
    inspectedNode !== null && inspectedNode.classificationRank > maxAllowedRank;

  const impactedConclusions = useMemo(() => {
    if (!inspectedNode) return [];
    return findImpactedConclusions(inspectedNode.nodeId, lineageGraph.nodes, lineageGraph.edges);
  }, [inspectedNode, lineageGraph.nodes, lineageGraph.edges]);

  const handleInspectNode = (nodeId: string) => {
    setInspectedNodeId(nodeId);
    const node = nodeMap.get(nodeId);
    if (!node || node.classificationRank > maxAllowedRank) return;
    if (node.linkedArtifactId && onSelectArtifact) {
      onSelectArtifact(node.linkedArtifactId);
    }
    if (node.linkedNodeId && onSelectNode) {
      onSelectNode(node.linkedNodeId);
    }
  };

  return (
    <section
      data-testid="lineage-provenance-panel"
      aria-label="Linhagem de dados e proveniência"
      className="border border-[#1c1f24] rounded bg-[#0c0e11] text-[10px] overflow-hidden"
    >
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 border-b border-[#1c1f24] bg-[#14161a]">
        <div className="flex items-center gap-2 min-w-0">
          <GitMerge className="w-3.5 h-3.5 text-[#c9a24b] shrink-0" aria-hidden="true" />
          <span className="font-mono font-semibold text-zinc-100 truncate">
            Linhagem &amp; Proveniência — {dossier.title}
          </span>
          <span className="px-1.5 py-0.5 text-[8.5px] font-mono border border-[#2a2f37] bg-[#0e1014] text-zinc-400 rounded whitespace-nowrap">
            CLIENT-SIDE · TD-14.L1
          </span>
        </div>
        <div className="flex items-center gap-2 font-mono">
          <span
            data-testid="lineage-integrity-badge"
            className={`inline-flex items-center gap-1 px-2 py-0.5 text-[9px] border rounded ${STATUS_BADGE_STYLES[redactedReport.integrityStatus]}`}
          >
            {integrityIcon(redactedReport.integrityStatus)}
            {STATUS_LABELS[redactedReport.integrityStatus]}
          </span>
          <span className="inline-flex items-center gap-1 px-1.5 py-0.5 text-[8.5px] border border-[#2a2f37] text-zinc-300 bg-[#0e1014] rounded">
            <ShieldCheck className="w-3 h-3 text-[#c9a24b]" aria-hidden="true" />
            Tecto: {CLASSIFICATION_LABELS[redactedReport.effectiveClassificationRank] ?? 'SECRETO'}
          </span>
        </div>
      </div>

      {/* Target selector & summary bar */}
      <div className="grid grid-cols-1 md:grid-cols-12 gap-2 px-3 py-2 border-b border-[#1c1f24] bg-[#0f1115]">
        <label className="md:col-span-6 flex items-center gap-2 font-mono text-zinc-400">
          <span className="shrink-0">Alvo:</span>
          <select
            data-testid="lineage-target-select"
            value={effectiveTargetId}
            onChange={(e) => {
              setSelectedTargetId(e.target.value);
              setInspectedNodeId(e.target.value);
            }}
            className="w-full min-w-0 px-2 py-1 bg-[#0b0c0f] border border-[#232730] rounded text-zinc-200 font-mono text-[9.5px] focus:outline-none focus:border-[#c9a24b]"
          >
            {lineageGraph.nodes.map((node) => (
              <option key={node.nodeId} value={node.nodeId}>
                [{NODE_TYPE_LABELS[node.nodeType] ?? node.nodeType}]{' '}
                {node.classificationRank > maxAllowedRank ? '[REDACTADO]' : node.label}
              </option>
            ))}
          </select>
        </label>
        <div className="md:col-span-6 flex flex-wrap items-center justify-start md:justify-end gap-3 font-mono text-[9px] text-zinc-400">
          <span>
            Montante: <strong className="text-zinc-200">{fullReport.upstreamIds.length}</strong>
          </span>
          <span>
            Profundidade: <strong className="text-zinc-200">{redactedReport.maxDepth}</strong>
          </span>
          <span>
            Achados: <strong className="text-zinc-200">{redactedReport.findings.length}</strong>
          </span>
          {redactedReport.redactedNodeCount > 0 && (
            <span
              data-testid="lineage-redacted-count"
              className="inline-flex items-center gap-1 text-[#e0bd6d]"
            >
              <Lock className="w-3 h-3" aria-hidden="true" />
              {redactedReport.redactedNodeCount} redactado(s)
            </span>
          )}
        </div>
      </div>

      {/* Main 3-column layout: Layers | Findings | Node Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-12 divide-y lg:divide-y-0 lg:divide-x divide-[#1c1f24]">
        {/* Upstream Layers */}
        <div className="lg:col-span-5 p-2.5 space-y-2 max-h-[260px] overflow-auto sinse-scroll">
          <div className="font-mono text-[9px] uppercase tracking-wider text-zinc-400">
            Cadeia a montante ({layers.length} camada{layers.length === 1 ? '' : 's'})
          </div>
          {layers.map((layer) => (
            <div key={layer.depth} className="space-y-1">
              <div className="font-mono text-[8.5px] text-zinc-500">
                Nível {layer.depth} {layer.depth === 0 ? '(alvo)' : '(dependência)'}
              </div>
              <div className="space-y-1">
                {layer.nodeIds.map((nid) => {
                  const node = nodeMap.get(nid);
                  if (!node) return null;
                  const hidden = node.classificationRank > maxAllowedRank;
                  const selected = nid === effectiveInspectedId;
                  return (
                    <button
                      key={nid}
                      type="button"
                      onClick={() => handleInspectNode(nid)}
                      className={`w-full text-left px-2 py-1.5 border rounded transition-colors cursor-pointer ${
                        selected
                          ? 'border-[#c9a24b] bg-[#c9a24b]/10 text-zinc-100'
                          : 'border-[#1c1f24] bg-[#0e1014] hover:border-[#2e3440] text-zinc-300'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2 font-mono text-[8.5px]">
                        <span className="text-[#e0bd6d]">
                          {NODE_TYPE_LABELS[node.nodeType] ?? node.nodeType}
                        </span>
                        <span className="text-zinc-500">
                          v{node.version} · {node.status}
                        </span>
                      </div>
                      <div className="truncate text-[9.5px] mt-0.5">
                        {hidden ? '[REDACTADO — acima da credenciação]' : node.label}
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </div>

        {/* Staleness & Integrity Findings */}
        <div className="lg:col-span-4 p-2.5 space-y-2 max-h-[260px] overflow-auto sinse-scroll">
          <div className="font-mono text-[9px] uppercase tracking-wider text-zinc-400">
            Alertas de obsolescência &amp; integridade
          </div>
          {redactedReport.findings.length === 0 ? (
            <div className="p-2.5 border border-emerald-900/50 bg-emerald-950/20 rounded text-emerald-300 font-mono text-[9px]">
              Nenhuma obsolescência, revogação ou contaminação sintética detectada nesta cadeia.
            </div>
          ) : (
            <ul className="space-y-1.5" data-testid="lineage-findings-list">
              {redactedReport.findings.map((finding, idx) => (
                <li
                  key={`${finding.code}-${idx}`}
                  className={`p-2 border rounded space-y-1 ${
                    finding.severity === 'COMPROMISED'
                      ? 'border-rose-900/70 bg-rose-950/25'
                      : 'border-amber-900/70 bg-amber-950/25'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 font-mono text-[8.5px]">
                    <span
                      className={
                        finding.severity === 'COMPROMISED' ? 'text-rose-300' : 'text-amber-300'
                      }
                    >
                      {FINDING_LABELS[finding.code] ?? finding.code}
                    </span>
                    <span className="text-zinc-500">{finding.code}</span>
                  </div>
                  <p className="text-[9px] text-zinc-300 leading-snug">{finding.detail}</p>
                  <div className="font-mono text-[8px] text-zinc-500 break-all">
                    {finding.path.join(' → ')}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>

        {/* Selected Node Inspector */}
        <div className="lg:col-span-3 p-2.5 space-y-2 max-h-[260px] overflow-auto sinse-scroll bg-[#0a0b0e]">
          <div className="font-mono text-[9px] uppercase tracking-wider text-zinc-400">
            Inspecção do nó
          </div>
          {inspectedNode === null ? (
            <div className="text-zinc-500 font-mono text-[9px]">Selecione um nó.</div>
          ) : inspectedIsRedacted ? (
            <div
              data-testid="lineage-inspector-redacted"
              className="p-2.5 border border-[#c9a24b]/40 bg-[#c9a24b]/10 rounded text-[#e0bd6d] space-y-1"
            >
              <div className="flex items-center gap-1.5 font-mono text-[9px] font-semibold">
                <Lock className="w-3 h-3" aria-hidden="true" />
                Acesso restringido
              </div>
              <p className="text-[9px] text-zinc-300 leading-snug">
                Nó classificado acima do tecto autorizado (
                {CLASSIFICATION_LABELS[maxAllowedRank] ?? 'SECRETO'}). Metadados ocultados.
              </p>
            </div>
          ) : (
            <dl className="space-y-1.5 font-mono text-[9px]">
              <div>
                <dt className="text-zinc-500">Tipo / Estado</dt>
                <dd className="text-zinc-200">
                  {NODE_TYPE_LABELS[inspectedNode.nodeType] ?? inspectedNode.nodeType} ·{' '}
                  {inspectedNode.status}
                </dd>
              </div>
              <div>
                <dt className="text-zinc-500">Origem</dt>
                <dd className="text-zinc-200">{inspectedNode.origin}</dd>
              </div>
              <div>
                <dt className="text-zinc-500">Referência da fonte</dt>
                <dd className="text-zinc-200 break-all">
                  {inspectedNode.sourceRef || '— (não indicada)'}
                </dd>
              </div>
              <div>
                <dt className="text-zinc-500">Classificação</dt>
                <dd className="text-zinc-200">
                  {CLASSIFICATION_LABELS[inspectedNode.classificationRank] ?? 'SECRETO'}
                </dd>
              </div>
              <div>
                <dt className="text-zinc-500">Versão</dt>
                <dd className="text-zinc-200">v{inspectedNode.version}</dd>
              </div>
              {inspectedNode.provenanceDate && (
                <div>
                  <dt className="text-zinc-500">Data de proveniência</dt>
                  <dd className="text-zinc-200">{inspectedNode.provenanceDate}</dd>
                </div>
              )}
              <div>
                <dt className="text-zinc-500">Conclusões impactadas</dt>
                <dd className="text-zinc-200">{impactedConclusions.length}</dd>
              </div>
            </dl>
          )}
        </div>
      </div>

      {/* Footer: canonical SHA-256 digest */}
      <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-1.5 border-t border-[#1c1f24] bg-[#111317] font-mono text-[8.5px] text-zinc-500">
        <span>Origens: {redactedReport.origins.join(', ') || '—'}</span>
        <span data-testid="lineage-digest-sha256" className="truncate max-w-full">
          SHA-256: {redactedReport.digestSha256}
        </span>
      </div>
    </section>
  );
}
