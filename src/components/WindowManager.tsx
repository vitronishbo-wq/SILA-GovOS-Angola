import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type PointerEvent as ReactPointerEvent,
} from 'react';
import {
  ChevronDown,
  ChevronRight,
  FileText,
  FolderOpen,
  Maximize2,
  Minimize2,
  Minus,
  RefreshCw,
  ShieldAlert,
  SlidersHorizontal,
  Upload,
  X,
} from 'lucide-react';
import { ApiError, apiClient } from '../api/client';
import { AccessControlView, useAccessControl } from './AccessControl';
import { AuditServiceView } from './AuditService';
import { ConnectorsPanel } from './ConnectorsPanel';
import { DossiersWorkspacePanel } from './DossiersWorkspacePanel';
import { GeoSituationalPanel } from './GeoSituationalPanel';
import {
  OBJECT_STORAGE_STATUS,
  SearchWindowBody,
  classifyDocumentOrigin,
  describeDocumentOrigin,
  partitionDocumentsByOrigin,
  type DocumentAssociationState,
  type DocumentOriginState,
} from './SearchWindowBody';
import { SystemStatusView } from './SystemStatus';
import type { DocumentRecord, MediaAssetRecord, OperationalWindow } from '../types/sinse';

export { SearchWindowBody };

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
  onOpenWindow?: (type: OperationalWindow['type'], payload?: OperationalWindow['payload']) => void;
}

const MIN_WIDTH = 300;
const MIN_HEIGHT = 200;

export function formatMediaLoadError(
  err: unknown,
): { status: number | null; code: string | null; message: string } {
  if (err instanceof ApiError) {
    const status = err.status;
    const code = err.code ?? null;
    if (status === 401) {
      return {
        status,
        code,
        message: `Sessão inválida ou expirada (HTTP 401${code ? ` · ${code}` : ''}): ${err.message}`,
      };
    }
    if (status === 403) {
      return {
        status,
        code,
        message: `Acesso negado à listagem multimédia (HTTP 403${code ? ` · ${code}` : ''}): ${err.message}`,
      };
    }
    if (status === 503 || code === 'STORAGE_UNAVAILABLE') {
      return {
        status: status || 503,
        code: code ?? 'STORAGE_UNAVAILABLE',
        message: `Serviço multimédia indisponível (HTTP ${status || 503} · ${code ?? 'STORAGE_UNAVAILABLE'}): ${err.message}`,
      };
    }
    return {
      status,
      code,
      message: `Falha ao listar activos multimédia (HTTP ${status}${code ? ` · ${code}` : ''}): ${err.message}`,
    };
  }
  return {
    status: null,
    code: 'NETWORK_OR_UNEXPECTED_ERROR',
    message:
      err instanceof Error
        ? `Falha inesperada ou de rede ao listar activos multimédia: ${err.message}`
        : 'Falha inesperada ou de rede ao listar activos multimédia.',
  };
}

function formatMediaKindLabel(asset: MediaAssetRecord): string {
  if (asset.mediaKind === 'IMAGE') return 'IMAGEM';
  if (asset.mediaKind === 'audio') return 'ÁUDIO';
  if (asset.mediaKind === 'VIDEO') return 'VÍDEO';
  return 'PDF';
}

function formatMediaSummary(asset: MediaAssetRecord): string {
  const kind = formatMediaKindLabel(asset);
  const sha = `sha256:${asset.sha256.slice(0, 12)}`;
  if (asset.mediaKind === 'IMAGE' && asset.imageMetadata) {
    return `${kind} · ${asset.imageMetadata.width}x${asset.imageMetadata.height} px · ${asset.storageStatus} · OCR: ${asset.ocrStatus ?? asset.extractionStatus} · ${sha}`;
  }
  if (asset.mediaKind === 'audio' && asset.audioMetadata) {
    const dur = asset.audioMetadata.durationSeconds !== null ? `${asset.audioMetadata.durationSeconds} s` : '—';
    return `${kind} · ${dur} · ${asset.storageStatus} · TRANSCRIÇÃO: ${asset.transcriptionStatus ?? asset.extractionStatus} · ${sha}`;
  }
  if (asset.mediaKind === 'VIDEO' && asset.videoMetadata) {
    const res =
      asset.videoMetadata.width !== null && asset.videoMetadata.height !== null
        ? `${asset.videoMetadata.width}x${asset.videoMetadata.height} px`
        : '—';
    return `${kind} · ${res} · ${asset.storageStatus} · OCR/TRANSCRIÇÃO: NOT_CONFIGURED · ${sha}`;
  }
  return `${kind} · ${asset.pageCount} pág. · ${asset.storageStatus} · ${asset.extractionStatus} · ${sha}`;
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
  const { authenticated, hasPermission } = useAccessControl();
  const canReadRemote = authenticated && hasPermission('documents:read');
  const canIngestMedia = authenticated && hasPermission('media:ingest');

  const [showProperties, setShowProperties] = useState(true);
  const [docName, setDocName] = useState<string | null>(initialName ?? null);
  const [docContent, setDocContent] = useState<string | null>(initialContent ?? null);
  const [docMeta, setDocMeta] = useState<Record<string, string>>(initialMetadata ?? {});
  const [docOrigin, setDocOrigin] = useState<DocumentOriginState | null>(
    initialContent !== undefined ? 'local-temp' : null,
  );
  const [docBadge, setDocBadge] = useState<string | null>(null);
  const [availableDocs, setAvailableDocs] = useState<DocumentRecord[]>([]);
  const [docsLoading, setDocsLoading] = useState(false);
  const [docsError, setDocsError] = useState<string | null>(null);
  const [docsErrorStatus, setDocsErrorStatus] = useState<number | null>(null);
  const [docsErrorCode, setDocsErrorCode] = useState<string | null>(null);
  const [docsSourceConnected, setDocsSourceConnected] = useState(false);
  const [docsBadge, setDocsBadge] = useState<string | null>(null);
  const [docsStorageStatus, setDocsStorageStatus] = useState<string>(OBJECT_STORAGE_STATUS);
  const [fileError, setFileError] = useState<string | null>(null);
  const [mediaAssets, setMediaAssets] = useState<MediaAssetRecord[]>([]);
  const [mediaLoading, setMediaLoading] = useState(false);
  const [mediaLoaded, setMediaLoaded] = useState(false);
  const [mediaError, setMediaError] = useState<string | null>(null);
  const [mediaErrorStatus, setMediaErrorStatus] = useState<number | null>(null);
  const [mediaErrorCode, setMediaErrorCode] = useState<string | null>(null);
  const [activeMedia, setActiveMedia] = useState<MediaAssetRecord | null>(null);
  const [mediaBusy, setMediaBusy] = useState(false);
  const [mediaNotice, setMediaNotice] = useState<string | null>(null);

  const fileInputRef = useRef<HTMLInputElement>(null);
  const mediaInputRef = useRef<HTMLInputElement>(null);
  const listSeqRef = useRef(0);
  const mediaSeqRef = useRef(0);
  const docOriginRef = useRef<DocumentOriginState | null>(docOrigin);
  docOriginRef.current = docOrigin;

  const loadDocuments = useCallback(async () => {
    if (!canReadRemote) return;
    const seq = ++listSeqRef.current;
    setDocsLoading(true);
    setDocsError(null);
    setDocsErrorStatus(null);
    setDocsErrorCode(null);
    try {
      const res = await apiClient.listDocuments('', 'all');
      if (seq !== listSeqRef.current) return;
      setAvailableDocs(res.items);
      setDocsSourceConnected(res.sourceConnected === true);
      setDocsBadge(res.sourceBadge ?? null);
      setDocsStorageStatus(res.objectStorageStatus?.trim() || OBJECT_STORAGE_STATUS);
    } catch (err) {
      if (seq !== listSeqRef.current) return;
      setAvailableDocs([]);
      setDocsSourceConnected(false);
      setDocsBadge(null);
      setDocsStorageStatus(OBJECT_STORAGE_STATUS);
      setDocsErrorStatus(err instanceof ApiError ? err.status : null);
      setDocsErrorCode(err instanceof ApiError ? (err.code ?? null) : null);
      setDocsError(
        err instanceof Error
          ? err.message
          : 'Falha ao carregar o índice documental.',
      );
    } finally {
      if (seq === listSeqRef.current) {
        setDocsLoading(false);
      }
    }
  }, [canReadRemote]);

  const loadMediaAssets = useCallback(async () => {
    if (!canReadRemote) return;
    const seq = ++mediaSeqRef.current;
    setMediaLoading(true);
    setMediaError(null);
    setMediaErrorStatus(null);
    setMediaErrorCode(null);
    try {
      const mediaRes = await apiClient.listMediaAssets();
      if (seq !== mediaSeqRef.current) return;
      const items = Array.isArray(mediaRes?.data) ? mediaRes.data : [];
      setMediaAssets(items);
      setMediaLoaded(true);
    } catch (err) {
      if (seq !== mediaSeqRef.current) return;
      const formatted = formatMediaLoadError(err);
      // Preserva o último estado válido de mediaAssets em caso de falha na actualização.
      setMediaErrorStatus(formatted.status);
      setMediaErrorCode(formatted.code);
      setMediaError(formatted.message);
    } finally {
      if (seq === mediaSeqRef.current) {
        setMediaLoading(false);
      }
    }
  }, [canReadRemote]);

  const refreshAll = useCallback(() => {
    void Promise.all([loadDocuments(), loadMediaAssets()]);
  }, [loadDocuments, loadMediaAssets]);

  useEffect(() => {
    if (!canReadRemote) {
      listSeqRef.current += 1;
      mediaSeqRef.current += 1;
      setAvailableDocs([]);
      setDocsSourceConnected(false);
      setDocsBadge(null);
      setDocsStorageStatus(OBJECT_STORAGE_STATUS);
      setDocsError(null);
      setDocsErrorStatus(null);
      setDocsErrorCode(null);
      setDocsLoading(false);
      setMediaAssets([]);
      setMediaLoading(false);
      setMediaLoaded(false);
      setMediaError(null);
      setMediaErrorStatus(null);
      setMediaErrorCode(null);
      setActiveMedia(null);
      setMediaNotice(null);
      if (docOriginRef.current === 'persisted' || docOriginRef.current === 'demo') {
        setDocName(null);
        setDocContent(null);
        setDocMeta({});
        setDocOrigin(null);
        setDocBadge(null);
      }
      return () => {
        listSeqRef.current += 1;
        mediaSeqRef.current += 1;
      };
    }

    if (initialContent !== undefined) {
      return () => {
        listSeqRef.current += 1;
        mediaSeqRef.current += 1;
      };
    }

    refreshAll();
    return () => {
      listSeqRef.current += 1;
      mediaSeqRef.current += 1;
    };
  }, [canReadRemote, initialContent, refreshAll]);

  const openRemoteDocument = (doc: DocumentRecord) => {
    const origin = classifyDocumentOrigin({
      isLocalFile: false,
      sourceConnected: docsSourceConnected,
      isSynthetic: doc.isSynthetic,
    });
    setFileError(null);
    setMediaNotice(null);
    setActiveMedia(null);
    setDocName(doc.title);
    setDocContent(doc.content);
    setDocOrigin(origin);
    setDocBadge(origin === 'demo' ? (doc.sourceBadge ?? docsBadge ?? 'DADOS FICTÍCIOS') : null);
    setDocMeta({
      Proveniência: doc.provenance,
      Referência: doc.sourceRef,
      Entidade: `${doc.entityType} (${doc.entityRef})`,
      Classificação: doc.classification,
      Actualizado: doc.updatedAt,
    });
  };

  const openMediaAsset = (asset: MediaAssetRecord) => {
    setFileError(null);
    setActiveMedia(asset);
    setDocName(asset.filename);
    const img = asset.imageMetadata;
    const aud = asset.audioMetadata;
    const vid = asset.videoMetadata;
    const exifEntries = img?.exif ? Object.entries(img.exif) : [];
    const joinedText = asset.pages
      .map((p) => `--- Página ${p.pageNumber} ---\n${p.text.trimEnd()}`)
      .join('\n\n');
    if (asset.mediaKind === 'IMAGE' && img) {
      const exifText =
        exifEntries.length > 0
          ? exifEntries.map(([k, v]) => `${k}: ${String(v)}`).join('\n')
          : 'EXIF: ausente';
      setDocContent(
        [
          `Formato verificado: ${img.format} (${img.mimeType})`,
          `Dimensões: ${img.width}x${img.height} px · Cor: ${img.colorMode ?? '—'} · Páginas: ${img.pageCount}`,
          `OCR: ${asset.ocrStatus ?? asset.extractionStatus} (${asset.errorCode ?? 'OCR_ENGINE_NOT_CONFIGURED'})`,
          '',
          'Metadados EXIF sanitizados:',
          exifText,
        ].join('\n'),
      );
    } else if (asset.mediaKind === 'VIDEO' && vid) {
      setDocContent(
        [
          `Formato verificado: ${vid.format} (${vid.mimeType})`,
          `Resolução: ${vid.width !== null && vid.height !== null ? `${vid.width}x${vid.height} px` : '—'} · FPS: ${vid.frameRate ?? '—'} · Duração: ${vid.durationSeconds !== null ? `${vid.durationSeconds} s` : '—'}`,
          `Codecs: vídeo=${vid.videoCodec ?? '—'} · áudio=${vid.audioCodec ?? '—'} · Streams: ${vid.streamCount ?? '—'}`,
          `Transcrição: ${asset.transcriptionStatus ?? asset.extractionStatus} (${asset.errorCode ?? 'TRANSCRIPTION_ENGINE_NOT_CONFIGURED'})`,
          `OCR: ${asset.ocrStatus ?? 'NOT_CONFIGURED'} (OCR_ENGINE_NOT_CONFIGURED)`,
          `Segmentos: ${asset.segments?.length ?? 0}`,
        ].join('\n'),
      );
    } else if (asset.mediaKind === 'audio' && aud) {
      setDocContent(
        [
          `Formato verificado: ${aud.format} (${aud.mimeType})`,
          `Duração: ${aud.durationSeconds !== null ? `${aud.durationSeconds} s` : '—'} · Taxa: ${aud.sampleRateHz !== null ? `${aud.sampleRateHz} Hz` : '—'} · Canais: ${aud.channels ?? '—'}`,
          `Codec: ${aud.codec ?? '—'} · Bitrate: ${aud.bitrateKbps !== null ? `${aud.bitrateKbps} kbps` : '—'}`,
          `Transcrição: ${asset.transcriptionStatus ?? asset.extractionStatus} (${asset.errorCode ?? 'TRANSCRIPTION_ENGINE_NOT_CONFIGURED'})`,
          `Segmentos: ${asset.segments?.length ?? 0}`,
        ].join('\n'),
      );
    } else {
      setDocContent(
        asset.pages.length > 0 && asset.extractedCharCount > 0
          ? joinedText
          : asset.errorDetail ?? 'Sem texto extraído disponível para este documento.',
      );
    }
    setDocOrigin(asset.storageStatus === 'PERSISTED' ? 'persisted' : 'local-temp');
    setDocBadge(asset.storageBadge);
    setDocMeta({
      Asset: asset.assetId,
      Tipo: asset.mediaKind ?? 'PDF',
      Armazenamento: `${asset.storageStatus} (${asset.storageBackend})`,
      Origem: asset.assetOrigin,
      SHA256: asset.sha256,
      Tamanho: `${asset.byteSize} bytes`,
      ...(img
        ? {
            Imagem: `${img.format} ${img.width}x${img.height} (${img.colorMode ?? '—'}, ${img.pageCount} pág.)`,
            EXIF: exifEntries.length > 0 ? `${exifEntries.length} campo(s) sanitizado(s)` : 'ausente',
            OCR: asset.ocrStatus ?? asset.extractionStatus,
          }
        : {}),
      ...(vid
        ? {
            Vídeo: `${vid.format} ${vid.width !== null && vid.height !== null ? `${vid.width}x${vid.height}` : '—'} (${vid.videoCodec ?? '—'}${vid.audioCodec ? ` + ${vid.audioCodec}` : ''})`,
            Duração: vid.durationSeconds !== null ? `${vid.durationSeconds} s` : '—',
            FPS: vid.frameRate !== null ? String(vid.frameRate) : '—',
            Streams: vid.streamCount !== null ? String(vid.streamCount) : '—',
            Transcrição: asset.transcriptionStatus ?? asset.extractionStatus,
            OCR: asset.ocrStatus ?? 'NOT_CONFIGURED',
          }
        : {}),
      ...(aud
        ? {
            Áudio: `${aud.format} (${aud.codec ?? '—'}, ${aud.sampleRateHz !== null ? `${aud.sampleRateHz} Hz` : '—'}, ${aud.channels ?? '—'} ch)`,
            Duração: aud.durationSeconds !== null ? `${aud.durationSeconds} s` : '—',
            Bitrate: aud.bitrateKbps !== null ? `${aud.bitrateKbps} kbps` : '—',
            Transcrição: asset.transcriptionStatus ?? asset.extractionStatus,
          }
        : {}),
      Extractor: `${asset.extractorName}@${asset.extractorVersion} (${asset.extractorMode})`,
      Extracção: asset.extractionStatus,
      Tarefa: `${asset.jobId ?? '—'} (${asset.jobStatus ?? '—'})`,
      Terminado: asset.finishedAt ?? '—',
    });
  };

  const handleIngestMediaFile = async (file: File | undefined) => {
    if (!file) return;
    setFileError(null);
    setMediaNotice(null);
    if (!canIngestMedia) {
      setFileError('Sem permissão media:ingest para recepção controlada de ficheiro multimédia / documento.');
      return;
    }
    if (file.size > 10 * 1024 * 1024) {
      setFileError(`"${file.name}": limite máximo de recepção controlada é 10 MB.`);
      return;
    }
    setMediaBusy(true);
    try {
      const buffer = await file.arrayBuffer();
      const bytes = new Uint8Array(buffer);
      let binary = '';
      const chunkSize = 0x8000;
      for (let i = 0; i < bytes.length; i += chunkSize) {
        binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
      }
      const contentBase64 = btoa(binary);
      const res = await apiClient.ingestMediaPdf({
        filename: file.name,
        contentBase64,
        assetOrigin: 'ORIGINAL',
        classificationRank: 1,
      });
      const record = res.data;
      setMediaAssets((prev) => {
        const filtered = prev.filter((item) => item.assetId !== record.assetId);
        return [record, ...filtered];
      });
      setMediaLoaded(true);
      setMediaError(null);
      setMediaErrorStatus(null);
      setMediaErrorCode(null);
      setMediaNotice(
        record.deduplicated
          ? `Duplicado SHA-256 deduplicado (${record.assetId}). Nenhum blob duplicado foi gravado.`
          : `Ficheiro multimédia / documento recebido (${record.assetId}) · ${record.storageBadge}.`,
      );
      openMediaAsset(record);
    } catch (err) {
      const msg =
        err instanceof ApiError
          ? `Recepção recusada (HTTP ${err.status}${err.code ? ` · ${err.code}` : ''}): ${err.message}`
          : err instanceof Error
            ? err.message
            : 'Falha ao enviar ficheiro multimédia / documento para recepção controlada.';
      setFileError(msg);
    } finally {
      setMediaBusy(false);
    }
  };

  const handleOpenLocalFile = (file: File | undefined) => {
    if (!file) return;
    setFileError(null);
    setMediaNotice(null);
    setActiveMedia(null);
    if (file.size > 1024 * 1024) {
      setFileError(`"${file.name}": limite máximo de leitura local é 1 MB.`);
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result !== 'string') {
        setFileError(`"${file.name}": formato de conteúdo não suportado para leitura textual.`);
        return;
      }
      setDocName(file.name);
      setDocContent(reader.result);
      setDocOrigin('local-temp');
      setDocBadge(null);
      setDocMeta({
        Ficheiro: file.name,
        Tamanho: `${file.size} bytes`,
        Modificado: new Date(file.lastModified).toLocaleString('pt-AO', { hour12: false }),
      });
    };
    reader.onerror = () => {
      setFileError(`Não foi possível ler o ficheiro "${file.name}".`);
    };
    reader.readAsText(file, 'utf-8');
  };

  const clearOpenDocument = () => {
    setDocContent(null);
    setDocName(null);
    setDocMeta({});
    setDocOrigin(null);
    setDocBadge(null);
    setActiveMedia(null);
    setMediaNotice(null);
    setFileError(null);
  };

  const associationState: DocumentAssociationState =
    docContent !== null ? 'associated' : 'unassociated';
  const activeOriginMeta = docOrigin ? describeDocumentOrigin(docOrigin) : null;
  const partitionedDocs = partitionDocumentsByOrigin<DocumentRecord>(
    availableDocs,
    docsSourceConnected,
  );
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

        {canIngestMedia && (
          <button
            type="button"
            disabled={mediaBusy}
            onClick={() => mediaInputRef.current?.click()}
            title="Recepção controlada de ficheiro multimédia / documento (PDF, Imagem, Áudio, Vídeo)"
            aria-label="Receber ficheiro multimédia ou documento controlado"
            className="w-7 h-7 flex items-center justify-center rounded text-zinc-500 hover:text-amber-300 hover:bg-zinc-800/50 transition-colors cursor-pointer disabled:opacity-40"
          >
            <Upload className="w-3.5 h-3.5" strokeWidth={1.6} aria-hidden="true" />
          </button>
        )}

        <input
          ref={mediaInputRef}
          type="file"
          accept="application/pdf,.pdf,image/jpeg,.jpg,.jpeg,image/png,.png,image/webp,.webp,image/tiff,.tif,.tiff,audio/wav,.wav,audio/mpeg,.mp3,audio/ogg,.ogg,audio/flac,.flac,audio/mp4,.m4a,video/mp4,.mp4,video/webm,.webm,video/x-matroska,.mkv,video/quicktime,.mov"
          className="hidden"
          onChange={(e) => {
            void handleIngestMediaFile(e.target.files?.[0]);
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

              <div className="mt-2 grid grid-cols-[120px_1fr] gap-y-1 gap-x-2 text-[11px]">
                <span className="text-zinc-500">Associação</span>
                <span className={associationState === 'associated' ? 'text-zinc-200' : 'text-zinc-400'}>
                  {associationState === 'associated' ? 'Associado' : 'Sem documento associado'}
                </span>

                <span className="text-zinc-500">Origem / Leitura</span>
                <span
                  className={
                    activeOriginMeta?.tone === 'persisted'
                      ? 'font-mono text-emerald-300'
                      : activeOriginMeta?.tone === 'local-temp'
                        ? 'font-mono text-sky-300'
                        : activeOriginMeta?.tone === 'demo'
                          ? 'font-mono text-[#e0bd6d]'
                          : 'font-mono text-zinc-500'
                  }
                >
                  {activeOriginMeta ? activeOriginMeta.label : '—'}
                </span>

                <span className="text-zinc-500">Persistência</span>
                <span className="text-zinc-400">
                  {activeOriginMeta ? activeOriginMeta.persistenceNote : '—'}
                </span>

                <span className="text-zinc-500">Armazenamento</span>
                <span className="font-mono text-zinc-500">{docsStorageStatus}</span>

                {Object.entries(docMeta).map(([key, value]) => (
                  <div key={key} className="contents">
                    <span className="text-zinc-500">{key}</span>
                    <span className="text-zinc-300 font-mono truncate">{value}</span>
                  </div>
                ))}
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

          {fileError && (
            <div
              role="alert"
              className="p-2 border border-red-900/60 bg-[#1a1314] rounded text-[11px] text-red-300"
            >
              {fileError}
            </div>
          )}

          {docContent === null ? (
            <div className="pt-2 space-y-4 max-w-2xl">
              <div className="space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-zinc-400">
                    <FileText className="w-4 h-4 text-zinc-500" aria-hidden="true" />
                    <h3 className="text-sm font-medium text-zinc-200">Leitura documental</h3>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      disabled={docsLoading || mediaLoading || !canReadRemote}
                      onClick={refreshAll}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] text-zinc-300 bg-[#17191f] hover:bg-zinc-800 disabled:opacity-50 disabled:cursor-not-allowed border border-[#2c3038] rounded transition-colors cursor-pointer"
                    >
                      <RefreshCw
                        className={`w-3 h-3 ${docsLoading || mediaLoading ? 'animate-spin' : ''}`}
                        aria-hidden="true"
                      />
                      <span>Actualizar</span>
                    </button>
                    {canIngestMedia && (
                      <button
                        type="button"
                        disabled={mediaBusy}
                        onClick={() => mediaInputRef.current?.click()}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] text-amber-200 bg-amber-950/40 hover:bg-amber-900/50 disabled:opacity-50 border border-amber-700/50 rounded transition-colors cursor-pointer"
                      >
                        <Upload className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>{mediaBusy ? 'A processar ficheiro multimédia…' : 'Receber ficheiro'}</span>
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => fileInputRef.current?.click()}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] text-zinc-200 bg-zinc-800/80 hover:bg-zinc-700/80 border border-[#343944] rounded transition-colors cursor-pointer"
                    >
                      <FolderOpen className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Abrir ficheiro local</span>
                    </button>
                  </div>
                </div>
                <p className="text-xs text-zinc-500 leading-relaxed">
                  Seleccione um registo documental, envie um ficheiro multimédia (<span className="font-mono">PDF</span>, <span className="font-mono">Imagem</span>, <span className="font-mono">Áudio</span> ou <span className="font-mono">Vídeo</span>) pela recepção controlada efémera (<span className="font-mono">EPHEMERAL</span>) ou abra um ficheiro de texto temporário apenas em memória do navegador. Motores de OCR e transcrição permanecem não configurados (<span className="font-mono">NOT_CONFIGURED</span>).
                </p>
              </div>

              {!canReadRemote && (
                <div className="p-2.5 border border-[#2c3038] bg-[#14161b] rounded text-[11px] text-zinc-400">
                  Sem permissão <span className="font-mono text-zinc-300">documents:read</span> para consultar o índice documental do backend. A leitura local temporária continua disponível em memória.
                </div>
              )}

              {canReadRemote && docsLoading && (
                <p className="text-[11px] font-mono text-zinc-500">A carregar índice documental…</p>
              )}

              {canReadRemote && !docsLoading && docsError && (
                <div
                  role="alert"
                  className="p-2.5 border border-red-900/60 bg-[#1a1314] rounded space-y-2 text-[11px] font-mono text-red-300"
                >
                  <p>
                    {docsErrorStatus === 503 || docsErrorCode === 'STORAGE_UNAVAILABLE'
                      ? `Indisponibilidade da fonte documental (HTTP ${docsErrorStatus ?? 503} · ${docsErrorCode ?? 'STORAGE_UNAVAILABLE'}): ${docsError}`
                      : docsErrorStatus === 401 || docsErrorStatus === 403
                        ? `Acesso negado (HTTP ${docsErrorStatus}): ${docsError}`
                        : `Erro ao consultar índice documental: ${docsError}`}
                  </p>
                  <button
                    type="button"
                    disabled={docsLoading}
                    onClick={() => void loadDocuments()}
                    className="px-2 py-0.5 text-[10px] border border-red-800/70 bg-red-950/40 hover:bg-red-950/70 rounded cursor-pointer disabled:opacity-50"
                  >
                    Tentar novamente
                  </button>
                </div>
              )}

              {canReadRemote && !docsLoading && !docsError && availableDocs.length === 0 && (
                <p className="text-[11px] font-mono text-zinc-500 border border-[#23262c] bg-[#14161b] rounded p-2.5">
                  Sem documentos registados na fonte documental activa.
                </p>
              )}

              {mediaNotice && (
                <div className="p-2 border border-amber-700/40 bg-amber-950/20 rounded text-[11px] font-mono text-amber-200">
                  {mediaNotice}
                </div>
              )}

              {canReadRemote && mediaLoading && mediaAssets.length === 0 && (
                <p
                  data-testid="media-loading-state"
                  className="text-[11px] font-mono text-zinc-500"
                >
                  A carregar activos multimédia…
                </p>
              )}

              {canReadRemote && mediaError && (
                <div
                  role="alert"
                  data-testid="media-error-state"
                  className="p-2.5 border border-red-900/60 bg-[#1a1314] rounded space-y-2 text-[11px] font-mono text-red-300"
                >
                  <p>
                    {mediaErrorStatus === 401
                      ? 'Não autenticado'
                      : mediaErrorStatus === 403
                        ? 'Sem autorização'
                        : mediaErrorStatus === 503 || mediaErrorCode === 'STORAGE_UNAVAILABLE'
                          ? 'Serviço indisponível'
                          : 'Erro de listagem'}{' '}
                    — {mediaError}
                  </p>
                  {mediaAssets.length > 0 && (
                    <p className="text-[10px] text-amber-200/80">
                      Último estado válido preservado ({mediaAssets.length} activo(s) em memória).
                    </p>
                  )}
                  <button
                    type="button"
                    disabled={mediaLoading}
                    onClick={() => void loadMediaAssets()}
                    className="px-2 py-0.5 text-[10px] border border-red-800/70 bg-red-950/40 hover:bg-red-950/70 rounded cursor-pointer disabled:opacity-50"
                  >
                    Tentar novamente
                  </button>
                </div>
              )}

              {canReadRemote && !mediaLoading && !mediaError && mediaLoaded && mediaAssets.length === 0 && (
                <p
                  data-testid="media-empty-state"
                  className="text-[11px] font-mono text-zinc-500 border border-[#23262c] bg-[#14161b] rounded p-2.5"
                >
                  Sem activos multimédia em recepção controlada.
                </p>
              )}

              {canReadRemote && mediaAssets.length > 0 && (
                <section
                  data-testid="media-assets-list"
                  className="p-3 border border-amber-700/35 bg-[#181510] rounded space-y-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono border-b border-amber-700/25 pb-1.5">
                    <span className="text-amber-200 font-medium">
                      Activos multimédia em recepção controlada ({mediaAssets.length})
                    </span>
                    <div className="flex items-center gap-1.5">
                      {mediaLoading && (
                        <span className="text-[9px] text-zinc-400">A actualizar…</span>
                      )}
                      <span className="px-1.5 py-0.5 text-[9px] border border-amber-600/50 text-amber-300 bg-amber-950/40 rounded">
                        RECEPÇÃO EFÉMERA (NÃO PERSISTIDA)
                      </span>
                    </div>
                  </div>
                  <ul className="divide-y divide-[#2c2519]">
                    {mediaAssets.map((asset) => (
                      <li key={asset.assetId} className="py-2 flex items-start justify-between gap-3">
                        <div className="min-w-0 space-y-0.5">
                          <button
                            type="button"
                            onClick={() => openMediaAsset(asset)}
                            className="text-left text-xs font-medium text-zinc-200 hover:text-amber-300 transition-colors cursor-pointer"
                          >
                            {asset.filename}
                          </button>
                          <p className="text-[10px] font-mono text-zinc-400 truncate">
                            {formatMediaSummary(asset)}
                          </p>
                        </div>
                        <div className="flex flex-wrap items-center justify-end gap-1 shrink-0">
                          <span className="px-1 py-0.5 text-[9px] font-mono border border-amber-600/50 text-amber-300 bg-amber-950/40 rounded">
                            {asset.storageStatus === 'EPHEMERAL'
                              ? 'RECEPÇÃO EFÉMERA (NÃO PERSISTIDA)'
                              : asset.storageStatus}
                          </span>
                          {asset.isSynthetic && (
                            <span className="px-1 py-0.5 text-[9px] font-mono border border-[#c9a24b]/40 text-[#e0bd6d] bg-[#c9a24b]/10 rounded">
                              FICTÍCIO
                            </span>
                          )}
                        </div>
                      </li>
                    ))}
                  </ul>
                </section>
              )}

              {canReadRemote && !docsLoading && !docsError && partitionedDocs.operational.length > 0 && (
                <section className="space-y-2">
                  <div className="flex items-center justify-between text-[10px] font-mono text-emerald-300/90 border-b border-emerald-900/40 pb-1">
                    <span>Documentos persistidos ({partitionedDocs.operational.length})</span>
                    <span className="text-[9px] text-zinc-500">Fonte ligada · metadados</span>
                  </div>
                  <ul className="divide-y divide-[#1c1f24]">
                    {partitionedDocs.operational.map((doc) => (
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
                        <span className="px-1 py-0.5 text-[9px] font-mono border border-emerald-700/50 text-emerald-300 bg-emerald-950/30 rounded shrink-0">
                          Persistido
                        </span>
                      </li>
                    ))}
                  </ul>
                </section>
              )}

              {canReadRemote && !docsLoading && !docsError && partitionedDocs.demo.length > 0 && (
                <section className="p-3 border border-[#c9a24b]/35 bg-[#191610] rounded space-y-2">
                  <div className="space-y-1 border-b border-[#c9a24b]/25 pb-2">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono">
                      <span className="text-[#e0bd6d] font-medium">
                        Modo Demonstração — DADOS FICTÍCIOS ({partitionedDocs.demo.length})
                      </span>
                      <span className="px-1.5 py-0.5 text-[9px] border border-[#c9a24b]/40 text-[#e0bd6d] bg-[#c9a24b]/10 rounded">
                        {docsBadge ?? 'DADOS FICTÍCIOS'} · Não persistido
                      </span>
                    </div>
                    <p className="text-[10px] text-amber-200/75 leading-snug">
                      Estes registos sintéticos (fixtures/seed_angola_demo.json) são carregados em modo de demonstração quando não existe fonte operacional ligada e nunca são tratados como documentos persistidos.
                    </p>
                  </div>
                  <ul className="divide-y divide-[#2e291d]">
                    {partitionedDocs.demo.map((doc) => (
                      <li key={doc.id} className="py-2 flex items-start justify-between gap-3">
                        <div className="min-w-0 space-y-0.5">
                          <button
                            type="button"
                            onClick={() => openRemoteDocument(doc)}
                            className="text-left text-xs font-medium text-zinc-200 hover:text-[#e0bd6d] transition-colors cursor-pointer"
                          >
                            {doc.title}
                          </button>
                          <p className="text-[11px] text-zinc-400 truncate">{doc.excerpt}</p>
                        </div>
                        <span className="px-1 py-0.5 text-[9px] font-mono border border-[#c9a24b]/40 text-[#e0bd6d] bg-[#c9a24b]/10 rounded shrink-0">
                          {doc.sourceBadge ?? 'DADOS FICTÍCIOS'}
                        </span>
                      </li>
                    ))}
                  </ul>
                </section>
              )}
            </div>
          ) : (
            <article className="space-y-4 max-w-2xl">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2 min-w-0">
                  <h2 className="text-lg font-semibold text-zinc-100 break-words">{docName}</h2>
                  {activeMedia ? (
                    <>
                      <span
                        data-testid="media-storage-badge"
                        className={`px-1.5 py-0.5 text-[9px] font-mono border rounded ${
                          activeMedia.storageStatus === 'PERSISTED'
                            ? 'border-emerald-700/50 text-emerald-300 bg-emerald-950/30'
                            : 'border-amber-600/50 text-amber-300 bg-amber-950/40'
                        }`}
                      >
                        {activeMedia.storageStatus === 'EPHEMERAL'
                          ? 'RECEPÇÃO EFÉMERA (NÃO PERSISTIDA)'
                          : activeMedia.storageStatus === 'PERSISTED'
                            ? 'PERSISTIDO'
                            : 'ARMAZENAMENTO INDISPONÍVEL'}
                      </span>
                      {activeMedia.isSynthetic && (
                        <span className="px-1.5 py-0.5 text-[9px] font-mono border border-[#c9a24b]/40 text-[#e0bd6d] bg-[#c9a24b]/10 rounded">
                          FICTÍCIO
                        </span>
                      )}
                      {(activeMedia.ocrStatus === 'NOT_CONFIGURED' ||
                        ((activeMedia.mediaKind === 'IMAGE' || activeMedia.mediaKind === 'VIDEO') &&
                          activeMedia.extractionStatus === 'NOT_CONFIGURED')) && (
                        <span
                          data-testid="media-ocr-badge"
                          className="px-1.5 py-0.5 text-[9px] font-mono border border-zinc-500 text-zinc-200 bg-zinc-800/80 rounded"
                        >
                          OCR: NOT_CONFIGURED
                        </span>
                      )}
                      {(activeMedia.transcriptionStatus === 'NOT_CONFIGURED' ||
                        ((activeMedia.mediaKind === 'audio' || activeMedia.mediaKind === 'VIDEO') &&
                          activeMedia.extractionStatus === 'NOT_CONFIGURED')) && (
                        <span
                          data-testid="media-transcription-badge"
                          className="px-1.5 py-0.5 text-[9px] font-mono border border-zinc-500 text-zinc-200 bg-zinc-800/80 rounded"
                        >
                          TRANSCRIÇÃO: NOT_CONFIGURED
                        </span>
                      )}
                      {activeMedia.extractionBadges.map((b) => (
                        <span
                          key={b}
                          className="px-1.5 py-0.5 text-[9px] font-mono border border-zinc-600 text-zinc-300 bg-zinc-800/70 rounded"
                        >
                          {b}
                        </span>
                      ))}
                    </>
                  ) : (
                    activeOriginMeta && (
                      <span
                        className={`px-1.5 py-0.5 text-[9px] font-mono border rounded ${
                          activeOriginMeta.tone === 'persisted'
                            ? 'border-emerald-700/50 text-emerald-300 bg-emerald-950/30'
                            : activeOriginMeta.tone === 'local-temp'
                              ? 'border-sky-700/50 text-sky-300 bg-sky-950/30'
                              : 'border-[#c9a24b]/40 text-[#e0bd6d] bg-[#c9a24b]/10'
                        }`}
                      >
                        {activeOriginMeta.tone === 'demo'
                          ? (docBadge ?? 'DADOS FICTÍCIOS · NÃO PERSISTIDO')
                          : activeOriginMeta.shortLabel}
                      </span>
                    )
                  )}
                </div>
                <button
                  type="button"
                  onClick={clearOpenDocument}
                  className="text-[11px] text-zinc-400 hover:text-zinc-100 cursor-pointer shrink-0"
                >
                  Voltar à lista
                </button>
              </div>
              {activeMedia && (
                <div
                  data-testid="media-promotion-gates"
                  className="p-2.5 border border-amber-700/35 bg-[#181510] rounded space-y-2 text-[11px]"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 text-amber-200 font-mono text-[10px]">
                      <ShieldAlert className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                      <span>
                        Requisitos de promoção —{' '}
                        {activeMedia.promotionReadiness?.promotionAllowed
                          ? 'ELEGÍVEL'
                          : `BLOQUEADO (${activeMedia.promotionReadiness?.primaryBlocker ?? activeMedia.promotionBlockedReason ?? 'PROMOTION_REQUIRES_PERSISTED_STORAGE'})`}
                      </span>
                    </span>
                    <span className="px-1.5 py-0.5 text-[9px] font-mono border border-amber-600/40 text-amber-300 bg-amber-950/40 rounded">
                      LEITURA DO SERVIDOR
                    </span>
                  </div>
                  {activeMedia.promotionReadiness?.gates &&
                  activeMedia.promotionReadiness.gates.length > 0 ? (
                    <ul className="space-y-1 border-t border-amber-700/20 pt-2">
                      {activeMedia.promotionReadiness.gates.map((gate) => (
                        <li
                          key={gate.id}
                          className="flex flex-wrap items-start justify-between gap-2 text-[10px] font-mono"
                        >
                          <div className="min-w-0">
                            <span className="text-zinc-200">{gate.label}</span>
                            {gate.detail && (
                              <p className="text-[9px] text-zinc-400">{gate.detail}</p>
                            )}
                          </div>
                          <span
                            className={`px-1 py-0.5 text-[9px] border rounded shrink-0 ${
                              gate.ok
                                ? 'border-emerald-700/50 text-emerald-300 bg-emerald-950/30'
                                : 'border-red-800/60 text-red-300 bg-red-950/30'
                            }`}
                          >
                            {gate.ok ? 'OK' : `BLOQUEADO · ${gate.code ?? 'PENDENTE'}`}
                          </span>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="text-[10px] font-mono text-amber-200/80 border-t border-amber-700/20 pt-1.5">
                      Bloqueio activo: {activeMedia.promotionBlockedReason ?? 'PROMOTION_REQUIRES_PERSISTED_STORAGE'}.
                    </p>
                  )}
                  {mediaNotice && (
                    <p className="text-[10px] font-mono text-zinc-300">{mediaNotice}</p>
                  )}
                  {activeMedia.errorCode && (
                    <p className="text-[10px] font-mono text-amber-300">
                      Estado de extracção: {activeMedia.extractionStatus} ({activeMedia.errorCode})
                    </p>
                  )}
                </div>
              )}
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
  onOpenWindow,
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
                <SearchWindowBody
                  initialQuery={win.payload?.initialQuery}
                  initialTab={win.payload?.initialSearchTab}
                  initialCorrelationKeys={win.payload?.initialCorrelationKeys}
                  initialEntityType={win.payload?.initialEntityType}
                  initialEntityRef={win.payload?.initialEntityRef}
                  onOpenWindow={onOpenWindow}
                />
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
                  <ConnectorsPanel onOpenWindow={onOpenWindow} />
                </div>
              )}
              {win.type === 'workspace' && (
                <div className="h-full flex flex-col overflow-auto sinse-scroll p-2.5" data-window="GothamWorkspaceWindow">
                  <DossiersWorkspacePanel
                    defaultExpanded
                    initialDossierId={win.payload?.initialDossierId}
                    initialCorrelationContext={win.payload?.correlationContext}
                    onOpenWindow={onOpenWindow}
                  />
                </div>
              )}
              {win.type === 'geo' && (
                <div className="h-full flex flex-col overflow-hidden" data-window="GeoSituationalWindow">
                  <GeoSituationalPanel onOpenWindow={onOpenWindow} />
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
