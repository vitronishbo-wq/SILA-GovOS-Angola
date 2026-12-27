import { useEffect, useRef, useState, type PointerEvent as ReactPointerEvent } from 'react';
import {
  ChevronDown,
  ChevronRight,
  FileText,
  FolderOpen,
  Maximize2,
  Minimize2,
  Minus,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import { apiClient } from '../api/client';
import { AccessControlView } from './AccessControl';
import { AuditServiceView } from './AuditService';
import { ConnectorsPanel } from './ConnectorsPanel';
import { DossiersWorkspacePanel } from './DossiersWorkspacePanel';
import { SearchWindowBody } from './SearchWindowBody';
import { SystemStatusView } from './SystemStatus';
import type { DocumentRecord, OperationalWindow } from '../types/sinse';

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
}

const MIN_WIDTH = 300;
const MIN_HEIGHT = 200;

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
