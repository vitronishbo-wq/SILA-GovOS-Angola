import { useEffect, useState } from 'react';
import { Clock, Pause, Play, RotateCcw } from 'lucide-react';
import {
  formatTimelineDateUtc,
  isTimelineWindowFiltered,
  normalizeTimelineWindow,
  stepPlaybackBucketIndex,
  type TimelineHistogram,
  type TimelineWindowState,
} from '../geo/timeline';

export interface GeoTimelineBarProps {
  histogram: TimelineHistogram;
  windowState: TimelineWindowState;
  onChangeWindow: (next: TimelineWindowState) => void;
  onResetWindow: () => void;
  visibleCount: number;
  totalCount: number;
}

const PLAYBACK_INTERVAL_MS = 950;

export function GeoTimelineBar({
  histogram,
  windowState,
  onChangeWindow,
  onResetWindow,
  visibleCount,
  totalCount,
}: GeoTimelineBarProps) {
  const [playing, setPlaying] = useState(false);

  const bucketCount = histogram.buckets.length;
  const norm = normalizeTimelineWindow(windowState, bucketCount);
  const filtered = isTimelineWindowFiltered(norm, histogram);
  const canPlay = bucketCount > 1;

  // Stop playback honestly when histogram shrinks or disappears.
  useEffect(() => {
    if (!canPlay && playing) {
      setPlaying(false);
    }
  }, [canPlay, playing]);

  useEffect(() => {
    if (!playing || !canPlay) return;
    const timer = window.setInterval(() => {
      const nextIdx = stepPlaybackBucketIndex(norm.endIndex, bucketCount);
      if (nextIdx === null) {
        setPlaying(false);
        return;
      }
      onChangeWindow({
        startIndex: nextIdx,
        endIndex: nextIdx,
        includeUndated: norm.includeUndated,
      });
    }, PLAYBACK_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [playing, canPlay, norm.endIndex, norm.includeUndated, bucketCount, onChangeWindow]);

  const activeStartLabel =
    bucketCount > 0 ? formatTimelineDateUtc(histogram.buckets[norm.startIndex].startMs) : '—';
  const activeEndLabel =
    bucketCount > 0 ? formatTimelineDateUtc(histogram.buckets[norm.endIndex].endMs) : '—';

  const handleTogglePlay = () => {
    if (!canPlay) return;
    if (playing) {
      setPlaying(false);
      return;
    }
    // Start from bucket 0 if currently showing the full range or positioned on the final bucket.
    const atEnd = norm.startIndex === bucketCount - 1 && norm.endIndex === bucketCount - 1;
    const isFull = norm.startIndex === 0 && norm.endIndex === bucketCount - 1;
    if (isFull || atEnd) {
      onChangeWindow({
        startIndex: 0,
        endIndex: 0,
        includeUndated: norm.includeUndated,
      });
    }
    setPlaying(true);
  };

  const handleBucketClick = (index: number) => {
    setPlaying(false);
    const isSameSingle = norm.startIndex === index && norm.endIndex === index;
    if (isSameSingle) {
      onResetWindow();
      return;
    }
    onChangeWindow({
      startIndex: index,
      endIndex: index,
      includeUndated: norm.includeUndated,
    });
  };

  const handleStartChange = (raw: number) => {
    setPlaying(false);
    const nextStart = Math.max(0, Math.min(raw, norm.endIndex));
    onChangeWindow({
      startIndex: nextStart,
      endIndex: norm.endIndex,
      includeUndated: norm.includeUndated,
    });
  };

  const handleEndChange = (raw: number) => {
    setPlaying(false);
    const nextEnd = Math.min(bucketCount - 1, Math.max(raw, norm.startIndex));
    onChangeWindow({
      startIndex: norm.startIndex,
      endIndex: nextEnd,
      includeUndated: norm.includeUndated,
    });
  };

  const handleReset = () => {
    setPlaying(false);
    onResetWindow();
  };

  return (
    <div
      data-testid="timemap-bar"
      className="shrink-0 px-3 py-2 border-b border-[#23262c] bg-[#11141a] space-y-1.5"
    >
      {/* Compact control row */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5 min-w-0">
          <span className="inline-flex items-center gap-1 text-[11px] font-medium text-zinc-200">
            <Clock className="w-3.5 h-3.5 text-[#c9a24b] shrink-0" aria-hidden="true" />
            <span>Linha Temporal</span>
          </span>

          {bucketCount > 0 ? (
            <span
              data-testid="timemap-window-label"
              className="px-1.5 py-0.5 text-[10px] font-mono border border-[#2c313c] bg-[#161920] text-[#e0bd6d] rounded whitespace-nowrap"
            >
              {activeStartLabel === activeEndLabel
                ? activeStartLabel
                : `${activeStartLabel} → ${activeEndLabel}`}
            </span>
          ) : (
            <span
              data-testid="timemap-no-timestamps"
              className="px-1.5 py-0.5 text-[10px] font-mono border border-[#2c313c] bg-[#161920] text-zinc-400 rounded whitespace-nowrap"
            >
              Sem datas válidas nos registos
            </span>
          )}

          <span className="text-[10px] font-mono text-zinc-400 whitespace-nowrap">
            {visibleCount}/{totalCount} no mapa · {histogram.datedCount} c/ data
            {histogram.undatedCount > 0 ? ` · ${histogram.undatedCount} s/ data` : ''}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {histogram.undatedCount > 0 && (
            <label className="inline-flex items-center gap-1 px-1.5 py-0.5 text-[10px] font-mono text-zinc-300 border border-[#2b303a] bg-[#161920] rounded cursor-pointer select-none">
              <input
                type="checkbox"
                data-testid="timemap-include-undated-toggle"
                checked={norm.includeUndated}
                onChange={(e) => {
                  setPlaying(false);
                  onChangeWindow({
                    startIndex: norm.startIndex,
                    endIndex: norm.endIndex,
                    includeUndated: e.target.checked,
                  });
                }}
                className="accent-[#c9a24b] cursor-pointer"
              />
              <span>Incluir s/ data</span>
            </label>
          )}

          {canPlay && (
            <button
              type="button"
              data-testid="timemap-play-btn"
              onClick={handleTogglePlay}
              aria-label={playing ? 'Pausar linha temporal' : 'Reproduzir linha temporal'}
              className="min-h-[24px] inline-flex items-center gap-1 px-2 py-0.5 text-[10px] font-mono text-zinc-200 bg-[#171a22] hover:bg-zinc-800 border border-[#2d323e] rounded cursor-pointer"
            >
              {playing ? (
                <>
                  <Pause className="w-3 h-3 text-[#e0bd6d]" aria-hidden="true" />
                  <span>Pausar</span>
                </>
              ) : (
                <>
                  <Play className="w-3 h-3 text-[#e0bd6d]" aria-hidden="true" />
                  <span>Reproduzir</span>
                </>
              )}
            </button>
          )}

          {filtered && (
            <button
              type="button"
              data-testid="timemap-reset-btn"
              onClick={handleReset}
              aria-label="Repor período completo"
              className="min-h-[24px] inline-flex items-center gap-1 px-2 py-0.5 text-[10px] font-mono text-zinc-300 hover:text-zinc-100 bg-[#171a22] hover:bg-zinc-800 border border-[#2d323e] rounded cursor-pointer"
            >
              <RotateCcw className="w-3 h-3" aria-hidden="true" />
              <span>Repor</span>
            </button>
          )}
        </div>
      </div>

      {/* Histogram + dual range sliders */}
      {bucketCount > 0 && (
        <div className="space-y-1">
          <div
            data-testid="timemap-histogram"
            role="group"
            aria-label="Distribuição temporal de registos"
            className="flex items-end gap-[2px] h-9 px-1 py-0.5 border border-[#1f232b] bg-[#0c0e12] rounded"
          >
            {histogram.buckets.map((bucket) => {
              const inWindow =
                bucket.index >= norm.startIndex && bucket.index <= norm.endIndex;
              const ratio =
                histogram.maxBucketCount > 0
                  ? bucket.totalCount / histogram.maxBucketCount
                  : 0;
              const heightPct = bucket.totalCount > 0 ? Math.max(18, Math.round(ratio * 100)) : 6;
              const hasSynthetic = bucket.syntheticCount > 0;
              return (
                <button
                  key={bucket.index}
                  type="button"
                  onClick={() => handleBucketClick(bucket.index)}
                  title={`${bucket.label}: ${bucket.totalCount} registo(s)${hasSynthetic ? ' (inclui sintéticos)' : ''}`}
                  aria-label={`${bucket.label}: ${bucket.totalCount} registos`}
                  aria-pressed={inWindow && (norm.startIndex === bucket.index && norm.endIndex === bucket.index)}
                  className="flex-1 min-w-[4px] h-full flex items-end justify-center cursor-pointer group focus:outline-none focus-visible:ring-1 focus-visible:ring-[#c9a24b]"
                >
                  <svg
                    viewBox="0 0 10 100"
                    preserveAspectRatio="none"
                    aria-hidden="true"
                    className="w-full h-full block"
                  >
                    <rect
                      x={0}
                      y={100 - heightPct}
                      width={10}
                      height={heightPct}
                      rx={1}
                      className={`transition-colors ${
                        bucket.totalCount === 0
                          ? 'fill-zinc-800/60'
                          : inWindow
                            ? hasSynthetic
                              ? 'fill-[#e0bd6d]/85 group-hover:fill-[#f0d592]'
                              : 'fill-[#c9a24b]/80 group-hover:fill-[#e0bd6d]'
                            : 'fill-zinc-700/55 group-hover:fill-zinc-500/70'
                      }`}
                    />
                  </svg>
                </button>
              );
            })}
          </div>

          {canPlay && (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[10px] font-mono text-zinc-400">
              <label className="flex items-center gap-2 min-w-0">
                <span className="shrink-0 w-10">Início</span>
                <input
                  type="range"
                  data-testid="timemap-start-slider"
                  min={0}
                  max={bucketCount - 1}
                  step={1}
                  value={norm.startIndex}
                  onChange={(e) => handleStartChange(Number(e.target.value))}
                  aria-label="Data inicial da linha temporal"
                  className="flex-1 min-w-0 accent-[#c9a24b] cursor-pointer"
                />
                <span className="shrink-0 tabular-nums text-zinc-300">{activeStartLabel}</span>
              </label>

              <label className="flex items-center gap-2 min-w-0">
                <span className="shrink-0 w-10">Fim</span>
                <input
                  type="range"
                  data-testid="timemap-end-slider"
                  min={0}
                  max={bucketCount - 1}
                  step={1}
                  value={norm.endIndex}
                  onChange={(e) => handleEndChange(Number(e.target.value))}
                  aria-label="Data final da linha temporal"
                  className="flex-1 min-w-0 accent-[#c9a24b] cursor-pointer"
                />
                <span className="shrink-0 tabular-nums text-zinc-300">{activeEndLabel}</span>
              </label>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
