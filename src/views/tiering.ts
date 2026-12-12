import { icon } from "../icons.ts";
import {
  L,
  getLang,
  translateScopeOrAdvice,
  translateTierAnalysis,
} from "../i18n.ts";
import {
  canStart,
  canWrite,
  devCacheKindBadge,
  devEnvSnippet,
  devStackBadge,
  escape as e,
  findCompanionDrive,
  formatUntouchedDays,
  isWriteLocked,
  slcPressureBadge,
  tierCategoryBadge,
  tierScoreBadge,
} from "../ui.ts";
import type {
  AppState,
  DevWorkspaceAnalysis,
  Disk,
  Job,
  SmartTierSummary,
  TierAnalysis,
  TierCandidate,
  TierMoveRecord,
} from "../types";
import {
  active,
  date,
  fmt,
  fmtBytes,
  fmtVolume,
  jobProgress,
  optBtn,
  pill,
} from "./helpers.ts";

export interface SmartTierCardProps {
  d: Disk;
  selectedLetter: string;
  sysLive: boolean;
  diskVolOk: boolean;
  state: AppState | null;
  tierAnalysis: TierAnalysis | null;
  tierAnalyzing: boolean;
  tierTransferring: boolean;
  tierMoves: TierMoveRecord[];
  activeTierJob: Job | null;
  pending: boolean;
}

export interface DevWorkspaceCardProps {
  d: Disk;
  selectedLetter: string;
  sysLive: boolean;
  diskVolOk: boolean;
  state: AppState | null;
  devAnalysis: DevWorkspaceAnalysis | null;
  devScanning: boolean;
  devCleaning: boolean;
  tierTransferring: boolean;
  devCustomRoot: string;
  devFilter: "all" | "stale";
  pending: boolean;
}

export function mergedTierMoves(
  tierMoves: TierMoveRecord[],
  state: AppState | null,
  analysis: TierAnalysis | null = null,
): TierMoveRecord[] {
  const byId = new Map<string, TierMoveRecord>();
  for (const m of tierMoves) byId.set(m.id, m);
  for (const m of state?.tier_moves ?? []) {
    if (!byId.has(m.id)) byId.set(m.id, m);
  }
  for (const m of analysis?.active_moves ?? []) {
    if (!byId.has(m.id)) byId.set(m.id, m);
  }
  return Array.from(byId.values());
}

export function smartTierResultBanner(job: Job | null): string {
  if (!job || job.status !== "completed" || !job.repair_summary) return "";
  const rs = job.repair_summary as SmartTierSummary;
  const isSsdOpt = rs.mode === "ssd_extent_optimize";
  const extBefore = Number(rs.extents_before ?? 0);
  const extAfter = Number(rs.extents_after ?? 0);
  return `<div class="tier-job-banner" role="region" aria-label="${L("Akıllı katmanlama iş sonucu", "Smart tiering job result")}">
    <div class="tier-job-banner-head">
      <div class="inline-actions">
        ${icon("check")}
        <strong>${isSsdOpt ? L("SSD Akıllı Parça Temizliği + ReTrim Tamamlandı", "SSD Smart Extent Consolidation + ReTrim Completed") : L("HDD Dış-İz Hızlı Yerleşim Tamamlandı", "HDD Outer-Track Placement Completed")}</strong>
      </div>
      <div class="inline-actions">
        ${isSsdOpt ? pill(rs.retrim_ok ? "ReTrim ✓" : L("ReTrim Atlandı", "ReTrim Skipped"), rs.retrim_ok ? "ok" : "warning") : pill(L("ZBR Dış-İz", "ZBR Outer-Track"), "ok")}
      </div>
    </div>
    <div class="tier-metric-grid">
      <div><span>${isSsdOpt ? L("Toparlanan dosya", "Consolidated files") : L("Dış ize alınan dosya", "Outer-track files")}</span><strong>${fmt(isSsdOpt ? (rs.files_consolidated ?? 0) : (rs.files_placed_outer ?? 0))}</strong></div>
      <div><span>${L("Parça (Extent) azaltımı", "Extent reduction")}</span><strong class="mono">${fmt(extBefore)} → ${fmt(extAfter)}</strong></div>
      <div><span>${isSsdOpt ? L("Yazılan veri (2 GiB sınır)", "Data moved (2 GiB cap)") : L("Taşınan veri (4 GiB sınır)", "Data moved (4 GiB cap)")}</span><strong>${fmtBytes(isSsdOpt ? (rs.bytes_written ?? 0) : (rs.bytes_moved ?? 0))}</strong></div>
    </div>
    ${rs.scope ? `<p class="tier-job-scope">${e(translateScopeOrAdvice(rs.scope, getLang()))}</p>` : ""}
  </div>`;
}

export function smartTierCard({
  d,
  selectedLetter,
  sysLive,
  diskVolOk,
  state,
  tierAnalysis,
  tierAnalyzing,
  tierTransferring,
  tierMoves,
  activeTierJob,
  pending,
}: SmartTierCardProps): string {
  const lang = getLang();
  const isHdd = d.type.includes("HDD");
  const analysis =
    tierAnalysis &&
    tierAnalysis.disk_id === d.id &&
    (!selectedLetter || !tierAnalysis.letter || tierAnalysis.letter === selectedLetter)
      ? tierAnalysis
      : null;
  const companion = analysis
    ? analysis.companion
    : findCompanionDrive(state?.disks ?? [], d);
  const runningTier = active(activeTierJob);
  const canAnalyze =
    !pending && !tierAnalyzing && !tierTransferring && (state?.source === "replay" || !!selectedLetter);
  const headerPillText = isHdd
    ? companion
      ? L("HDD Dış-İz + SSD Terfi Hazır", "HDD Outer-Track + SSD Promote Ready", lang)
      : L("HDD Dış-İz Hazır", "HDD Outer-Track Ready", lang)
    : companion
      ? L("SSD → HDD Katmanlama Hazır", "SSD → HDD Tiering Ready", lang)
      : L("SSD Akıllı Bakım Hazır", "SSD Smart Maintenance Ready", lang);
  const subtitle = isHdd
    ? L(
        "SMART korumalı katmanlama motoru sık kullanılan parçalanmış dosyaları en hızlı dış ZBR izlerine yerleştirir ve sıcak klasörleri şeffaf NTFS Junction ile SSD'ye terfi ettirir.",
        "SMART-guarded tiering engine places frequently accessed fragmented files on fast outer ZBR tracks and promotes hot folders to SSD via transparent NTFS Junctions.",
        lang,
      )
    : L(
        "Klasik defrag yapmaz; aşırı parçalanmış (>50 parça) dosyaları temizler + ReTrim uygular ve kullanılmayan büyük dosya/klasörleri şeffaf Junction ile HDD'ye taşıyarak SSD SLC önbelleğini rahatlatır.",
        "Avoids traditional SSD defrag; consolidates only heavily fragmented (>50 extents) files + ReTrim and offloads cold folders to HDD via transparent Junctions to protect SLC cache.",
        lang,
      );

  const fillPct = analysis
    ? Math.max(0, Math.min(100, Number(analysis.fill_percent) || 0))
    : 0;
  const pressure = analysis
    ? slcPressureBadge(analysis.slc_pressure, !isHdd, lang)
    : null;
  const pressureCls =
    analysis?.slc_pressure === "high"
      ? "high"
      : analysis?.slc_pressure === "moderate"
        ? "moderate"
        : "low";
  const tTier = analysis ? translateTierAnalysis(analysis, fmtBytes, lang) : null;

  const candidateRow = (cand: TierCandidate) => {
    const cat = tierCategoryBadge(cand.category, cand.is_dir, lang);
    const sc = tierScoreBadge(
      cand.score,
      cand.recommended_direction || (isHdd ? "to_ssd" : "to_hdd"),
      lang,
    );
    const actionLabel = isHdd
      ? L(`SSD'ye Terfi Et (${fmtVolume(analysis?.companion?.letter)})`, `Promote to SSD (${fmtVolume(analysis?.companion?.letter)})`, lang)
      : L(`HDD'ye Taşı (${fmtVolume(analysis?.companion?.letter)})`, `Offload to HDD (${fmtVolume(analysis?.companion?.letter)})`, lang);
    const reason = tTier?.reasons.get(cand.id) ?? cand.reason_tr;
    return `<div class="tier-candidate-row">
      <div class="tier-cand-main">
        <div class="inline-actions">
          <strong>${e(cand.name)}</strong>
          ${pill(cat.label, cat.level)}
          ${pill(sc.label, sc.level)}
          ${cand.is_dir ? pill(L("NTFS Junction (Kısayol bozulmaz)", "NTFS Junction (Paths intact)", lang), "ok") : ""}
        </div>
        <small class="mono tier-cand-path">${e(cand.path)} · ${fmtBytes(cand.size_bytes)}${cand.is_dir && cand.file_count ? ` (${fmt(cand.file_count)} ${L("dosya", "files", lang)})` : ""} · ${e(formatUntouchedDays(cand.days_untouched, lang))}</small>
        ${reason ? `<p class="tier-cand-reason">${e(reason)}</p>` : ""}
      </div>
      <div class="tier-cand-action">
        ${
          analysis?.companion
            ? `<button type="button" class="button compact primary" data-tier-relocate="${e(cand.id)}" ${!diskVolOk || runningTier || tierTransferring ? "disabled" : ""}>${icon(isHdd ? "bolt" : "arrow")}<span>${e(actionLabel)}</span></button>`
            : pill(L("Hedef sürücü yok", "No target drive", lang))
        }
      </div>
    </div>`;
  };

  const activeMoves = mergedTierMoves(tierMoves, state, analysis);

  const analysisHtml = analysis
    ? `<div class="tier-analysis-panel">
        ${
          analysis.replay
            ? `<div class="mode-note">${icon("info")}<span>${e(L(analysis.summary_tr || analysis.slc_note_tr || "Kayıt modunda dosya sistemi taraması yapılamaz; canlı modda klasör ve parça analizi etkinleşir.", "Filesystem tiering scan is disabled in snapshot replay; switch to a live machine to analyze folders and extents.", lang))}</span></div>`
            : `<div class="tier-slc-strip">
                 <div class="tier-slc-top">
                   <div class="inline-actions">
                     <strong>${isHdd ? L("Bölüm Doluluğu & Parçalanma", "Volume Usage & Fragmentation", lang) : L("SLC Önbellek & Boş Alan", "SLC Cache & Free Space", lang)}</strong>
                     ${pressure ? pill(pressure.label, pressure.level) : ""}
                   </div>
                   <span class="mono tier-fill-label">${L(`%${fmt(fillPct, 1)} dolu`, `${fmt(fillPct, 1)}% full`, lang)}</span>
                 </div>
                 <div class="tier-fill-track" aria-hidden="true"><span class="${pressureCls}" style="width:${fillPct.toFixed(1)}%"></span></div>
                 <div class="tier-slc-metrics">
                   <div><span>${L("Boş / Toplam alan", "Free / Total", lang)}</span><strong>${fmtBytes(analysis.free_bytes)} / ${fmtBytes(analysis.size_bytes)}</strong></div>
                   <div><span>${L("Aşırı parçalanmış (&gt;50 parça)", "Heavily fragmented (&gt;50 ext)", lang)}</span><strong>${fmt(analysis.extreme_fragmented_count)} ${L("dosya", "files", lang)}${analysis.worst_extents ? ` · ${L("maks", "max", lang)} ${fmt(analysis.worst_extents)}` : ""}</strong></div>
                   <div><span>${isHdd ? L("Terfi adayı toplamı", "Promotion candidate pool", lang) : L("Kazanılabilir SSD alanı", "Reclaimable SSD space", lang)}</span><strong>${fmtBytes(analysis.total_reclaimable_bytes)}</strong></div>
                 </div>
                 ${tTier?.slcNote ? `<p class="tier-slc-note">${e(tTier.slcNote)}</p>` : ""}
               </div>
               ${
                 !analysis.companion
                   ? `<div class="mode-note">${icon("info")}<span>${
                       isHdd
                         ? L("SSD'ye terfi için en az 20 GiB boş alanı olan bağlı bir NTFS SSD bulunamadı; HDD Dış-İz Hızlı Yerleşim hemen kullanılabilir.", "No companion NTFS SSD with >=20 GiB free space found; HDD Outer-Track Placement is ready right now.", lang)
                         : L("Katmanlama için bağlı NTFS HDD bulunamadı; SSD Akıllı Parça Temizliği + ReTrim hemen kullanılabilir.", "No companion NTFS HDD detected; SSD Smart Extent Consolidation + ReTrim is ready right now.", lang)
                     }</span></div>`
                   : ""
               }
               ${
                 analysis.candidates.length
                   ? `<div class="tier-candidates-section">
                        <div class="tier-subhead">
                          <h3>${isHdd ? L("Sıcak Veri Adayları (HDD → SSD Terfi)", "Hot Data Candidates (HDD → SSD Promote)", lang) : L("Soğuk Veri Adayları (SSD → HDD Katmanlama)", "Cold Data Candidates (SSD → HDD Offload)", lang)}</h3>
                          <span class="small-count">${analysis.candidates.length}</span>
                        </div>
                        <div class="tier-candidate-list">${analysis.candidates.map(candidateRow).join("")}</div>
                      </div>`
                   : `<div class="mode-note">${icon("check")}<span>${e(tTier?.summary || (isHdd ? L("Bu bölümde SSD'ye terfi edilecek sıcak klasör tespit edilmedi.", "No hot folders detected for SSD promotion on this volume.", lang) : L("Bu bölümde taşınmaya uygun büyük soğuk dosya veya klasör tespit edilmedi.", "No large cold files or folders detected for offload on this volume.", lang)))}</span></div>`
               }`
        }
      </div>`
    : "";

  const movesHtml = activeMoves.length
    ? `<div class="tier-moves-section">
         <div class="tier-subhead">
           <h3>${L("Aktif Taşınmış Öğeler &amp; Geri Alma", "Active Relocated Items &amp; Rollback", lang)}</h3>
           <span class="small-count">${activeMoves.length}</span>
         </div>
         <div class="tier-move-list">${activeMoves
           .map((m) => {
             const label =
               m.source_path.split(/[\\/]/).filter(Boolean).pop() ||
               m.source_path;
             const rollbackLabel =
               m.direction === "to_ssd"
                 ? L("HDD'ye Geri Al", "Restore to HDD", lang)
                 : m.direction === "to_archive"
                   ? L("Orijinal Konuma Geri Al", "Restore Original Location", lang)
                   : L("SSD'ye Geri Al", "Restore to SSD", lang);
             return `<div class="tier-move-row">
               <div class="tier-move-main">
                 <div class="inline-actions">
                   <strong>${e(label)}</strong>
                   ${
                      m.direction === "to_ssd"
                        ? pill(L("HDD → SSD Terfi", "HDD → SSD Promote", lang), "ok")
                        : m.direction === "to_archive"
                          ? pill(L("Arşiv Junction", "Archive Junction", lang), "info")
                          : pill(L("SSD → HDD Katman", "SSD → HDD Tier", lang), "info")
                    }
                   ${m.junction_created ? pill("NTFS Junction", "ok") : ""}
                 </div>
                 <small class="mono tier-move-paths">${e(m.source_path)} → ${e(m.target_path)}</small>
                 <small class="muted">${fmtBytes(m.size_bytes)}${m.file_count ? ` · ${fmt(m.file_count)} ${L("dosya", "files", lang)}` : ""} · ${date(m.moved_at)}</small>
               </div>
               <div class="tier-move-action">
                 <button type="button" class="button compact quiet" data-tier-rollback="${e(m.id)}" ${!sysLive || tierTransferring ? "disabled" : ""}>${icon("reset")}<span>${e(rollbackLabel)}</span></button>
               </div>
             </div>`;
           })
           .join("")}</div>
       </div>`
    : "";

  return `<article class="card tiering-card" id="smart-tiering-card" aria-label="${L("Akıllı Depolama Katmanlama ve Optimizasyon", "Smart Storage Tiering & Optimization", lang)}">
    <div class="tier-head">
      <div class="tier-head-main">
        <div class="eyebrow">${icon("cpu")} ${L("DEPOLAMA KATMANLAMA MOTORU", "SMART STORAGE TIERING", lang)}</div>
        <h2>${L("Akıllı Depolama Katmanlama &amp; Optimizasyon", "Smart Storage Tiering &amp; Optimization", lang)}</h2>
      </div>
      ${pill(headerPillText, "ok")}
    </div>
    <p class="tier-desc">${e(subtitle)}</p>
    <div class="tier-actions">
      ${
        isHdd
          ? `<button type="button" class="button primary" data-tier-job="hdd_outer_optimize" ${!diskVolOk || runningTier || tierTransferring ? "disabled" : ""}>${icon("bolt")}<span>${L("HDD Dış-İz Hızlı Yerleşim", "HDD Outer-Track Placement", lang)}</span></button>
             <button type="button" class="button accent-outline" data-action="analyze-tiering" ${!canAnalyze ? "disabled" : ""}>${icon("search")}<span>${tierAnalyzing ? L("Analiz ediliyor…", "Analyzing…", lang) : L("Sıcak Veri & Parça Analizi", "Hot Data & Fragment Analysis", lang)}</span></button>`
          : `<button type="button" class="button primary" data-action="analyze-tiering" ${!canAnalyze ? "disabled" : ""}>${icon("search")}<span>${tierAnalyzing ? L("Analiz ediliyor…", "Analyzing…", lang) : L("Soğuk Veri & Parça Analizi", "Cold Data & Fragment Analysis", lang)}</span></button>
             <button type="button" class="button accent-outline" data-tier-job="ssd_extent_optimize" ${!diskVolOk || runningTier || tierTransferring ? "disabled" : ""}>${icon("bolt")}<span>${L("SSD Akıllı Parça Temizliği + ReTrim", "SSD Extent Consolidation + ReTrim", lang)}</span></button>`
      }
      ${
        companion
          ? `<span class="tier-companion-chip">${icon("folder")}<span>${L("Hedef:", "Target:", lang)} <b>${e(fmtVolume(companion.letter))}</b> (${e(companion.model)} · ${fmtBytes(companion.free_bytes)} ${L("boş", "free", lang)})</span></span>`
          : ""
      }
    </div>
    ${
      !diskVolOk && state?.source === "live"
        ? !state.admin
          ? `<p class="form-hint">${L("Klasör ve parça analizi yönetici yetkisi olmadan salt okunur çalışır; parça temizliği ve taşıma için sağ üstten “Yönetici olarak aç”a basın.", "Folder & extent analysis runs read-only without admin; click “Run as Admin” in the top bar for extent cleanup or relocation.", lang)}</p>`
          : isWriteLocked(state)
            ? `<p class="form-hint">${L("Salt-okunur koruma etkin. Parça temizliği ve taşıma için üst çubuktan yazma kilidini açın.", "Read-Only Guard is active. Unlock write mode in the top bar for extent cleanup or relocation.", lang)}</p>`
            : ""
        : ""
    }
    ${runningTier || (activeTierJob && activeTierJob.status !== "completed") ? jobProgress(activeTierJob) : ""}
    ${smartTierResultBanner(activeTierJob)}
    ${analysisHtml}
    ${movesHtml}
  </article>`;
}

export function devWorkspaceCard({
  d,
  selectedLetter,
  sysLive,
  diskVolOk,
  state,
  devAnalysis,
  devScanning,
  devCleaning,
  tierTransferring,
  devCustomRoot,
  devFilter,
  pending,
}: DevWorkspaceCardProps): string {
  const lang = getLang();
  const analysis =
    devAnalysis &&
    devAnalysis.disk_id === d.id &&
    (!selectedLetter || !devAnalysis.letter || devAnalysis.letter === selectedLetter)
      ? devAnalysis
      : null;
  const canScan =
    !pending &&
    !devScanning &&
    !devCleaning &&
    (state?.source === "replay" || !!selectedLetter);
  const busyNow = devScanning || devCleaning || tierTransferring || pending;
  const cleanOk = canWrite(state) && canStart(state, d) && !busyNow;
  const tuning = state?.windows?.system_tuning;
  const target = analysis?.offload_target ?? null;
  const visibleProjects = analysis
    ? devFilter === "stale"
      ? analysis.projects.filter((p) => p.stale)
      : analysis.projects
    : [];
  const staleCount = analysis ? analysis.projects.filter((p) => p.stale).length : 0;
  const envSnippet = devEnvSnippet(target?.letter || "D");

  const analysisHtml = analysis
    ? `<div class="dev-analysis-panel">
        ${
          analysis.replay
            ? `<div class="mode-note">${icon("info")}<span>${e(lang === "en" ? analysis.summary_en : analysis.summary_tr)}</span></div>`
            : `<div class="dev-summary-grid">
                 <div><span>${L("Yeniden Üretilebilir Yük", "Rebuildable Artifacts", lang)}</span><strong>${fmtBytes(analysis.total_artifact_bytes)}</strong><small>${L(`${fmtBytes(analysis.stale_artifact_bytes)} (14+ gün eski)`, `${fmtBytes(analysis.stale_artifact_bytes)} (14+ days old)`, lang)}</small></div>
                 <div><span>${L("Yerel LLM &amp; Paket Önbelleği", "Local LLM &amp; Pkg Caches", lang)}</span><strong>${fmtBytes(analysis.total_cache_bytes)}</strong><small>${fmt(analysis.global_caches.length)} ${L("konum", "locations", lang)}</small></div>
                 <div><span>${L("WSL2 / Docker VHDX", "WSL2 / Docker VHDX", lang)}</span><strong>${fmtBytes(analysis.total_vhdx_bytes)}</strong><small>${fmt(analysis.vhdx_files.length)} ${L("sanal disk", "virtual disks", lang)}</small></div>
               </div>
               <div class="dev-subsection">
                 <div class="tier-subhead">
                   <div class="inline-actions">
                     <h3>${L("Projeler &amp; Derleme Klasörleri", "Projects &amp; Build Artifacts", lang)}</h3>
                     <div class="cat-pills" role="group" aria-label="${L("Proje yaş filtresi", "Project age filter", lang)}">
                       <button type="button" class="button compact ${devFilter === "all" ? "selected" : "quiet"}" data-dev-filter="all">${L("Tümü", "All", lang)} (${analysis.projects.length})</button>
                       <button type="button" class="button compact ${devFilter === "stale" ? "selected" : "quiet"}" data-dev-filter="stale">${L("14+ Gün Eski", "14+ Days Old", lang)} (${staleCount})</button>
                     </div>
                   </div>
                   <span class="small-count">${visibleProjects.length}</span>
                 </div>
                 ${
                   visibleProjects.length
                     ? `<div class="dev-project-list">${visibleProjects
                         .map((p) => {
                           const sb = devStackBadge(p.stack);
                           return `<div class="dev-project-card">
                             <div class="dev-project-head">
                               <div class="dev-project-meta">
                                 <div class="inline-actions">
                                   <strong>${e(p.name)}</strong>
                                   ${pill(sb.label, sb.level)}
                                   ${pill(formatUntouchedDays(p.days_untouched, lang), p.stale ? "warning" : "")}
                                   ${p.has_env ? pill(L(".env korundu", ".env preserved", lang), "ok") : ""}
                                   ${p.recent_git_edit ? pill(L("Git düzenleme izi", "Uncommitted git", lang), "info") : ""}
                                 </div>
                                 <small class="mono tier-cand-path">${e(p.path)}</small>
                               </div>
                               <strong class="mono dev-project-bytes">${fmtBytes(p.artifact_bytes)}</strong>
                             </div>
                             ${
                               p.artifacts.length
                                 ? `<div class="dev-artifact-list">${p.artifacts
                                     .map(
                                       (art) => `<div class="dev-artifact-chip">
                                         <div class="dev-artifact-info">
                                           <strong class="mono">${e(art.name)}</strong>
                                           <small>${fmtBytes(art.size_bytes)} · ${fmt(art.file_count)} ${L("dosya", "files", lang)}</small>
                                         </div>
                                         <button type="button" class="button compact quiet" data-dev-clean-path="${e(art.path)}" data-dev-clean-token="${e(art.clean_token)}" data-dev-clean-name="${e(`${p.name}/${art.name}`)}" data-dev-clean-bytes="${art.size_bytes}" ${!cleanOk ? "disabled" : ""}>${icon("trash")}<span>${L("Güvenli Temizle", "Safe Clean", lang)}</span></button>
                                       </div>`,
                                     )
                                     .join("")}</div>`
                                 : `<p class="small-note muted">${L("Bu projede yeniden üretilebilir derleme klasörü yok.", "No rebuildable artifact folders in this project.", lang)}</p>`
                             }
                           </div>`;
                         })
                         .join("")}</div>`
                     : `<div class="mode-note">${icon("check")}<span>${L("Bu filtrede proje tespit edilmedi.", "No projects matched this filter.", lang)}</span></div>`
                 }
               </div>
               <div class="dev-subsection">
                 <div class="tier-subhead">
                   <h3>${L("Yerel LLM Modelleri &amp; Paket Önbellekleri", "Local LLM Models &amp; Package Caches", lang)}</h3>
                   <span class="small-count">${analysis.global_caches.length}</span>
                 </div>
                 ${
                   analysis.global_caches.length
                     ? `<div class="dev-cache-list">${analysis.global_caches
                         .map((c) => {
                           const kb = devCacheKindBadge(c.kind, lang);
                           const label = lang === "en" ? c.name_en : c.name;
                           const note = lang === "en" ? c.note_en : c.note_tr;
                           return `<div class="dev-cache-row">
                             <div class="tier-cand-main">
                               <div class="inline-actions">
                                 <strong>${e(label)}</strong>
                                 ${pill(kb.label, kb.level)}
                                 ${c.is_junction ? pill("NTFS Junction", "ok") : ""}
                               </div>
                               <small class="mono tier-cand-path">${e(c.path)} · ${fmtBytes(c.size_bytes)} (${fmt(c.file_count)} ${L("dosya", "files", lang)})</small>
                               <p class="tier-cand-reason">${e(note)}</p>
                             </div>
                             <div class="dev-cache-actions">
                               ${
                                 c.can_offload && target
                                   ? `<button type="button" class="button compact primary" data-dev-offload-id="${e(c.id)}" ${!diskVolOk || busyNow ? "disabled" : ""}>${icon("arrow")}<span>${L(`Junction ile Taşı (${e(fmtVolume(target.letter))})`, `Offload Junction (${e(fmtVolume(target.letter))})`, lang)}</span></button>`
                                   : ""
                               }
                               ${
                                 c.can_clean && c.clean_token
                                   ? `<button type="button" class="button compact quiet" data-dev-clean-path="${e(c.path)}" data-dev-clean-token="${e(c.clean_token)}" data-dev-clean-name="${e(label)}" data-dev-clean-bytes="${c.size_bytes}" ${!cleanOk ? "disabled" : ""}>${icon("trash")}<span>${L("Önbelleği Temizle", "Clean Cache", lang)}</span></button>`
                                   : ""
                               }
                             </div>
                           </div>`;
                         })
                         .join("")}</div>`
                     : `<div class="mode-note">${icon("info")}<span>${L("10 MiB üzerinde yerel LLM modeli veya paket önbelleği bulunamadı.", "No local LLM models or package caches above 10 MiB detected.", lang)}</span></div>`
                 }
               </div>
               <div class="dev-subsection">
                 <div class="tier-subhead">
                   <h3>${L("WSL2 &amp; Docker Sanal Diskleri (.vhdx)", "WSL2 &amp; Docker Virtual Disks (.vhdx)", lang)}</h3>
                   <span class="small-count">${analysis.vhdx_files.length}</span>
                 </div>
                 ${
                   analysis.vhdx_files.length
                     ? `<div class="dev-cache-list">${analysis.vhdx_files
                         .map(
                           (v) => `<div class="dev-vhdx-row">
                             <div class="tier-cand-main">
                               <div class="inline-actions">
                                 <strong>${e(v.name)}</strong>
                                 ${pill(v.kind === "docker_vhdx" ? "Docker Desktop" : "WSL2", "info")}
                               </div>
                               <small class="mono tier-cand-path">${e(v.path)} · ${fmtBytes(v.size_bytes)}</small>
                             </div>
                             <div class="dev-cache-actions">
                               ${optBtn("compact_wsl_vhdx", v.path, "compact", L("VHDX Sıkıştır (Compact)", "Compact VHDX", lang), !sysLive || busyNow, "primary")}
                             </div>
                           </div>`,
                         )
                         .join("")}</div>`
                     : `<div class="mode-note">${icon("info")}<span>${L("Bu bölümde WSL2 veya Docker ext4.vhdx dosyası bulunamadı.", "No WSL2 or Docker ext4.vhdx virtual disks found on this volume.", lang)}</span></div>`
                 }
               </div>`
        }
      </div>`
    : "";

  return `<article class="card dev-workspace-card" id="dev-workspace-card" aria-label="${L("Geliştirici ve Vibe-Coding Depolama Alanı", "Developer & Vibe-Coding Storage")}">
    <div class="tier-head">
      <div class="tier-head-main">
        <div class="eyebrow">${icon("code")} ${L("GELİŞTİRİCİ &amp; VIBE-CODING", "DEVELOPER &amp; VIBE-CODING", lang)}</div>
        <h2>${L("Proje Bloat Radarı, Model Önbelleği &amp; VHDX", "Project Bloat Radar, Model Caches &amp; VHDX", lang)}</h2>
      </div>
      ${pill(L("Kaynak kod & .env korumalı", "Source & .env protected", lang), "ok")}
    </div>
    <p class="tier-desc">${L("node_modules, Rust target, .venv gibi yeniden üretilebilir derleme yüklerini tarar; Ollama/Hugging Face modellerini NTFS Junction ile ikinci diske taşır ve WSL2/Docker .vhdx ölü alanını sıkıştırır.", "Scans rebuildable artifacts (node_modules, target, .venv), offloads Ollama/Hugging Face caches to another drive via NTFS Junctions, and compacts WSL2/Docker .vhdx images.", lang)}</p>
    <div class="tier-actions">
      <button type="button" class="button primary" data-action="analyze-dev" ${!canScan ? "disabled" : ""}>${icon("search")}<span>${devScanning ? L("Projeler Taranıyor…", "Scanning Projects…", lang) : L("Projeleri & Önbellekleri Tara", "Scan Projects & Caches", lang)}</span></button>
      <button type="button" class="button accent-outline" data-action="pick-dev-folder" ${state?.source === "replay" || busyNow ? "disabled" : ""}>${icon("folder")}<span>${L("Klasör Seç", "Pick Folder", lang)}</span></button>
      ${devCustomRoot ? `<span class="tier-companion-chip">${icon("folder")}<span class="mono">${e(devCustomRoot)}</span><button type="button" class="button compact quiet" data-action="clear-dev-root" aria-label="${L("Özel klasörü temizle", "Clear custom folder")}">×</button></span>` : ""}
      ${
        target
          ? `<span class="tier-companion-chip">${icon("disk")}<span>${L("Taşıma hedefi:", "Offload target:", lang)} <b>${e(fmtVolume(target.letter))}</b> (${e(target.model)} · ${fmtBytes(target.free_bytes)} ${L("boş", "free", lang)})</span></span>`
          : ""
      }
    </div>
    ${analysisHtml}
    <details class="dev-guide-details" data-details-key="dev-drive-guide">
      <summary><span><strong>${L("Windows 11 Dev Drive &amp; Paket Önbelleği Ortam Değişkenleri", "Windows 11 Dev Drive &amp; Cache Env Variables", lang)}</strong></span>${pill(tuning?.dev_drive_supported === true ? L("Dev Drive Hazır (ReFS)", "Dev Drive Ready (ReFS)", lang) : tuning?.dev_drive_supported === false ? L("Win 11 23H2+ Gerekir", "Needs Win 11 23H2+", lang) : L("Durum Ölçülmedi", "Status Unknown", lang), tuning?.dev_drive_supported === true ? "ok" : "")}${icon("chevron")}</summary>
      <div class="dev-guide-body">
        <p>${L("Yeni projelerdeki paket önbelleklerini ve yerel modelleri doğrudan ikincil sürücüye yönlendirmek için aşağıdaki PowerShell komutlarını kullanıcı ortamınızda çalıştırabilirsiniz:", "Run these PowerShell commands to point future package caches and local models straight to your secondary drive:", lang)}</p>
        <pre class="defrag-output">${e(envSnippet)}</pre>
        <div class="opt-actions">
          <button type="button" class="button compact quiet" data-copy-text="${e(envSnippet)}">${icon("copy")}<span>${L("PowerShell Komutlarını Kopyala", "Copy PowerShell Commands", lang)}</span></button>
        </div>
      </div>
    </details>
  </article>`;
}
