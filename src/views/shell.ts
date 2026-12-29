import { icon } from "../icons.ts";
import { L, getLang, translateDiskType } from "../i18n.ts";
import type { AppState, Disk, Event } from "../types";
import { escape as e, isWriteLocked } from "../ui.ts";
import { button, fmt, fmtBytes, statusText } from "./helpers.ts";

export type Page =
  | "overview"
  | "smart"
  | "performance"
  | "optimize"
  | "surface"
  | "recovery"
  | "history"
  | "tools";

export const getPages = (): [Page, string, string][] => [
  ["overview", L("Genel Bakış", "Overview"), "overview"],
  ["optimize", L("Optimizasyon", "Optimize"), "bolt"],
  ["surface", L("Yüzey Onarımı", "Surface Repair"), "surface"],
  ["recovery", L("Dosya Kurtarma", "File Recovery"), "recover"],
  ["performance", L("Hız Testi", "Benchmark"), "performance"],
  ["smart", L("SMART Verileri", "SMART Data"), "smart"],
  ["history", L("Geçmiş", "History"), "history"],
  ["tools", L("Bakım & Ayarlar", "Tools & Settings"), "tools"],
];

export const mainPages = new Set<Page>(["overview", "optimize", "surface", "recovery"]);

export interface NavigationProps {
  state: AppState | null;
  page: Page;
  selected: string;
  events: Event[];
  brandLogoUrl: string;
  isDark: boolean;
}

export interface HeaderProps {
  state: AppState | null;
  disk?: Disk;
  page: Page;
  pending: boolean;
}

function navItem(
  [key, title, ico]: [Page, string, string],
  currentPage: Page,
  alerts: number,
): string {
  const count = key === "history" ? alerts : 0;
  const label = count ? `${title} ${count}` : title;
  return `<button type="button" id="nav-${key}" aria-label="${e(label)}" class="nav-item ${currentPage === key ? "selected" : ""}" data-page="${key}" ${currentPage === key ? 'aria-current="page"' : ""}>${icon(ico)}<span>${e(title)}</span>${count ? `<span class="nav-count">${count}</span>` : ""}</button>`;
}

export function navigation(props: NavigationProps): string {
  const { state, page, selected, events, brandLogoUrl, isDark } = props;
  const lang = getLang();
  const pages = getPages();
  const alerts = events.filter((v) => v.level !== "info").length;
  const verShort = state?.version?.split(".").slice(0, 2).join(".") || "1.10";
  return `<aside class="sidebar">
    <div class="brand"><span class="brand-mark"><img class="brand-logo" src="${e(brandLogoUrl)}" alt="" /></span><div>SSD Sentinel<small>STORAGE DIAGNOSTICS</small></div><span class="version">${e(verShort)}</span></div>
    <div class="nav-label">${L("ANA İŞLEMLER", "CORE WORKSPACE")}</div>
    <nav aria-label="${L("Ana navigasyon", "Primary navigation")}">${pages.filter(([key]) => mainPages.has(key)).map((item) => navItem(item, page, alerts)).join("")}</nav>
    <div class="nav-label">${L("DETAYLAR", "DIAGNOSTICS")}</div>
    <nav aria-label="${L("Ayrıntılı ekranlar", "Detailed views")}">${pages.filter(([key]) => !mainPages.has(key)).map((item) => navItem(item, page, alerts)).join("")}</nav>
    <div class="nav-label disk-label"><span>${L("BAĞLI DİSKLER", "CONNECTED DRIVES")}</span><span>${state?.disks.length ?? 0}</span></div>
    <div class="disk-list" aria-label="${L("Disk seçimi", "Drive selector")}">${state?.disks.length ? state.disks.map((d) => {
      const type = translateDiskType(d.type, lang);
      const capacity = fmtBytes(d.metrics.capacity_bytes);
      const temperature = `${fmt(d.metrics.temperature_c)} °C`;
      const percent = d.health.percent === null ? L("Bilinmiyor", "Unknown") : L(`%${d.health.percent}`, `${d.health.percent}%`);
      const status = statusText(d.health.status);
      const health = d.health.percent === null ? status : `${status}, ${percent}`;
      const label = `${d.model}, ${type}, ${capacity}, ${L("Sağlık", "Health")}: ${health}, ${temperature}`;
      return `<button type="button" id="nav-disk-${e(d.id)}" data-disk="${e(d.id)}" class="disk-tile ${selected === d.id ? "selected" : ""}" aria-pressed="${selected === d.id}" aria-label="${e(label)}"><span class="disk-symbol">${icon("disk")}</span><span class="disk-tile-main"><strong>${e(d.model)}</strong><small>${e(type)} <span>·</span> ${capacity}</small><span class="disk-tile-bottom"><i class="dot ${e(d.health.status)}"></i>${percent}<em>${temperature}</em></span></span></button>`;
    }).join("") : `<div class="sidebar-empty">${L("Disk bilgileri bekleniyor", "Waiting for drive telemetry")}</div>`}</div>
    <div class="sidebar-bottom"><div class="local-badge">${icon("shield")}<div><strong>${L("Yerel ve size özel", "Local & private")}</strong><small>${L("Verileriniz bu cihazda kalır", "All data stays on this device")}</small></div></div><div class="sidebar-controls"><button type="button" class="theme-button" data-action="theme">${icon(isDark ? "sun" : "moon")}<span>${isDark ? L("Açık tema", "Light theme") : L("Koyu tema", "Dark theme")}</span>${icon("settings")}</button><div class="lang-toggle" role="group" aria-label="${L("Dil seçimi", "Language")}"><button type="button" data-lang="tr" class="${lang === "tr" ? "selected" : ""}" aria-pressed="${lang === "tr"}">TR</button><button type="button" data-lang="en" class="${lang === "en" ? "selected" : ""}" aria-pressed="${lang === "en"}">EN</button></div></div></div>
  </aside>`;
}

export function header(props: HeaderProps): string {
  const { state, disk: d, page, pending } = props;
  const warnings =
    state?.disks.reduce(
      (n, item) =>
        n +
        item.alerts.filter((a) => a.level === "warning" || a.level === "critical")
          .length,
      0,
    ) ?? 0;
  const pageTitle = getPages().find((p) => p[0] === page)?.[1];
  const writeLocked = isWriteLocked(state);
  const guardBtn =
    state?.source === "live"
      ? `<button type="button" data-action="toggle-write-guard" class="button compact write-guard-btn ${writeLocked ? "locked" : "unlocked"}" aria-pressed="${!writeLocked}" title="${e(writeLocked ? L("Salt-okunur koruma etkin: disklere yazan işlemler kilitli", "Read-Only Guard active: mutating operations blocked") : L("Yazma modu açık: kilitlemek için tıklayın", "Write mode unlocked: click to re-lock Read-Only"))}">${icon(writeLocked ? "lock" : "unlock")}<span>${writeLocked ? L("Salt-Okunur", "Read-Only") : L("Yazma Açık", "Write Unlocked")}</span></button>`
      : "";
  return `<header class="toolbar"><div class="breadcrumb">${L("Depolama", "Storage")} <span>/</span> <strong>${e(pageTitle)}</strong></div><div class="toolbar-actions"><span class="connection ${state?.source === "replay" ? "recorded" : state?.stale ? "stale" : ""}"><i></i>${state?.source === "replay" ? L("Kaydedilmiş ölçüm", "Snapshot replay") : state?.stale ? L("Ölçüm güncel değil", "Stale telemetry") : L("Canlı izleme", "Live monitoring")}</span>${guardBtn}<button type="button" class="icon-button notification-button" data-goto="history" aria-label="${L("Uyarıları aç", "Open alerts")}">${icon("bell")}${warnings ? "<i></i>" : ""}</button><span class="toolbar-divider"></span><button type="button" class="button compact accent-outline toolbar-recovery-btn ${page === "recovery" ? "toggled" : ""}" data-goto="recovery">${icon("recover")}<span>${L("Dosya Kurtar", "File Recovery")}</span></button>${!state?.admin && state?.source === "live" ? button("elevate", L("Yönetici olarak aç", "Run as Admin"), "lock", "compact primary", pending) : ""}${button("refresh", state?.updating ? L("Okunuyor…", "Reading…") : L("Yenile", "Refresh"), "refresh", "compact", pending || !!state?.updating)}${button("export", L("Rapor al", "Export JSON"), "export", "compact quiet", !d)}${button("export-html", "HTML", "export", "compact quiet", !d)}</div></header>`;
}
