// Turkish -> English translation of text that comes back from the Rust backend.
//
// The backend speaks the active UI language for everything it generates live, but two sources
// of Turkish remain: job records saved by older builds (SQLite) and the deep forensic engines.
// Everything the UI renders from the backend goes through `translateBackendText` so the English
// UI never shows Turkish. Turkish mode always passes text through untouched.
import { BACKEND_PAIRS } from "./i18n_backend_data.ts";

type Part = string | number;
interface Pattern {
  re: RegExp;
  parts: Part[];
  weight: number;
  multiSentence: boolean;
  parenGroups: number[];
}

const exact = new Map<string, string>();
const patterns: Pattern[] = [];
const PLACEHOLDER = /\{([^{}]*)\}/g;
const DEVICE_PREFIX = /^((?:\/dev\/[^\s:]+(?:,\s*\/dev\/[^\s:]+)*)|(?:[A-Za-z]:)):\s+(.+)$/s;

function placeholderKey(raw: string, positional: { n: number }): string {
  const name = raw.split(":")[0];
  return name === "" || /^\d+$/.test(name) ? `#${positional.n++}` : name;
}

function hasUnbalancedCloseParen(s: string): boolean {
  let depth = 0;
  for (const ch of s) {
    if (ch === "(") depth++;
    else if (ch === ")") {
      depth--;
      if (depth < 0) return true;
    }
  }
  return false;
}

function compile(tr: string, en: string): void {
  if (!tr.includes("{")) {
    exact.set(tr, en);
    return;
  }
  const trKeys: string[] = [];
  const posTr = { n: 0 };
  const parenGroups: number[] = [];
  let parenDepth = 0;
  let source = "";
  let last = 0;
  for (const m of tr.matchAll(PLACEHOLDER)) {
    const lit = tr.slice(last, m.index);
    for (const ch of lit) {
      if (ch === "(") parenDepth++;
      else if (ch === ")" && parenDepth > 0) parenDepth--;
    }
    source += lit.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    source += "(.+?)";
    trKeys.push(placeholderKey(m[1], posTr));
    if (parenDepth > 0 && tr.slice((m.index ?? 0) + m[0].length).includes(")")) {
      parenGroups.push(trKeys.length);
    }
    last = (m.index ?? 0) + m[0].length;
  }
  source += tr.slice(last).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const parts: Part[] = [];
  const posEn = { n: 0 };
  last = 0;
  for (const m of en.matchAll(PLACEHOLDER)) {
    parts.push(en.slice(last, m.index));
    const group = trKeys.indexOf(placeholderKey(m[1], posEn));
    parts.push(group < 0 ? "" : group + 1);
    last = (m.index ?? 0) + m[0].length;
  }
  parts.push(en.slice(last));
  patterns.push({
    re: new RegExp(`^${source}$`, "s"),
    parts,
    weight: tr.length,
    multiSentence: /(?<=[.;!?])\s+/.test(tr),
    parenGroups,
  });
}

for (const [tr, en] of BACKEND_PAIRS) compile(tr, en);
patterns.sort((a, b) => b.weight - a.weight);

function translateOne(text: string, depth: number, allowSingleSentence = true): string | null {
  const hit = exact.get(text);
  if (hit !== undefined) return hit;
  if (depth > 4) return null;
  for (const p of patterns) {
    if (!allowSingleSentence && !p.multiSentence) continue;
    const m = p.re.exec(text);
    if (!m) continue;
    if (p.parenGroups.some((g) => hasUnbalancedCloseParen(m[g] ?? ""))) continue;
    let out = "";
    for (const part of p.parts) {
      out += typeof part === "number" ? translateBackendFragment(m[part] ?? "", depth + 1) : part;
    }
    return out;
  }
  return null;
}

function translatePrefixedOne(
  text: string,
  depth: number,
  allowSingleSentence: boolean,
): string | null {
  if (depth > 4) return null;
  const m = DEVICE_PREFIX.exec(text);
  if (!m) return null;
  const translated = translateOne(m[2], depth + 1, allowSingleSentence);
  return translated === null ? null : `${m[1]}: ${translated}`;
}

function translatePrefixedFragment(text: string, depth: number): string | null {
  if (depth > 4) return null;
  const m = DEVICE_PREFIX.exec(text);
  if (!m) return null;
  const translated = translateBackendFragment(m[2], depth + 1);
  return translated === m[2] ? null : `${m[1]}: ${translated}`;
}

function translatePieceTail(piece: string, depth: number): string {
  if (depth > 4) return piece;
  const sub = piece.split(/\s+·\s+/);
  if (sub.length >= 2) {
    const translated = translatePieces(sub, " · ", depth, false);
    if (translated !== null) return translated;
  }
  return translatePrefixedFragment(piece, depth) ?? piece;
}

/**
 * Translates `pieces` greedily: at every position the longest run of pieces that forms a known
 * string wins, anything else is kept as is. Returns null when nothing matched.
 */
function translatePieces(
  pieces: string[],
  joiner: string,
  depth: number,
  isSentenceSplit: boolean,
): string | null {
  const out: string[] = [];
  let changed = false;
  let i = 0;
  while (i < pieces.length) {
    let matched = false;
    for (let j = pieces.length; j > i; j--) {
      const candidate = pieces.slice(i, j).join(joiner);
      const allowSingle = !isSentenceSplit || j === i + 1;
      const t =
        translateOne(candidate, depth + 1, allowSingle) ??
        (j > i + 1 ? translatePrefixedOne(candidate, depth + 1, allowSingle) : null);
      if (t !== null) {
        out.push(t);
        i = j;
        matched = changed = true;
        break;
      }
    }
    if (!matched) {
      const piece = pieces[i++];
      const tail = translatePieceTail(piece, depth + 1);
      if (tail !== piece) changed = true;
      out.push(tail);
    }
  }
  return changed ? out.join(joiner) : null;
}

function translateBackendFragment(text: string, depth: number): string {
  const direct = translateOne(text, depth);
  if (direct !== null) return direct;
  if (depth > 4) return text;
  const prefixedDirect = translatePrefixedOne(text, depth, false);
  if (prefixedDirect !== null) return prefixedDirect;
  for (const [splitter, joiner] of [
    [/(?<=[.;!?])\s+/, " "],
    [/\s+·\s+/, " · "],
  ] as const) {
    const pieces = text.split(splitter);
    if (pieces.length < 2) continue;
    const translated = translatePieces(pieces, joiner, depth, joiner === " ");
    if (translated !== null) return translated;
  }
  return translatePrefixedFragment(text, depth) ?? text;
}

/** Translates backend text to English; returns the input unchanged when no rule matches. */
export function translateBackendText(text: string | null | undefined, lang: "tr" | "en"): string {
  const value = text ?? "";
  if (lang !== "en" || !value) return value;
  return translateBackendFragment(value, 0);
}

/** True when `text` is covered by an exact entry or a template (used by tools/check_i18n.mjs). */
export function isBackendTextCovered(text: string): boolean {
  return translateOne(text, 0) !== null;
}
