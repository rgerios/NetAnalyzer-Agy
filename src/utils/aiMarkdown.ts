/**
 * Lê o Markdown que a IA devolve e o transforma em blocos. A tela monta os blocos como elementos React:
 * nada do texto da IA vira HTML direto, porque logs analisados podem trazer conteúdo de um atacante.
 */
export type Tone = 'critical' | 'warning' | 'ok' | 'info';

export interface Metric {
  label: string;
  value: string;
  note: string;
  tone: Tone | null;
}

export type Align = 'left' | 'right' | 'center';

export interface ListItem {
  text: string;
  children: Block[];
}

export type Block =
  | { type: 'heading'; level: number; text: string }
  | { type: 'paragraph'; text: string }
  | { type: 'list'; ordered: boolean; start: number; items: ListItem[] }
  | { type: 'table'; head: string[]; align: Align[]; rows: string[][] }
  | { type: 'metrics'; items: Metric[] }
  | { type: 'callout'; tone: Tone; blocks: Block[] }
  | { type: 'code'; text: string }
  | { type: 'rule' };

export type Inline = { type: 'text' | 'code' | 'address'; text: string } | { type: 'bold' | 'italic'; children: Inline[] } | { type: 'break' };

const FENCE = /^\s*(`{3,}|~{3,})\s*([^\s`]*)/;
const HEADING = /^\s{0,3}(#{1,6})\s+(.+?)\s*#*\s*$/;
const RULE = /^\s{0,3}([-*_])(?:\s*\1){2,}\s*$/;
const ITEM = /^(\s*)([-*+•]|\d{1,3}[.)])\s+(.*)$/;
const QUOTE = /^\s{0,3}>\s?(.*)$/;
const TABLE_RULE = /^\s*\|?\s*:?-+:?\s*(\|\s*:?-+:?\s*)*\|?\s*$/;

const plain = (s: string) => s.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().replace(/[^a-z ]/g, '').trim();

const TONES: Record<Tone, string[]> = {
  critical: ['critico', 'critica', 'critical', 'caution', 'alto', 'alta', 'falha', 'down', 'caido', 'fora do ar'],
  warning: ['atencao', 'warning', 'alerta', 'medio', 'media', 'moderado', 'moderada'],
  ok: ['ok', 'normal', 'baixo', 'baixa', 'saudavel', 'tip', 'up', 'sem risco'],
  info: ['info', 'note', 'nota', 'important', 'informativo', 'sem leitura', 'sem dados'],
};

/** Situação escrita sozinha ("Crítico", "**OK**"); texto maior não conta, para não colorir frases. */
export function toneOf(text: string): Tone | null {
  const t = plain(text);
  return (Object.keys(TONES) as Tone[]).find((k) => TONES[k].includes(t)) ?? null;
}

export function splitRow(line: string): string[] {
  const body = line.trim().replace(/^\|/, '').replace(/(?<!\\)\|$/, '');
  return body.split(/(?<!\\)\|/).map((c) => c.trim().replace(/\\\|/g, '|'));
}

function parseMetrics(lines: string[]): Metric[] {
  return lines.flatMap((line) => {
    if (!line.trim() || TABLE_RULE.test(line)) return [];
    const [label = '', value = '', note = '', status = ''] = splitRow(line.replace(/^\s*[-*]\s+/, ''));
    return label && value ? [{ label, value, note, tone: toneOf(status) }] : [];
  });
}

const isTable = (lines: string[], i: number) =>
  lines[i].includes('|') && i + 1 < lines.length && lines[i + 1].includes('-') && TABLE_RULE.test(lines[i + 1]) && splitRow(lines[i]).length === splitRow(lines[i + 1]).length;

const startsBlock = (lines: string[], i: number) =>
  FENCE.test(lines[i]) || HEADING.test(lines[i]) || RULE.test(lines[i]) || ITEM.test(lines[i]) || QUOTE.test(lines[i]) || isTable(lines, i);

const indentOf = (line: string) => line.replace(/\t/g, '    ').search(/\S|$/);

function parseLines(lines: string[], depth: number): Block[] {
  const out: Block[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) {
      i += 1;
      continue;
    }

    const fence = FENCE.exec(line);
    if (fence) {
      const body: string[] = [];
      i += 1;
      while (i < lines.length && !lines[i].trim().startsWith(fence[1])) body.push(lines[i++]);
      i += 1;
      const metrics = /^m[eé]tricas?$/i.test(fence[2]) ? parseMetrics(body) : [];
      out.push(metrics.length > 0 ? { type: 'metrics', items: metrics } : { type: 'code', text: body.join('\n') });
      continue;
    }

    const heading = HEADING.exec(line);
    if (heading) {
      out.push({ type: 'heading', level: heading[1].length, text: heading[2] });
      i += 1;
      continue;
    }

    if (RULE.test(line)) {
      out.push({ type: 'rule' });
      i += 1;
      continue;
    }

    if (isTable(lines, i)) {
      const head = splitRow(line);
      const marks = splitRow(lines[i + 1]);
      i += 2;
      const rows: string[][] = [];
      while (i < lines.length && lines[i].includes('|') && lines[i].trim()) {
        const cells = splitRow(lines[i++]);
        rows.push(head.map((_, c) => cells[c] ?? ''));
      }
      const numeric = (c: number) => rows.length > 0 && rows.every((r) => /^[~≈<>+-]*\s*(\d|—|-$|$)[\d.,\s]*(%|[a-zA-Z/]{1,5})?$/.test(r[c].replace(/\*\*|`/g, ''))) && rows.some((r) => /\d/.test(r[c]));
      const align = marks.map((m, c): Align => (/^:-+:$/.test(m) ? 'center' : /-:$/.test(m) || (!m.startsWith(':') && numeric(c)) ? 'right' : 'left'));
      out.push({ type: 'table', head, align, rows });
      continue;
    }

    if (QUOTE.test(line) && depth < 6) {
      const body: string[] = [];
      while (i < lines.length && QUOTE.test(lines[i])) body.push(QUOTE.exec(lines[i++])![1]);
      const tag = /^\s*\[!([^\]]+)\]\s*(.*)$/.exec(body[0]);
      if (tag) body[0] = tag[2];
      out.push({ type: 'callout', tone: (tag && toneOf(tag[1])) || 'info', blocks: parseLines(body, depth + 1) });
      continue;
    }

    const first = ITEM.exec(line);
    if (first && depth < 6) {
      const base = indentOf(line);
      const ordered = /\d/.test(first[2]);
      const items: ListItem[] = [];
      while (i < lines.length) {
        const m = ITEM.exec(lines[i]);
        if (!m || indentOf(lines[i]) > base + 1 || indentOf(lines[i]) < base || /\d/.test(m[2]) !== ordered) break;
        i += 1;
        const inner: string[] = [];
        while (i < lines.length) {
          if (!lines[i].trim()) {
            // Linha em branco só continua o item se o que vem depois ainda estiver recuado
            const next = lines.slice(i).find((l) => l.trim());
            if (!next || indentOf(next) <= base) break;
          } else if (indentOf(lines[i]) <= base) break;
          inner.push(lines[i++]);
        }
        const cut = inner.filter((l) => l.trim()).reduce((min, l) => Math.min(min, indentOf(l)), Infinity);
        items.push({ text: m[3], children: parseLines(inner.map((l) => l.replace(/\t/g, '    ').slice(Number.isFinite(cut) ? cut : 0)), depth + 1) });
        const next = lines.findIndex((l, k) => k >= i && l.trim() !== '');
        if (next > i && ITEM.test(lines[next])) i = next;
      }
      out.push({ type: 'list', ordered, start: ordered ? Number.parseInt(first[2], 10) : 1, items });
      continue;
    }

    const text = [line.trim()];
    i += 1;
    while (i < lines.length && lines[i].trim() && !startsBlock(lines, i)) text.push(lines[i++].trim());
    out.push({ type: 'paragraph', text: text.join('\n') });
  }
  return out;
}

export function parseAiMarkdown(source: string): Block[] {
  let text = source.replace(/\r\n?/g, '\n').trim();
  // Alguns modelos devolvem a resposta inteira dentro de um bloco de código Markdown
  const wrapped = /^```(?:markdown|md)\s*\n([\s\S]*?)\n```$/i.exec(text);
  if (wrapped) text = wrapped[1];
  return parseLines(text.split('\n'), 0);
}

const INLINE =
  /(`+)([^`]|[^`][\s\S]*?[^`])\1(?!`)|\*\*(?=\S)([\s\S]+?)(?<=\S)\*\*|__(?=\S)([\s\S]+?)(?<=\S)__(?!\w)|(?<![\w*])\*(?=[^\s*])([^*\n]+?)(?<=[^\s*])\*(?![\w*])|(?<!\w)_(?=[^\s_])([^_\n]+?)(?<=[^\s_])_(?!\w)|<br\s*\/?>|\n|!?\[([^\]\n]+)\]\(([^)\s]+)[^)\n]*\)|(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?(?::\d{1,5})?(?![\w.]*\d)/g;

export function parseInline(source: string, depth = 0): Inline[] {
  const out: Inline[] = [];
  const push = (text: string) => {
    if (text) out.push({ type: 'text', text });
  };
  let last = 0;
  for (const m of source.matchAll(INLINE)) {
    push(source.slice(last, m.index));
    last = m.index + m[0].length;
    const bold = m[3] ?? m[4];
    const italic = m[5] ?? m[6];
    if (m[1]) out.push({ type: 'code', text: m[2].trim() });
    else if (bold !== undefined || italic !== undefined) {
      const inner = (bold ?? italic) as string;
      out.push({ type: bold !== undefined ? 'bold' : 'italic', children: depth < 4 ? parseInline(inner, depth + 1) : [{ type: 'text', text: inner }] });
    } else if (m[7] !== undefined) push(m[7] === m[8] ? m[7] : `${m[7]} (${m[8]})`); // Endereço à vista e sem clique: o link vem de um modelo
    else if (m[0] === '\n' || m[0].startsWith('<')) out.push({ type: 'break' });
    else out.push({ type: 'address', text: m[0] });
  }
  push(source.slice(last));
  return out;
}
