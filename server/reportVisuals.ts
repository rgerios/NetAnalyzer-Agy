/**
 * Peças visuais compartilhadas pelos relatórios em HTML estático (sem scripts nem recursos externos):
 * rosquinha em SVG com segmentos em degradê e cartões com o mesmo visual dos gráficos da plataforma.
 */
const esc = (s: unknown) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

export interface DonutPart {
  label: string;
  value: number;
  color: string;
}

let seq = 0;

/** Rosquinha com valor no centro e legenda (quantidade e percentual). */
export function donutPanel(title: string, parts: DonutPart[], center: string, caption: string): string {
  const total = parts.reduce((a, p) => a + p.value, 0);
  const id = `dn${(seq += 1)}`;
  const R = 52;
  const C = 2 * Math.PI * R;
  const visible = parts.filter((p) => p.value > 0);
  const gap = visible.length > 1 ? 5 : 0;
  let offset = 0;
  const arcs = visible
    .map((p, i) => {
      const len = Math.max(0.5, (p.value / Math.max(1, total)) * C - gap);
      const seg = `<circle cx="70" cy="70" r="${R}" fill="none" stroke="url(#${id}-${i})" stroke-width="15" stroke-linecap="round" stroke-dasharray="${len.toFixed(2)} ${(C - len).toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 70 70)"/>`;
      offset += (p.value / Math.max(1, total)) * C;
      return seg;
    })
    .join('');
  const defs = visible
    .map((p, i) => `<linearGradient id="${id}-${i}" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="${p.color}"/><stop offset="1" stop-color="${p.color}" stop-opacity=".6"/></linearGradient>`)
    .join('');
  const legend = parts
    .map(
      (p) =>
        `<li><span class="dot" style="background:${p.color}"></span><span class="lg-l">${esc(p.label)}</span><b>${p.value.toLocaleString('pt-BR')}</b><span class="lg-p">${total > 0 ? ((p.value / total) * 100).toFixed(1).replace('.', ',') : '0,0'}%</span></li>`
    )
    .join('');
  return `<div class="viz-card"><p class="viz-t">${esc(title)}</p>${
    total > 0
      ? `<div class="viz-body"><svg viewBox="0 0 140 140" width="132" height="132" role="img" aria-label="${esc(title)}"><defs>${defs}</defs><circle cx="70" cy="70" r="${R}" fill="none" stroke="rgba(120,140,170,.18)" stroke-width="15"/>${arcs}<text x="70" y="64" text-anchor="middle" font-size="8" letter-spacing="1.2" fill="#6b7686">${esc(caption.toUpperCase())}</text><text x="70" y="86" text-anchor="middle" font-size="22" font-weight="700" fill="currentColor">${esc(center)}</text></svg><ul class="viz-lg">${legend}</ul></div>`
      : '<p class="viz-empty">Nada a mostrar no período.</p>'
  }</div>`;
}

/** Grade de painéis visuais. */
export const vizGrid = (panels: string[]): string => `<div class="viz">${panels.join('')}</div>`;

/** CSS dos painéis e dos detalhes visuais comuns; `accent` é a cor de destaque do relatório. */
export const VISUAL_CSS = `
.viz{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:14px;margin:6px 0 22px}
.viz-card{position:relative;overflow:hidden;border:1px solid rgba(120,140,170,.28);border-radius:14px;padding:14px 16px;background:linear-gradient(160deg,rgba(56,189,248,.10),rgba(120,140,170,.04) 60%)}
.viz-t{margin:0 0 8px;font-size:10.5px;font-weight:700;letter-spacing:.14em;text-transform:uppercase;color:#6b7686}
.viz-body{display:flex;flex-wrap:wrap;align-items:center;gap:16px}
.viz-lg{list-style:none;margin:0;padding:0;font-size:12px;min-width:150px;flex:1}
.viz-lg li{display:flex;align-items:center;gap:8px;margin:5px 0}.viz-lg .dot{width:9px;height:9px;border-radius:50%;flex:none}
.viz-lg .lg-l{flex:1}.viz-lg .lg-p{color:#6b7686;width:46px;text-align:right}
.viz-empty{font-size:12px;color:#6b7686;margin:18px 0}
.pill{display:inline-block;padding:2px 10px;border-radius:999px;font-size:10.5px;font-weight:700;letter-spacing:.04em;border:1px solid currentColor}
.pill.high{color:#dc2626;background:#fee2e2}.pill.medium{color:#b45309;background:#fef3c7}.pill.low{color:#047857;background:#d1fae5}
@media print{.viz-card{break-inside:avoid;-webkit-print-color-adjust:exact;print-color-adjust:exact}}`;
