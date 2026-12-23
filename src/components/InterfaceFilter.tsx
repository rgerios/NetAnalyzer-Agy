import { useState } from 'react';
import { ChevronDown, Search, X } from 'lucide-react';
import { describeInterface, matchInterfaceNames, type InterfaceOption } from '../utils/interfaceFilter.ts';

interface Props {
  options: InterfaceOption[];
  selected: string[];
  colors: Map<string, string>;
  onChange: (names: string[]) => void;
}

/** Escolha de interfaces: digitando os nomes, marcando na lista ou pegando uma zona inteira. */
export function InterfaceFilter({ options, selected, colors, onChange }: Props) {
  const [open, setOpen] = useState(false);
  const [text, setText] = useState('');

  const exact = matchInterfaceNames(text, options);
  const terms = text.toLowerCase().split(/[\s,;]+/).filter(Boolean);
  const visible = options.filter((o) => terms.length === 0 || terms.some((t) => `${o.name} ${o.zone} ${o.ip}`.toLowerCase().includes(t)));
  const zones = [...new Set(options.map((o) => o.zone).filter((z) => z && z !== '-'))].sort((a, b) => a.localeCompare(b));
  const toggle = (name: string) => onChange(selected.includes(name) ? selected.filter((n) => n !== name) : [...selected, name]);
  const btn = 'px-2.5 py-1 text-xs font-medium rounded-md border border-[var(--fw-border-strong)] bg-white text-[var(--fw-text-body)] hover:bg-[var(--fw-surface-alt)]';

  return (
    <section aria-label="Filtro de interfaces" className="bg-white border border-[var(--fw-border)] rounded-lg">
      <div className="px-4 py-3 flex flex-wrap items-center gap-2">
        <button
          type="button"
          onClick={() => setOpen((o) => !o)}
          aria-expanded={open}
          aria-controls="iface-filter-panel"
          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-sm font-medium rounded-md border border-[var(--fw-border-strong)] bg-white text-[var(--fw-heading)] hover:bg-[var(--fw-surface-alt)]"
        >
          Filtrar interfaces
          <ChevronDown className={`w-4 h-4 transition-transform ${open ? 'rotate-180' : ''}`} aria-hidden="true" />
        </button>
        {selected.length === 0 ? (
          <span className="text-sm text-[var(--fw-text-muted)]">Mostrando todas</span>
        ) : (
          <>
            {selected.map((name) => (
              <span key={name} className="inline-flex items-center gap-1.5 pl-2.5 pr-1 py-1 text-sm rounded-md bg-[var(--fw-surface-alt)] text-[var(--fw-heading)]">
                {selected.length > 1 && colors.has(name) && <span className="w-2.5 h-2.5 rounded-full" style={{ background: colors.get(name) }} aria-hidden="true" />}
                {name}
                <button type="button" onClick={() => toggle(name)} aria-label={`Tirar ${name} do filtro`} className="p-0.5 rounded text-[var(--fw-text-muted)] hover:text-[var(--fw-heading)]">
                  <X className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
              </span>
            ))}
            <button type="button" onClick={() => onChange([])} className="px-1 text-sm font-medium text-[var(--fw-accent)] hover:underline">
              Limpar
            </button>
          </>
        )}
      </div>

      {open && (
        <div id="iface-filter-panel" className="px-4 pb-4 pt-3 border-t border-[var(--fw-border)] space-y-3">
          <form
            className="flex flex-wrap items-center gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              if (exact.length === 0) return;
              onChange(exact);
              setText('');
            }}
          >
            <div className="relative flex-1 min-w-[200px] max-w-sm">
              <Search className="w-4 h-4 text-[var(--fw-text-subtle)] absolute left-3 top-1/2 -translate-y-1/2" aria-hidden="true" />
              <input
                type="search"
                value={text}
                onChange={(e) => setText(e.target.value)}
                aria-label="Nomes das interfaces"
                placeholder="Nome, zona ou IP. Ex.: X1, X2, X25"
                className="w-full pl-9 pr-3 py-2 text-sm bg-white border border-[var(--fw-border-strong)] rounded-md"
              />
            </div>
            {exact.length > 0 && (
              <button type="submit" className="px-3 py-2 text-sm font-medium text-white bg-[var(--fw-accent)] rounded-md hover:bg-[var(--fw-accent-hover)]">
                Mostrar só {exact.join(', ')}
              </button>
            )}
          </form>

          {zones.length > 1 && (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-xs text-[var(--fw-text-muted)] mr-1">Por zona:</span>
              {zones.map((z) => (
                <button key={z} type="button" className={btn} onClick={() => onChange(options.filter((o) => o.zone === z).map((o) => o.name))}>
                  {z}
                </button>
              ))}
            </div>
          )}

          {visible.length === 0 ? (
            <p className="text-sm text-[var(--fw-text-muted)]">Nenhuma interface com esse nome, zona ou IP.</p>
          ) : (
            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 gap-x-4 gap-y-1 max-h-60 overflow-y-auto">
              {visible.map((o) => (
                <label key={o.name} className="flex items-start gap-2 py-1 text-sm text-[var(--fw-text-body)] cursor-pointer min-w-0">
                  <input type="checkbox" checked={selected.includes(o.name)} onChange={() => toggle(o.name)} className="shrink-0 w-4 h-4 mt-0.5 accent-[var(--fw-accent)]" />
                  <span className="min-w-0" title={describeInterface(o.name, o.zone, o.ip)}>
                    <span className="font-medium text-[var(--fw-heading)]">{o.name}</span>{' '}
                    <span className="text-xs text-[var(--fw-text-muted)]">{o.zone}</span>
                    {o.ip && <span className="block text-xs font-mono text-[var(--fw-text-muted)] truncate">{o.ip}</span>}
                  </span>
                </label>
              ))}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
