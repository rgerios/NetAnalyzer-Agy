export interface InterfaceOption {
  name: string;
  zone: string;
}

/** Texto digitado vira nomes exatos: "x1, x2 x25" encontra X1, X2 e X25, e não X10. */
export function matchInterfaceNames(text: string, options: InterfaceOption[]): string[] {
  const wanted = new Set(text.split(/[\s,;]+/).filter(Boolean).map((t) => t.toUpperCase()));
  return options.filter((o) => wanted.has(o.name.toUpperCase())).map((o) => o.name);
}
