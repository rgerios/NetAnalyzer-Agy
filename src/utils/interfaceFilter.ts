export interface InterfaceOption {
  name: string;
  zone: string;
  /** Vazio quando o firewall não informa. */
  ip: string;
}

/** IP para mostrar: porta sem endereço vem como "-" ou 0.0.0.0, que não ajudam a identificar nada. */
export function interfaceIp(ip: string | null | undefined): string {
  const first = (ip ?? '').trim().split(/[\s/]/)[0];
  return first === '-' || first === '0.0.0.0' || first === '::' ? '' : first;
}

/** "X1 (WAN, 200.1.1.1)", só com o que se sabe. */
export function describeInterface(name: string, zone?: string, ip?: string): string {
  const extra = [zone === '-' ? '' : zone, ip].filter(Boolean).join(', ');
  return extra ? `${name} (${extra})` : name;
}

/** Texto digitado vira nomes ou IPs exatos: "x1, x2 10.0.0.1" encontra X1, X2 e a dona do IP, e não X10. */
export function matchInterfaceNames(text: string, options: InterfaceOption[]): string[] {
  const wanted = new Set(text.split(/[\s,;]+/).filter(Boolean).map((t) => t.toUpperCase()));
  return options.filter((o) => wanted.has(o.name.toUpperCase()) || (o.ip !== '' && wanted.has(o.ip.toUpperCase()))).map((o) => o.name);
}
