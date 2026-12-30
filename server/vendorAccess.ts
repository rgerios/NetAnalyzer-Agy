const VENDOR_PREFIXES = ['sonicwall', 'fortigate', 'aws'] as const;

/**
 * Ambiente a que uma chamada da API pertence, para conferir o acesso do usuário.
 * O Express casa /FORTIGATE com /fortigate, então a comparação também ignora maiúsculas.
 */
export function vendorAndSuffixFor(reqPath: string): { vendor: string; suffix: string } {
  const lower = reqPath.toLowerCase();
  for (const v of VENDOR_PREFIXES) {
    if (lower === `/${v}` || lower.startsWith(`/${v}/`)) {
      return { vendor: v, suffix: reqPath.slice(v.length + 1) || '/' };
    }
  }
  // Chamada antiga sem prefixo de vendor: cai no router do SonicWall
  return { vendor: 'sonicwall', suffix: reqPath };
}
