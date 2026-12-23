import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { parseAiMarkdown, parseInline, toneOf } from '../src/utils/aiMarkdown.ts';

describe('formatação das respostas da IA', () => {
  it('monta títulos, cartões, tabela, aviso e listas', () => {
    const b = parseAiMarkdown(
      '**Resumo** da rede.\n\n```metricas\nCPU | 55% | pico às 10:00 | Normal\nX1 | 720 Mbps | 72% do link | Atenção\n```\n\n## Interfaces\n| Interface | Pico | Situação |\n|---|---|---|\n| `X1` | 720 Mbps | Médio |\n| X2 | 1.440 Mbps | **Crítico** |\n\n> [!CRÍTICO] Link no limite\n\n## O que fazer\n1. Revisar\n   - detalhe\n\n2. Medir'
    );
    assert.deepEqual(b.map((x) => x.type), ['paragraph', 'metrics', 'heading', 'table', 'callout', 'heading', 'list']);
    assert.deepEqual(b[1].type === 'metrics' && b[1].items.map((m) => [m.label, m.value, m.tone]), [['CPU', '55%', 'ok'], ['X1', '720 Mbps', 'warning']]);
    assert.deepEqual(b[3].type === 'table' && b[3].align, ['left', 'right', 'left']);
    assert.equal(b[4].type === 'callout' && b[4].tone, 'critical');
    const list = b[6];
    assert.ok(list.type === 'list' && list.ordered && list.items.length === 2 && list.items[0].children[0].type === 'list');
  });

  it('destaca IPs e códigos, sem confundir asteriscos e nomes com sublinhado', () => {
    assert.deepEqual(parseInline('IP 10.0.1.2:443 em `X1`').map((n) => n.type), ['text', 'address', 'text', 'code']);
    assert.deepEqual(parseInline('SRV_WEB_01 e 2 * 3 * 4'), [{ type: 'text', text: 'SRV_WEB_01 e 2 * 3 * 4' }]);
    assert.deepEqual(parseInline('SonicOS 8.2.2 **a**').map((n) => n.type), ['text', 'bold']);
  });

  it('HTML e links da resposta ficam como texto, sem clique', () => {
    assert.deepEqual(parseInline('<img src=x onerror=alert(1)>'), [{ type: 'text', text: '<img src=x onerror=alert(1)>' }]);
    assert.deepEqual(parseInline('[veja](https://mau.example)'), [{ type: 'text', text: 'veja (https://mau.example)' }]);
  });

  it('entrada incompleta ou estranha não trava nem perde texto', () => {
    assert.deepEqual(parseAiMarkdown('```metricas\nsem barra\n```'), [{ type: 'code', text: 'sem barra' }]);
    assert.deepEqual(parseAiMarkdown('```\naberto'), [{ type: 'code', text: 'aberto' }]);
    assert.equal(parseAiMarkdown('```markdown\n# Oi\n```')[0].type, 'heading');
    assert.equal(parseAiMarkdown('a | b\nc').length, 1);
    assert.deepEqual(parseAiMarkdown(''), []);
    for (const s of ['> '.repeat(50) + 'x', '  - a\n- b\n    - c\n\n\n  1. d', '|\n|-|', '1. a\n- b\n2. c']) assert.ok(parseAiMarkdown(s).length > 0, s);
    const t0 = Date.now();
    parseAiMarkdown('*'.repeat(20000));
    parseInline('**a '.repeat(3000));
    parseInline('`'.repeat(5000));
    parseInline('['.repeat(5000));
    assert.ok(Date.now() - t0 < 1500, `lento: ${Date.now() - t0} ms`);
  });

  it('situação só vale quando está sozinha', () => {
    assert.deepEqual(['**Crítico**', 'Médio', 'ok', 'o tráfego está normal hoje'].map(toneOf), ['critical', 'warning', 'ok', null]);
  });
});
