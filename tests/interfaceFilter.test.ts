import assert from 'node:assert/strict';
import { it } from 'node:test';
import { matchInterfaceNames } from '../src/utils/interfaceFilter.ts';

it('nomes digitados no filtro de interfaces são exatos', () => {
  const options = ['X1', 'X2', 'X10', 'X25', 'X24:V109'].map((name) => ({ name, zone: 'WAN' }));
  assert.deepEqual(matchInterfaceNames('x1, x2 X25', options), ['X1', 'X2', 'X25']);
  assert.deepEqual(matchInterfaceNames('x24:v109;x9', options), ['X24:V109']);
  assert.deepEqual(matchInterfaceNames('  ', options), []);
});
