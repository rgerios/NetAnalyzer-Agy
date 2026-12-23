import assert from 'node:assert/strict';
import { it } from 'node:test';
import { describeInterface, interfaceIp, matchInterfaceNames } from '../src/utils/interfaceFilter.ts';

it('nomes digitados no filtro de interfaces são exatos', () => {
  const options = ['X1', 'X2', 'X10', 'X25', 'X24:V109'].map((name) => ({ name, zone: 'WAN', ip: name === 'X10' ? '10.0.0.1' : '' }));
  assert.deepEqual(matchInterfaceNames('x1, x2 X25', options), ['X1', 'X2', 'X25']);
  assert.deepEqual(matchInterfaceNames('x24:v109;x9', options), ['X24:V109']);
  assert.deepEqual(matchInterfaceNames('  ', options), []);
  assert.deepEqual(matchInterfaceNames('x1 10.0.0.1', options), ['X1', 'X10']);
});

it('IP só aparece quando identifica a interface', () => {
  assert.deepEqual(['-', '0.0.0.0', '0.0.0.0 0.0.0.0', undefined, '200.1.1.1/29', '200.1.1.1 255.255.255.0'].map(interfaceIp), ['', '', '', '', '200.1.1.1', '200.1.1.1']);
  assert.equal(describeInterface('X1', 'WAN', '200.1.1.1'), 'X1 (WAN, 200.1.1.1)');
  assert.equal(describeInterface('X1', '-', ''), 'X1');
});
