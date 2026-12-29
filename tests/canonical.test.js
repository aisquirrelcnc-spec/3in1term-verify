import assert from 'node:assert/strict';
import { test } from 'node:test';
import { canonicalJson, canonical } from '../lib/canonical.mjs';

const vectors = [
  ['empty object', {}, '{}'],
  ['empty array and nested empties', { b: {}, a: [] }, '{"a":[],"b":{}}'],
  ['key ordering', { b: 1, a: 2, c: { z: 0, y: 1 } }, '{"a":2,"b":1,"c":{"y":1,"z":0}}'],
  ['integer-like keys', { b: 1, B: 2, 10: 3, 2: 4 }, '{"10":3,"2":4,"B":2,"b":1}'],
  ['nested arrays', { z: { y: 1, x: [3, 2, { b: null, a: true }] }, a: false }, '{"a":false,"z":{"x":[3,2,{"a":true,"b":null}],"y":1}}'],
  ['null and booleans', { n: null, t: true, f: false }, '{"f":false,"n":null,"t":true}'],
  ['numbers', [0, -0, -1, 1.5, 1e21, 1e-7], '[0,0,-1,1.5,1e+21,1e-7]'],
  ['array order', [3, 1, 2, [9, 8]], '[3,1,2,[9,8]]'],
  ['UTF-8 text', { 'zażółć': 'gęślą jaźń', 'Ł': 'ą' }, '{"zażółć":"gęślą jaźń","Ł":"ą"}'],
  ['escaped strings', 'a"b\\c\n\t\u0001', '"a\\\"b\\\\c\\n\\t\\u0001"'],
  ['undefined rules', { a: undefined, b: 1, c: [undefined] }, '{"b":1,"c":[null]}'],
  ['surrogates', { s: '\ud800' }, '{"s":"\\ud800"}']
];

for (const [name, input, expected] of vectors) {
  test(`canonical golden vector: ${name}`, () => {
    assert.equal(canonicalJson(input), expected);
    assert.equal(canonical(input), expected);
  });
}
