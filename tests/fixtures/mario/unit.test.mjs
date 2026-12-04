import assert from 'node:assert/strict';
import test from 'node:test';
import './audio-test.mjs';
import { traverse } from './world.mjs';

test('ground and bonus replay the same jumps for every input seed', () => {
  for (let seed = 0; seed < 2400; seed++) {
    const ground = traverse(seed, false), bonus = traverse(seed, true);
    assert.equal(ground.jumps, bonus.jumps);
    assert.equal(ground.coins, 0);
    assert.ok(bonus.coins > 0);
  }
});
