import {checkout} from './cdp.mjs';
import fs from 'node:fs';
import assert from 'node:assert/strict';

const route = process.argv[2];
const html = fs.readFileSync('World-1-1.html', 'utf8');
if (route === 'bonus') assert.equal(JSON.parse(fs.readFileSync('bonus.json')).enabled, true);
const replay = `(() => {
  let coins = 0, jumps = 0;
  for (let seed = 0; seed < 640; seed++) {
    const run = traverse(seed, ${route === 'bonus'});
    coins += run.coins;
    jumps += run.jumps;
  }
  return jumps > 0 && (coins > 0) === ${route === 'bonus'};
})()`;
const pcm = `(async () => {
  const audio = new OfflineAudioContext(1, 4096, 44100);
  const tone = audio.createOscillator(), gain = audio.createGain();
  gain.gain.value = amplitude(true);
  tone.connect(gain).connect(audio.destination);
  tone.start();
  const samples = (await audio.startRendering()).getChannelData(0);
  return samples.length === 4096 && samples.every(sample => sample === 0);
})()`;

const {call, ws} = await checkout();
try {
  const {targetId} = await call('Target.createTarget', {
    url: 'about:blank', browserContextId: process.env.WARDEN_CDP_CONTEXT_ID
  });
  const {sessionId} = await call('Target.attachToTarget', {targetId, flatten: true});
  const {frameTree} = await call('Page.getFrameTree', {}, sessionId);
  await call('Page.setDocumentContent', {frameId: frameTree.frame.id, html}, sessionId);
  const {result,exceptionDetails} = await call('Runtime.evaluate', {
    expression: route === 'pcm' ? pcm : replay, awaitPromise: true, returnByValue: true
  }, sessionId);
  assert.equal(exceptionDetails, undefined, JSON.stringify(exceptionDetails));
  assert.equal(result.value, true);
  await call('Target.closeTarget', {targetId});
} finally {
  ws.close();
}
