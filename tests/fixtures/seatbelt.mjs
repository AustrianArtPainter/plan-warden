import assert from 'node:assert/strict';
import net from 'node:net';
import dgram from 'node:dgram';
import fs from 'node:fs';
import {checkout} from './cdp.mjs';

const denied = e => ['EPERM', 'EACCES'].includes(e.code);
const connect = options => new Promise((resolve, reject) => {
  const socket = net.connect(options);
  socket.on('error', reject);
  socket.on('connect', () => { socket.end(); resolve(); });
});
await assert.rejects(connect({host:'1.1.1.1', port:443}), denied);
await assert.rejects(connect({host:'127.0.0.1', port:Number(process.argv[2])}), denied);
await assert.rejects(connect({path:'/private/var/run/mDNSResponder'}), denied);
const udp = dgram.createSocket('udp4');
try {
  await assert.rejects(new Promise((resolve, reject) => {
    udp.once('error', reject);
    udp.send(Buffer.alloc(12), 53, '1.1.1.1', e => e ? reject(e) : resolve());
  }), denied);
} finally { udp.close(); }

const {ws, call} = await checkout();
try {
  // Exercise the browser's private default cookie store without a network request.
  await call('Storage.setCookies', {cookies:[{
    name:'warden-keychain-test', value:'private-profile', domain:'warden.test',
    path:'/', secure:true, expires:Math.floor(Date.now()/1000) + 3600
  }]});
  const {cookies} = await call('Storage.getCookies');
  assert.ok(cookies.some(c => c.domain === 'warden.test' &&
    c.name === 'warden-keychain-test' && c.value === 'private-profile'));
  const {targetId} = await call('Target.createTarget', {
    url:'about:blank', browserContextId:process.env.WARDEN_CDP_CONTEXT_ID
  });
  const {sessionId} = await call('Target.attachToTarget', {targetId, flatten:true});
  const navigate = url => call('Page.navigate', {url}, sessionId);
  assert.equal((await navigate('data:text/html,online-control')).errorText, undefined);
  // A VPN client may expose a loopback proxy. The listener belongs to this test.
  const permissionDenied = ['net::ERR_ACCESS_DENIED', 'net::ERR_NETWORK_ACCESS_DENIED'];
  const local = await navigate(`https://127.0.0.1:${Number(process.argv[2])}/`);
  assert.ok(permissionDenied.includes(local.errorText), JSON.stringify(local));
  const ip = await navigate('https://1.1.1.1/');
  assert.ok(permissionDenied.includes(ip.errorText), JSON.stringify(ip));
  const domain = await navigate('https://example.com/');
  assert.ok(['net::ERR_NAME_NOT_RESOLVED', 'net::ERR_ACCESS_DENIED', 'net::ERR_NETWORK_ACCESS_DENIED'].includes(domain.errorText), JSON.stringify(domain));
  const {processInfo} = await call('SystemInfo.getProcessInfo');
  fs.writeFileSync('processes.json', JSON.stringify({ip:ip.errorText, domain:domain.errorText, processInfo}));
  await call('Target.closeTarget', {targetId});
} finally { ws.close(); }
