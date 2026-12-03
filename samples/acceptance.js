import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import { localAuthority, registry, sampleKeys } from './local-authority.js';

const exec = promisify(execFile);

async function command(tool, ...args) {
  const result = await exec(process.execPath, [`bin/${tool}.js`, ...args], { timeout: 7000 });
  return JSON.parse(result.stdout);
}

async function write(dir, name, value) {
  const path = join(dir, name);
  await writeFile(path, typeof value === 'string' ? value : JSON.stringify(value), { mode: 0o600 });
  return path;
}

const dir = await mkdtemp(join(tmpdir(), 'station-exchange-'));
let receiver;
let stopped;
try {
  const pki = localAuthority(dir);
  const senderKeys = sampleKeys();
  const other = sampleKeys();
  const receiptKeys = sampleKeys();
  const receiptKey = await write(dir, 'receipt-key.pem', receiptKeys.privatePem);
  const receiptPublic = await write(dir, 'receipt-public.pem', receiptKeys.publicPem);
  const senderKey = await write(dir, 'signing-key.pem', senderKeys.privatePem);
  const receiveConfig = await write(dir, 'receive.json', {
    trust: registry(pki, senderKeys, other, receiptKeys),
    database: 'receiver.sqlite',
    sealKey: receiptKey,
    tls: pki.server.paths,
    port: 0
  });
  receiver = spawn(process.execPath, ['bin/gateway.js', 'serve', receiveConfig], { stdio: ['ignore', 'pipe', 'pipe'] });
  stopped = once(receiver, 'exit');
  let ready = '';
  let diagnostic = '';
  receiver.stdout.on('data', chunk => { ready += chunk; });
  receiver.stderr.on('data', chunk => { diagnostic += chunk; });
  const deadline = Date.now() + 6000;
  while (!ready.trim().endsWith('}') && receiver.exitCode === null && Date.now() < deadline) {
    await delay(20);
  }
  assert.ok(ready.includes('HTTPS/mTLS'), diagnostic);
  const endpoint = JSON.parse(ready);
  const sendConfig = await write(dir, 'send.json', {
    identity: { source: 'factory', destination: 'receiving', keyId: 'signing', streams: ['design'] },
    database: 'factory.sqlite',
    signKey: senderKey,
    receiverSeal: { id: 'receipt-seal', publicKey: receiptPublic },
    tls: pki.factory.paths,
    serverPin: pki.server.pin,
    port: endpoint.port
  });
  const a = await write(dir, 'body-a.txt', '合成设计说明 A');
  const b = await write(dir, 'body-b.txt', '合成外观标记说明 B');
  const one = await command('sender', 'stage', sendConfig, 'design', 'first', 'text/plain', 'review-required', a);
  const two = await command('sender', 'stage', sendConfig, 'design', 'second', 'text/plain', 'routine', b);
  assert.equal(one.sequence, 1);
  assert.equal(two.sequence, 2);

  const early = await command('sender', 'send', sendConfig, 'design', 'second');
  assert.equal(early.state, 'buffered');
  const first = await command('sender', 'send', sendConfig, 'design', 'first');
  assert.equal(first.state, 'held');
  assert.deepEqual((await command('gateway', 'export', receiveConfig, 'factory', 'design')).items, []);
  const review = await write(dir, 'review.json', { id: 'first', digest: first.digest,
    operator: 'local-auditor', decision: 'release', reason: '核对本地合成说明的提交用途' });
  const allowed = await command('gateway', 'review', receiveConfig, 'factory', 'design', review);
  assert.equal(allowed.watermark, 2);
  const receipt = await command('sender', 'receipt', sendConfig, 'design', 'second');
  assert.equal(receipt.state, 'released');
  const exported = await command('gateway', 'export', receiveConfig, 'factory', 'design');
  assert.deepEqual(exported.items.map(item => item.id), ['first', 'second']);
  assert.equal(Buffer.from(exported.items[1].content, 'base64').toString(), await readFile(b, 'utf8'));
  const audit = await command('gateway', 'audit', receiveConfig);
  assert.deepEqual(audit.issues, []);

  // —— 离线见证补报：协作站 mediation 当面收到 factory 已签发的 identity 原件 ——
  const mediationMessageKey = await write(dir, 'mediation-message-key.pem', other.privatePem);
  const identitySendConfig = await write(dir, 'send-identity.json', {
    identity: { source: 'factory', destination: 'receiving', keyId: 'signing', streams: ['identity'] },
    database: 'factory-identity.sqlite',
    signKey: senderKey,
    receiverSeal: { id: 'receipt-seal', publicKey: receiptPublic },
    tls: pki.factory.paths,
    serverPin: pki.server.pin,
    port: endpoint.port
  });
  const witnessBodyFile = await write(dir, 'body-witness.txt', '离线补报原件：临时采集点当面交付的合成材料');
  const witnessStage = await command('sender', 'stage', identitySendConfig, 'identity', 'witness-first',
    'text/plain', 'routine', witnessBodyFile);
  assert.equal(witnessStage.sequence, 1);
  const witnessFramePath = join(dir, 'witness-first.frame.json');
  const frameExport = await command('sender', 'frame', identitySendConfig, 'identity', 'witness-first', witnessFramePath);
  assert.equal(frameExport.digest, witnessStage.digest);

  const witnessConfig = await write(dir, 'witness.json', {
    witness: 'mediation',
    keyId: 'signing',
    witnessKey: 'mediation-message-key.pem',
    tls: pki.mediation.paths,
    serverPin: pki.server.pin,
    port: endpoint.port
  });
  // 合成“几小时以前当面观察”的时间：仍在批准的 6 小时补报期限内，且长有效期密钥覆盖观察时点。
  const observedAt = new Date(Date.now() - 2 * 3600_000).toISOString();
  const witnessReportPath = join(dir, 'witness-report.json');
  const attestation = await command('witness', 'attest', witnessConfig, witnessFramePath,
    witnessReportPath, observedAt);
  assert.equal(attestation.witness, 'mediation');
  assert.equal(attestation.frameDigest, witnessStage.digest);
  assert.equal(attestation.observedAt, observedAt);

  const witnessed = await command('witness', 'submit', witnessConfig, witnessReportPath);
  assert.equal(witnessed.watermark, 1);
  assert.equal(witnessed.receipt.statement.kind, 'released');
  assert.equal(witnessed.receipt.statement.detail.source, 'witness-report');
  assert.equal(witnessed.witness.witness, 'mediation');

  // 原发送站用既有的签收入口核对正式结果并写入发送簿。
  const witnessReceipt = await command('sender', 'receipt', identitySendConfig, 'identity', 'witness-first');
  assert.equal(witnessReceipt.state, 'released');
  assert.equal(witnessReceipt.receipt.statement.messageDigest, witnessStage.digest);

  // 原发送方刚好恢复网络，普通路径随后送来同一帧：两次提交各有来由，最终只有一份处置。
  const duplicate = await command('sender', 'send', identitySendConfig, 'identity', 'witness-first');
  assert.equal(duplicate.state, 'released');
  assert.equal(duplicate.receipt.digest, witnessReceipt.receipt.digest);

  const identityExport = await command('gateway', 'export', receiveConfig, 'factory', 'identity');
  assert.deepEqual(identityExport.items.map(item => item.id), ['witness-first']);
  assert.equal(Buffer.from(identityExport.items[0].content, 'base64').toString(),
    await readFile(witnessBodyFile, 'utf8'));
  const witnessLog = await command('gateway', 'witness-log', receiveConfig, 'factory', 'identity');
  assert.equal(witnessLog.items[0].outcome, 'accepted');
  const auditAfterWitness = await command('gateway', 'audit', receiveConfig);
  assert.deepEqual(auditAfterWitness.issues, []);

  console.log(JSON.stringify({
    transport: endpoint.protocol,
    outOfOrder: early.state,
    firstDisposition: first.state,
    watermark: allowed.watermark,
    signedDelivery: receipt.state,
    exported: exported.items.map(item => item.id),
    receiptsVerified: audit.through,
    witnessBackReport: witnessed.receipt.statement.kind,
    witnessObserver: witnessed.witness.witness,
    witnessObservedAt: witnessed.witness.observedAt,
    witnessSenderReceipt: witnessReceipt.state,
    witnessDuplicateState: duplicate.state,
    witnessExported: identityExport.items.map(item => item.id),
    witnessAuditIssues: auditAfterWitness.issues.length
  }, null, 2));
} finally {
  if (receiver && receiver.exitCode === null) {
    receiver.kill('SIGTERM');
    await stopped;
  }
  await rm(dir, { force: true, recursive: true });
}
