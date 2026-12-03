import assert from 'node:assert/strict';
import { sign } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { openGateway } from '../gateway/application.js';
import { code, enc, fixture, now } from './setup.js';
import { canonical, sha } from '../wire/value.js';

// 构造一份真实的见证补报：见证站用自己登记的 Ed25519 私钥对见证声明签名，
// 并附上原发送站的完整签发信封。
function witnessBody(f, frame, opts = {}) {
  const witness = opts.witness ?? 'mediation';
  const key = opts.key ?? f.mediation;
  const observedAt = opts.observedAt ?? now;
  const claims = {
    version: 1,
    witness,
    keyId: opts.keyId ?? 'signing',
    observedAt,
    from: opts.from ?? frame.claims.from,
    stream: opts.stream ?? frame.claims.stream,
    id: opts.id ?? frame.claims.id,
    seq: opts.seq ?? frame.claims.seq,
    frameDigest: opts.frameDigest ?? sha(canonical(frame.claims)),
    payloadDigest: opts.payloadDigest ?? frame.claims.payloadDigest
  };
  if (opts.claimPatch) {
    Object.assign(claims, opts.claimPatch);
  }
  const signature = sign(null, Buffer.from(canonical(claims)), key.privatePem).toString('base64');
  const attestation = opts.flat ? { ...claims, signature } : { claims, signature };
  return { witness: attestation, frame };
}

test('登记协作站的见证补报通过全部门控后接续流水，发送站经签收入口核对同一正式回执', t => {
  const f = fixture(t);
  const sender = f.sendStation('factory');
  const staged = sender.stage('design', { id: 'witness-head', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('当面交接的离线补报原件'));
  assert.equal(staged.sequence, 1);
  const frame = sender.pending('design', 'witness-head');
  f.at('2026-12-03T02:00:00.000Z');
  const body = witnessBody(f, frame, { observedAt: '2026-12-03T01:00:00.000Z' });

  const out = f.gateway.receiveWitness(f.pins.mediation.pin, body);
  assert.equal(out.frozen, false);
  assert.equal(out.watermark, 1);
  assert.equal(out.receipt.statement.kind, 'released');
  assert.equal(out.receipt.statement.from, 'factory');
  assert.equal(out.receipt.statement.id, 'witness-head');
  assert.equal(out.receipt.statement.sequence, 1);
  assert.equal(out.receipt.statement.detail.source, 'witness-report');
  assert.equal(out.receipt.statement.detail.witness.witness, 'mediation');
  assert.equal(out.receipt.statement.detail.witness.observedAt, '2026-12-03T01:00:00.000Z');
  assert.equal(out.witness.witness, 'mediation');
  assert.equal(out.witness.frameDigest, staged.digest);
  assert.equal(f.gateway.verifySignature(out.receipt), true);

  // 传输来由与签发来源分别留存：packet.pin 是见证提交方证书，原签发仍归 factory。
  const db = new DatabaseSync(f.settings.database);
  try {
    const row = db.prepare('SELECT pin, witness_json FROM packets WHERE route=? AND id=?')
      .get('factory/design', 'witness-head');
    assert.equal(row.pin, f.pins.mediation.pin);
    assert.equal(JSON.parse(row.witness_json).witness, 'mediation');
    assert.equal(JSON.parse(row.witness_json).attestationDigest, out.witness.attestationDigest);
  } finally {
    db.close();
  }

  // 原发送站用既有签收入口核对正式结果并写入发送簿。
  const queried = f.gateway.receipt(f.pins.factory.pin, 'design', 'witness-head');
  assert.equal(queried.receipt.digest, out.receipt.digest);
  assert.equal(sender.observe('design', 'witness-head', out.receipt).state, 'released');
  // 见证站只能查自己证书对应站点的本方来件。
  assert.throws(() => f.gateway.receipt(f.pins.mediation.pin, 'design', 'witness-head'),
    code('receipt_absent', 404));

  const exported = f.gateway.export('factory', 'design');
  assert.deepEqual(exported.items.map(item => item.id), ['witness-head']);
  assert.equal(Buffer.from(exported.items[0].content, 'base64').toString(), '当面交接的离线补报原件');
  assert.deepEqual(f.gateway.auditStream('factory', 'design').issues, []);
  assert.deepEqual(f.gateway.audit().issues, []);

  const log = f.gateway.witnessLog('factory', 'design');
  assert.deepEqual(log.items.map(item => [item.witness, item.outcome, item.receiptIndex]),
    [['mediation', 'accepted', out.receipt.index]]);

  // 原发送方恢复网络后普通路径送来同一帧：核对来由后原样重放，只有一份处置和回执。
  const normal = f.gateway.receive(f.pins.factory.pin, frame);
  assert.equal(normal.replayed, true);
  assert.equal(normal.receipt.digest, out.receipt.digest);
  assert.equal(f.gateway.audit().tail, out.receipt.index);

  // 同一见证报文原样重交同样幂等，见证记录不重复。
  const againWitness = f.gateway.receiveWitness(f.pins.mediation.pin, body);
  assert.equal(againWitness.replayed, true);
  assert.equal(againWitness.receipt.digest, out.receipt.digest);
  assert.equal(f.gateway.witnessLog('factory', 'design').items.length, 1);
});

test('第二帧已乱序等待缺口时，见证补报的第一帧解除正确等待，跨重启依然接续', t => {
  const f = fixture(t);
  const sender = f.sendStation('factory');
  const a = sender.stage('design', { id: 'gap-a', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('第一帧内容'));
  const b = sender.stage('design', { id: 'gap-b', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('第二帧内容'));
  const pin = f.pins.factory.pin;

  const early = f.gateway.receive(pin, sender.pending('design', b.id));
  assert.equal(early.receipt.statement.kind, 'buffered');
  assert.deepEqual(f.gateway.holdings('factory', 'design').items.map(item => item.id), ['gap-b']);

  f.reopen();
  f.at('2026-12-03T03:00:00.000Z');
  const filled = f.gateway.receiveWitness(f.pins.mediation.pin,
    witnessBody(f, sender.pending('design', a.id), { observedAt: now }));

  assert.equal(filled.watermark, 2);
  assert.equal(filled.receipt.statement.id, 'gap-a');
  assert.equal(filled.receipt.statement.kind, 'released');
  const bReceipt = f.gateway.receipt(pin, 'design', b.id);
  assert.equal(bReceipt.receipt.statement.kind, 'released');
  assert.deepEqual(f.gateway.export('factory', 'design').items.map(item => item.id), ['gap-a', 'gap-b']);
  assert.deepEqual(f.gateway.auditStream('factory', 'design').issues, []);
  assert.deepEqual(f.gateway.audit().issues, []);
  assert.deepEqual(f.gateway.witnessLog('factory', 'design').items.map(item => item.outcome), ['accepted']);
});

test('见证迟到返回 witness_expired，不写序号也不改动已有正式签收', t => {
  const f = fixture(t);
  const pin = f.pins.factory.pin;
  const sender = f.sendStation('factory');
  const first = sender.stage('design', { id: 'late-first', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('已签收首件'));
  const second = sender.stage('design', { id: 'late-second', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('迟到补报次件'));
  const accepted = f.gateway.receive(pin, sender.pending('design', 'late-first'));
  assert.equal(accepted.receipt.statement.kind, 'released');
  const tailBefore = f.gateway.audit().tail;

  // 观察于 01:00，提交于 09:00，间隔 8 小时，超过批准的 6 小时补报期限。
  f.at('2026-12-03T09:00:00.000Z');
  const lateBody = witnessBody(f, sender.pending('design', 'late-second'), { observedAt: now });
  assert.throws(() => f.gateway.receiveWitness(f.pins.mediation.pin, lateBody),
    code('witness_expired', 422));

  assert.equal(f.gateway.audit().tail, tailBefore);
  assert.equal(f.gateway.holdings('factory', 'design').stream.sequence, 1);
  assert.equal(f.gateway.witnessLog('factory', 'design').items.length, 0);
  const firstReceipt = f.gateway.receipt(pin, 'design', 'late-first');
  assert.equal(firstReceipt.receipt.statement.kind, 'released');
  assert.equal(firstReceipt.receipt.digest, accepted.receipt.digest);
  assert.equal(first.digest, accepted.receipt.statement.messageDigest);
});

test('登记站点但没有任何见证授权时返回 witness_unauthorized', t => {
  const f = fixture(t);
  const noGrantTrust = structuredClone(f.settings.trust);
  noGrantTrust.witnesses = [];
  const noGrant = openGateway({ ...f.settings, trust: noGrantTrust, database: ':memory:' }, () => now);
  t.after(() => noGrant.close());
  const body = witnessBody(f, enc(f.factory));
  assert.throws(() => noGrant.receiveWitness(f.pins.mediation.pin, body),
    code('witness_unauthorized', 403));
  assert.equal(noGrant.audit().tail, 0);
});

test('有见证资格但范围不含该来源流时返回 witness_out_of_scope，范围内仍可受理', t => {
  const f = fixture(t);
  const offScope = enc(f.factory, { stream: 'offscope', id: 'scope-x' });
  assert.throws(() => f.gateway.receiveWitness(f.pins.mediation.pin, witnessBody(f, offScope)),
    code('witness_out_of_scope', 403));
  assert.equal(f.gateway.audit().tail, 0);

  const inScope = enc(f.factory, { id: 'scope-design-ok' });
  const control = f.gateway.receiveWitness(f.pins.mediation.pin, witnessBody(f, inScope));
  assert.equal(control.watermark, 1);
  assert.equal(control.receipt.statement.kind, 'released');
  assert.deepEqual(f.gateway.audit().issues, []);
});

test('见证签名、见证密钥观察期和摘要绑定任一不满足都按安全失败处理', t => {
  const f = fixture(t);
  const frame = enc(f.factory);

  // 用原发送站密钥签署见证声明：见证身份签名必须来自协作站登记密钥。
  const forged = witnessBody(f, frame, { key: f.factory });
  assert.throws(() => f.gateway.receiveWitness(f.pins.mediation.pin, forged),
    code('witness_signature_unverified', 403));
  assert.equal(f.gateway.audit().tail, 0);

  // 见证密钥在观察时点尚未生效。
  const narrowTrust = structuredClone(f.settings.trust);
  narrowTrust.stations.find(station => station.id === 'mediation').messageKeys[0].notBefore =
    '2026-12-03T01:30:00.000Z';
  narrowTrust.stations.find(station => station.id === 'mediation').messageKeys[0].notAfter =
    '2026-12-03T02:00:00.000Z';
  const narrow = openGateway({ ...f.settings, trust: narrowTrust, database: ':memory:' }, () => now);
  t.after(() => narrow.close());
  assert.throws(() => narrow.receiveWitness(f.pins.mediation.pin, witnessBody(f, frame, { observedAt: now })),
    code('witness_key_inactive', 403));
  assert.equal(narrow.audit().tail, 0);

  // 见证声称的帧摘要与所附原件不一致。
  const badDigest = witnessBody(f, frame, { frameDigest: 'a'.repeat(64) });
  assert.throws(() => f.gateway.receiveWitness(f.pins.mediation.pin, badDigest),
    code('witness_binding', 422));
  const otherFrame = enc(f.factory, { id: 'another-material' });
  const rebind = witnessBody(f, frame, {
    id: otherFrame.claims.id,
    frameDigest: sha(canonical(otherFrame.claims))
  });
  assert.throws(() => f.gateway.receiveWitness(f.pins.mediation.pin, rebind),
    code('witness_binding', 422));
  assert.equal(f.gateway.audit().tail, 0);
});

test('观察时点原签发密钥已失效时，即使签发时有效也不能走见证补报', t => {
  const f = fixture(t);
  // 原发送站密钥区间覆盖签发时刻 01:00，但在观察时刻 02:00 之前已停用。
  const sourceTrust = structuredClone(f.settings.trust);
  sourceTrust.stations.find(station => station.id === 'factory').messageKeys[0].notBefore =
    '2026-12-03T00:00:00.000Z';
  sourceTrust.stations.find(station => station.id === 'factory').messageKeys[0].notAfter =
    '2026-12-03T01:30:00.000Z';
  const gw = openGateway({ ...f.settings, trust: sourceTrust, database: ':memory:' },
    () => '2026-12-03T02:00:00.000Z');
  t.after(() => gw.close());
  const frame = enc(f.factory, { sentAt: now });
  const body = witnessBody(f, frame, { observedAt: '2026-12-03T02:00:00.000Z' });
  assert.throws(() => gw.receiveWitness(f.pins.mediation.pin, body), code('key_inactive', 403));
  assert.equal(gw.audit().tail, 0);
});

test('受见证补报撞上同序号异材料时保全既有事实与冲突证据，审计保持完整', t => {
  const f = fixture(t);
  const pin = f.pins.factory.pin;
  const first = enc(f.factory, { id: 'conflict-a' }, '材料甲');
  const accepted = f.gateway.receive(pin, first);
  assert.equal(accepted.watermark, 1);

  const second = enc(f.factory, { id: 'conflict-b', seq: 1 }, '材料乙');
  const frozen = f.gateway.receiveWitness(f.pins.mediation.pin, witnessBody(f, second));
  assert.equal(frozen.frozen, true);
  assert.equal(frozen.alert.statement.kind, 'frozen');
  assert.equal(frozen.alert.statement.detail.kind, 'signed_conflict');
  assert.equal(frozen.alert.statement.detail.facts.proposed.pin, f.pins.mediation.pin);
  assert.equal(frozen.alert.statement.detail.facts.originals[0].claim.id, 'conflict-a');
  assert.equal(f.gateway.verifySignature(frozen.alert), true);

  const kept = f.gateway.receipt(pin, 'design', 'conflict-a');
  assert.equal(kept.frozen, true);
  assert.equal(kept.receipt.statement.kind, 'released');
  assert.throws(() => f.gateway.export('factory', 'design'), code('stream_frozen', 409));
  assert.deepEqual(f.gateway.audit().issues, []);
  assert.equal(f.gateway.witnessLog('factory', 'design').items[0].outcome, 'frozen');

  // 其他站点与流不受牵连。
  const independent = f.gateway.receive(f.pins.mediation.pin,
    enc(f.mediation, { from: 'mediation', id: 'mediation-own' }));
  assert.equal(independent.frozen, false);
  assert.equal(independent.watermark, 1);
  assert.deepEqual(f.gateway.audit().issues, []);
});

test('见证不能代替人工复核：review-required 的见证来件仍进入隔离待审', t => {
  const f = fixture(t);
  const sender = f.sendStation('factory');
  const staged = sender.stage('design', { id: 'witness-review', mediaType: 'text/plain', handling: 'review-required' },
    Buffer.from('需要本地复核的见证材料'));
  const out = f.gateway.receiveWitness(f.pins.mediation.pin,
    witnessBody(f, sender.pending('design', 'witness-review')));
  assert.equal(out.receipt.statement.kind, 'held');
  assert.deepEqual(out.receipt.statement.detail.reasons, ['local_review']);
  assert.equal(f.gateway.holdings('factory', 'design').items[0].id, 'witness-review');

  const decision = { id: 'witness-review', digest: staged.digest, operator: 'auditor',
    decision: 'release', reason: '核对见证观察记录与本地合成说明' };
  const done = f.gateway.review('factory', 'design', decision);
  assert.equal(done.watermark, 1);
  assert.equal(done.reviewed.statement.kind, 'released');
  assert.deepEqual(f.gateway.audit().issues, []);
});

test('见证补报经真实双向 TLS 端点提交，客户端证书站点即见证身份', async t => {
  const f = fixture(t, true);
  const tls = await f.transport();
  const sender = f.sendStation('factory');
  sender.stage('design', { id: 'tls-witness', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('TLS 链路上的见证原件'));
  const frame = sender.pending('design', 'tls-witness');

  const client = tls.client('mediation');
  const reply = await client.witnessReport(witnessBody(f, frame, { observedAt: now }));
  assert.equal(reply.status, 200);
  assert.equal(reply.data.watermark, 1);
  assert.equal(reply.data.receipt.statement.kind, 'released');
  assert.equal(reply.data.witness.witness, 'mediation');

  const unregistered = tls.client('unstaged');
  const denied = await unregistered.witnessReport(witnessBody(f, frame));
  assert.equal(denied.status, 403);
  assert.equal(denied.error.code, 'station_not_allowed');
});
