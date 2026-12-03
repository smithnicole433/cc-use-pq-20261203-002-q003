import { verify } from 'node:crypto';
import { holds } from '../wire/envelope.js';
import { witnessReport, witnessSummary } from '../wire/witness.js';
import { demand, hashText, instant } from '../wire/value.js';
import { admitPacket } from './ingress.js';
import { insertWitnessReport } from '../ledger/state.js';

// 受独立见证的离线补报入口。
// 见证站通过 mTLS 证书确定身份；见证签名证明它在 observedAt 实际收到过绑定摘要的
// 原签发件。网关仍独立核对原发送站签名、正文摘要、媒体与路由，见证不替代签发。
// 迟到、无权见证、超出见证范围在这里以不同错误码拒绝，且发生在写事务之前，
// 因而不消耗正式序号，也不触碰已有签收。
export function receiveWitnessReport(db, trust, seal, pin, body, at) {
  const atMs = instant(at, '接收时间');
  const peerPin = hashText(pin, 'TLS 指纹');
  const peer = trust.fromCertificate(peerPin);
  const report = witnessReport(body);
  const summary = witnessSummary(report);
  const claims = report.claims;
  const observedAtMs = report.observedAtMs;

  demand(claims.witness === peer, 'witness_binding', '见证声明与双向 TLS 证书站点不符', 403);

  const scope = trust.witnessScope(peer, claims.from, claims.stream);
  if (!scope) {
    const hasAnyGrant = trust.witnessScopesFor(peer).length > 0;
    demand(false, hasAnyGrant ? 'witness_out_of_scope' : 'witness_unauthorized',
      hasAnyGrant ? '该协作站的见证范围不含此来源与传输流' : '该协作站未获得任何见证授权', 403);
  }

  const witnessStation = trust.station(peer);
  const witnessKey = witnessStation?.keys.get(claims.keyId);
  demand(witnessKey
    && observedAtMs >= witnessKey.notBefore
    && observedAtMs < witnessKey.notAfter,
  'witness_key_inactive', '见证密钥在观察时点未登记或已失效', 403);
  demand(verify(null, Buffer.from(report.signed), witnessKey.key, report.signatureBytes),
    'witness_signature_unverified', '见证签名未通过验证', 403);

  demand(observedAtMs <= atMs + trust.clockSkewMs,
    'witness_time_invalid', '观察时间晚于接收时钟允许的偏差', 422);
  demand(atMs - observedAtMs <= scope.deadlineMs,
    'witness_expired', '见证补报已超过批准的补报期限', 422);

  const frame = report.frame;
  demand(claims.frameDigest === frame.digest && claims.payloadDigest === frame.claims.payloadDigest,
    'witness_binding', '见证摘要与所附原签发件不一致', 422);
  demand(claims.from === frame.claims.from && claims.stream === frame.claims.stream
    && claims.id === frame.claims.id && claims.seq === frame.claims.seq,
    'witness_binding', '见证记载的来源、流、编号与原签发件不符', 422);

  // 独立核对原签发来源：观察时点原签发密钥也须处于有效期。
  const route = trust.authenticateSource(frame, observedAtMs);
  const reasons = holds(frame, route);
  demand(!reasons.includes('payload_digest'), 'payload_integrity', '材料正文与其签发摘要不一致', 422);

  const marker = {
    via: 'witness-report',
    attestationDigest: report.digest,
    witness: claims.witness,
    keyId: claims.keyId,
    observedAt: claims.observedAt
  };

  return db.write(() => {
    const outcome = admitPacket(db, trust, seal, route, frame, at, peerPin, reasons, marker);
    const outcomeKind = outcome.frozen ? 'frozen' : outcome.replayed ? 'replayed' : 'accepted';
    insertWitnessReport(db, {
      attestationDigest: report.digest,
      route: route.key,
      frameId: frame.claims.id,
      seq: frame.claims.seq,
      frameDigest: frame.digest,
      payloadDigest: frame.claims.payloadDigest,
      witness: claims.witness,
      witnessKeyId: claims.keyId,
      witnessPin: peerPin,
      observedAt: claims.observedAt,
      submittedAt: at,
      outcome: outcomeKind,
      receiptIdx: outcome.receipt?.index ?? outcome.alert?.index ?? null,
      attestationJson: JSON.stringify({ claims, signature: report.signature }),
      signature: report.signature
    });
    return { ...outcome, witness: summary };
  });
}
