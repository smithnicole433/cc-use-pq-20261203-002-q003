import { verify } from 'node:crypto';
import { packet } from '../wire/envelope.js';
import { canonical, demand, instant, sha } from '../wire/value.js';
import { getWitnessReport } from './state.js';

function verifyWitnessRetention(db, trust, item) {
  const marker = item.witness;
  if (!marker) {
    return;
  }
  const row = getWitnessReport(db, marker.attestationDigest);
  demand(row && row.route === item.route && row.frame_digest === item.digest,
    'witness_record_absent', '已入库的见证记录缺失或不匹配', 409);
  const attestation = JSON.parse(row.attestation_json);
  const scope = trust.witnessScope(row.witness, item.claims.from, item.claims.stream);
  demand(scope, 'witness_scope_changed', '见证范围与固定信任目录不符', 409);
  const station = trust.station(row.witness);
  const witnessKey = station?.keys.get(row.witness_key_id);
  const observedAt = Date.parse(row.observed_at);
  demand(witnessKey && Number.isFinite(observedAt)
    && observedAt >= witnessKey.notBefore && observedAt < witnessKey.notAfter,
    'witness_key_inactive', '见证密钥在观察时点不适用', 409);
  const signed = Buffer.from(canonical(attestation.claims));
  const signatureBytes = Buffer.from(row.signature, 'base64');
  demand(signatureBytes.length === 64
    && verify(null, signed, witnessKey.key, signatureBytes),
  'witness_signature_unverified', '留存见证签名验证失败', 409);
  const submittedAt = Date.parse(row.submitted_at);
  demand(Number.isFinite(submittedAt)
    && submittedAt - observedAt <= scope.deadlineMs
    && submittedAt - observedAt >= -trust.clockSkewMs,
  'witness_expired', '留存见证超出批准的补报期限', 409);
  demand(attestation.claims.frameDigest === item.digest
    && attestation.claims.payloadDigest === item.claims.payloadDigest,
  'witness_binding', '留存见证与原签发摘要不一致', 409);
}

export function authenticateRetained(db, trust, item) {
  const saved = db.one('SELECT body FROM packets WHERE route=? AND id=?', item.route, item.id);
  demand(saved?.body, 'material_body_absent', '已留存材料缺少正文', 409);
  const raw = {
    claims: item.claims,
    signature: item.signature,
    content: Buffer.from(saved.body).toString('base64')
  };
  const verified = packet(raw);
  const route = trust.authenticateSource(verified);
  demand(route.key === item.route && verified.digest === item.digest
    && verified.claims.prior === item.prior && verified.claims.id === item.id
    && verified.claims.seq === item.sequence && sha(verified.bytes) === verified.claims.payloadDigest,
  'retained_provenance', '已留存材料与原签发证据不一致', 409);
  if (item.witness) {
    verifyWitnessRetention(db, trust, item);
  } else {
    trust.requireFresh(verified, item.firstSeen);
  }
  return verified;
}

function verifyHeader(trust, raw) {
  const claim = raw.claim;
  const signed = canonical(claim);
  const signatureBytes = Buffer.from(raw.signature, 'base64');
  demand(sha(signed) === raw.digest && signatureBytes.length === 64,
    'freeze_material_digest', '保全证据摘要不一致', 409);
  return trust.authenticateSource({
    claims: claim, sentAt: instant(claim.sentAt, '保全报文签发时间'), signed, signatureBytes
  }).key;
}

export function verifyFreeze(trust, record, route, proof) {
  const { detail } = proof.statement;
  if (!record?.frozen || canonical(record.freezeEvidence) !== canonical(detail) || detail.at !== proof.statement.occurredAt) {
    return false;
  }
  try {
    const { proposed, originals, expectedPredecessor } = detail.facts;
    if (!proposed || proposed.digest !== proof.statement.messageDigest || verifyHeader(trust, proposed) !== route) {
      return false;
    }
    if (detail.kind === 'chain_disagreement') {
      return proposed.claim.prior !== expectedPredecessor;
    }
    if (detail.kind !== 'signed_conflict' || !Array.isArray(originals) || originals.length === 0) {
      return false;
    }
    return originals.every(original => original.digest !== proposed.digest
      && (original.claim.id === proposed.claim.id || original.claim.seq === proposed.claim.seq)
      && verifyHeader(trust, original) === route);
  } catch {
    return false;
  }
}
