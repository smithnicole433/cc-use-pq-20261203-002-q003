import { createPrivateKey, sign } from 'node:crypto';
import { packet } from '../wire/envelope.js';
import { canonical, demand, instant, label } from '../wire/value.js';
import { WITNESS_VERSION } from '../wire/witness.js';

// 协作站用自己登记的 Ed25519 报文私钥，对当面实际收到的原签发件制作见证。
// 输出可直接 POST 到 /v1/witness-reports 的完整补报报文。
export function createWitnessReport(frameRaw, identity, privateKeyBuffer, observedAtIso) {
  demand(identity && typeof identity === 'object', 'witness_identity', '缺少见证站身份配置');
  const witness = label(identity.witness, '见证站');
  const keyId = label(identity.keyId, '见证密钥编号');
  let key;
  try {
    key = createPrivateKey(privateKeyBuffer);
  } catch {
    demand(false, 'witness_key_unreadable', '无法读取见证站签名私钥');
  }
  demand(key.asymmetricKeyType === 'ed25519', 'bad_witness_key', '见证签名需要 Ed25519 私钥');

  const frame = packet(frameRaw);
  const observedAt = instant(observedAtIso ?? new Date().toISOString(), '观察时间');
  const claims = {
    version: WITNESS_VERSION,
    witness,
    keyId,
    observedAt: new Date(observedAt).toISOString(),
    from: frame.claims.from,
    stream: frame.claims.stream,
    id: frame.claims.id,
    seq: frame.claims.seq,
    frameDigest: frame.digest,
    payloadDigest: frame.claims.payloadDigest
  };
  const signature = sign(null, Buffer.from(canonical(claims)), key).toString('base64');
  return { witness: { claims, signature }, frame: frameRaw };
}
