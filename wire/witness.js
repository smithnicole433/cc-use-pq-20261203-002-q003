import { packet } from './envelope.js';
import { base64, canonical, demand, hashText, instant, label, safeNum, sha, shape } from './value.js';

export const WITNESS_VERSION = 1;
export const WITNESS_CLAIM_KEYS = ['version', 'witness', 'keyId', 'observedAt', 'from', 'stream',
  'id', 'seq', 'frameDigest', 'payloadDigest'];

// 见证声明本身的解析与规范化。见证签名覆盖键名递增的 UTF-8 JSON 声明，
// 与报文签名使用同一套 canonical 规则，但签名密钥属于见证协作站。
export function witnessClaims(decoded) {
  const raw = shape(decoded, WITNESS_CLAIM_KEYS);
  const claims = {
    version: safeNum(raw.version, '见证协议版本', 1, 1),
    witness: label(raw.witness, '见证站'),
    keyId: label(raw.keyId, '见证密钥编号'),
    observedAt: raw.observedAt,
    from: label(raw.from, '原签发来源站'),
    stream: label(raw.stream, '限定传输流'),
    id: label(raw.id, '材料编号'),
    seq: safeNum(raw.seq, '材料序号', 1, 2_147_483_647),
    frameDigest: hashText(raw.frameDigest, '原签发帧摘要'),
    payloadDigest: hashText(raw.payloadDigest, '材料正文摘要')
  };
  const observedAtMs = instant(claims.observedAt, '观察时间');
  const signed = canonical(claims);
  return { claims, observedAtMs, signed, digest: sha(signed) };
}

// 受见证补报报文：{ witness: { claims, signature }, frame: 原签发完整报文 }。
// frame 必须是原发送站签发的完整信封，见证只绑定其摘要，绝不替代其签名。
export function witnessReport(decoded) {
  const outer = shape(decoded, ['witness', 'frame']);
  const attestation = shape(outer.witness, ['claims', 'signature']);
  const parsed = witnessClaims(attestation.claims);
  const signatureBytes = base64(attestation.signature, '见证签名', 64);
  demand(signatureBytes.length === 64, 'invalid_signature', '见证签名字节长度不符');
  const frame = packet(outer.frame);
  return {
    ...parsed,
    signature: attestation.signature,
    signatureBytes,
    frame
  };
}

export function witnessSummary(report) {
  const { claims, observedAtMs, digest } = report;
  return {
    attestationDigest: digest,
    witness: claims.witness,
    keyId: claims.keyId,
    observedAt: claims.observedAt,
    observedAtMs,
    from: claims.from,
    stream: claims.stream,
    id: claims.id,
    seq: claims.seq,
    frameDigest: claims.frameDigest,
    payloadDigest: claims.payloadDigest
  };
}
