import { mkdir, readFile, stat, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { createLink } from '../delivery/link.js';
import { createWitnessReport } from '../delivery/witness.js';
import { canonical, demand, parseJson, shape, sha } from '../wire/value.js';

const usage = {
  usage: 'node bin/witness.js 命令 见证配置文件 [参数]',
  commands: [
    'attest 配置文件 原签发件文件 见证报文输出文件 [观察时间ISO]  —— 用见证站私钥制作真实合成见证',
    'submit 配置文件 见证报文文件                                          —— 经双向 TLS 提交受见证补报',
    'report 配置文件 原签发件文件 [观察时间ISO]                            —— 制作见证并立即提交',
    '--help 显示本说明'
  ],
  config: {
    witness: '预登记协作站编号（须与 TLS 证书归属一致）',
    keyId: '该站登记的见证报文密钥编号',
    witnessKey: '见证 Ed25519 私钥 PEM（相对配置目录）',
    tls: { key: '客户端 TLS 私钥', cert: '客户端证书', ca: '信任 CA' },
    port: '接收网关端口，默认 7443',
    serverPin: '接收站叶证书 DER 的 SHA-256',
    servername: '可选，默认 localhost'
  }
};

async function bounded(file, limit) {
  const info = await stat(file);
  demand(info.isFile() && info.size <= limit, 'input_bounds', '输入文件不存在或太大');
  const bytes = await readFile(file);
  demand(bytes.length <= limit, 'input_bounds', '输入文件超过大小限制');
  return bytes;
}

async function main() {
  const [command, configFile, ...args] = process.argv.slice(2);
  if (command === undefined || command === '--help' || command === '-h') {
    console.log(JSON.stringify(usage, null, 2));
    return;
  }
  demand(['attest', 'submit', 'report'].includes(command) && configFile,
    'witness_usage', '用法为 node bin/witness.js attest|submit|report 见证配置文件 ...');
  const settings = parseJson(await bounded(resolve(configFile), 32_768));
  shape(settings, ['witness', 'keyId', 'witnessKey', 'tls'], ['port', 'serverPin', 'servername']);
  shape(settings.tls, ['key', 'cert', 'ca']);
  const directory = dirname(resolve(configFile));
  const file = pathname => resolve(directory, pathname);
  const witnessKey = await bounded(file(settings.witnessKey), 8192);
  const tls = {
    key: await bounded(file(settings.tls.key), 16_384),
    cert: await bounded(file(settings.tls.cert), 65_536),
    ca: await bounded(file(settings.tls.ca), 65_536)
  };

  function link() {
    return createLink({
      port: settings.port,
      serverPin: settings.serverPin,
      servername: settings.servername,
      ...tls
    });
  }

  async function submitReport(report) {
    const result = await link().witnessReport(report);
    demand(!result.error && (result.data?.receipt || result.data?.alert || result.data?.witness),
      result.error?.code ?? 'witness_missing', result.error?.message ?? '网关未返回见证处理结果', result.status);
    console.log(JSON.stringify(result.data, null, 2));
    return result.data;
  }

  if (command === 'attest') {
    const [frameFile, reportFile, observedAt] = args;
    demand(frameFile && reportFile && args.length <= 3,
      'witness_usage', 'attest 需要 原签发件文件 见证报文输出文件 [观察时间]');
    const frame = parseJson(await bounded(resolve(frameFile), 300_000));
    const report = createWitnessReport(frame, settings, witnessKey, observedAt);
    const output = resolve(reportFile);
    await mkdir(dirname(output), { recursive: true, mode: 0o700 });
    await writeFile(output, JSON.stringify(report, null, 2), { mode: 0o600 });
    const digest = sha(canonical(report.witness.claims));
    console.log(JSON.stringify({
      report: output,
      attestationDigest: digest,
      witness: report.witness.claims.witness,
      observedAt: report.witness.claims.observedAt,
      from: report.witness.claims.from,
      stream: report.witness.claims.stream,
      id: report.witness.claims.id,
      seq: report.witness.claims.seq,
      frameDigest: report.witness.claims.frameDigest
    }, null, 2));
    return;
  }

  if (command === 'submit') {
    const [reportFile] = args;
    demand(reportFile && args.length === 1, 'witness_usage', 'submit 需要一个见证报文文件');
    const report = parseJson(await bounded(resolve(reportFile), 300_000));
    await submitReport(report);
    return;
  }

  const [frameFile, observedAt] = args;
  demand(frameFile && args.length <= 2, 'witness_usage', 'report 需要 原签发件文件 [观察时间]');
  const frame = parseJson(await bounded(resolve(frameFile), 300_000));
  const report = createWitnessReport(frame, settings, witnessKey, observedAt);
  await submitReport(report);
}

main().catch(error => {
  console.error(JSON.stringify({ error: { code: error.code ?? 'witness_failure', message: error.message } }));
  process.exitCode = 1;
});
