# 站间材料安全交换网关

用于两个协作站在同一受控主机上部署发送簿和接收网关。接收端监听回环地址，真实交换使用 TLS 1.3 双向认证。网关比对业务信任目录中的客户端证书指纹，并独立核对发送站的 Ed25519 报文签名、目标站、流水范围和正文摘要。发送端校验站点域名、CA 和接收端证书指纹。示例的站点身份和材料在临时目录生成，验收结束后销毁。

## 验证和运行

固定 Node.js 22.23.4，无第三方 npm 包。合成 X.509 证书由本地 OpenSSL 生成，报文与回执使用 Node 内置密码库。执行 `npm test`、`npm run build` 和 `npm run acceptance` 可验证受控的站间通信、隔离处置、按序放行与签收。

`npm start` 和 `node bin/gateway.js --help` 显示命令。接收端使用 `node bin/gateway.js serve` 后跟本地配置文件路径。配置包含 `trust`、`database`、`sealKey`、`tls`，可选 `port`，默认 7443。附件文件路径相对配置目录。服务端 TLS 的 `key`、`cert`、`ca` 分别指定服务私钥、服务证书和信任 CA 文件。授予能够读取本地配置与材料目录的服务账户所需的文件权限，并将私钥和数据库留在受控主机。

信任目录记录 `localStation`、`maxAgeSeconds`、`futureSeconds`、`stations`、`routes` 和 `receiptSeal`。每个远端站提供 `id`、`certificatePins`（叶证书 DER 的 SHA-256）及 `messageKeys`（每项填写 `id`、`publicKey`、`notBefore`、`notAfter`）。每条路由指定 `from`、`stream`、`mediaTypes` 和 `maxAhead`。回执印鉴填 `id` 和 `publicKey`。私钥由 `sealKey` 指向，且报文与回执使用不同密钥。接收库固定信任目录的首次绑定，变更语义配置后打开现有库会报冲突。单纯调整列表顺序不会改变绑定。

离线见证补报使用同一信任目录中的可选授权：顶层 `witnessMaxAgeSeconds` 设定批准的补报期限（观察时刻到提交时刻的最大间隔，秒）；`witnesses` 登记见证范围，每项为 `{ witness, from, stream, maxAgeSeconds? }`，`witness` 必须是已登记协作站，`from/stream` 必须指向已登记路由，`maxAgeSeconds` 可按范围覆盖全局期限。也可在路由上写 `witnesses: ['协作站编号']`（配合路由级 `witnessMaxAgeSeconds` 或全局期限）。见证授权随信任目录一起进入接收库指纹绑定。未配置见证授权时，见证端点对所有站点返回 `witness_unauthorized`，普通 `/v1/frames` 的在线时窗不受影响。

发送端使用 `node bin/sender.js` 下的 `stage`、`send`、`receipt` 和 `frame`。前三个命令均使用配置、传输流和材料编号，`stage` 再接媒体类型、处置标记和材料文件位置；`frame` 把已持久签发的完整原签发件（`{claims, signature, content}`）导出到指定文件，供当面交接和见证制作。发送配置使用 `identity`（`source`、`destination`、`keyId`、`streams`）、`database`、`signKey`、`receiverSeal`（回执印鉴 `id` 和公钥文件 `publicKey`）、`tls`、`port` 和 `serverPin`，可选 TLS `servername`，默认 localhost。发送簿固定站点身份，先持久签发再传输。同一传输流和材料编号可原样重试，换正文或声明需使用新编号。

协作站使用 `node bin/witness.js` 制作并提交真实的本地合成见证：`attest 见证配置 原签发件文件 见证报文输出文件 [观察时间ISO]` 用该站登记的 Ed25519 私钥对见证声明签名并写出补报报文；`submit 见证配置 见证报文文件` 经 mTLS 提交；`report 见证配置 原签发件文件 [观察时间ISO]` 一次完成制作与提交。见证配置包含 `witness`（须与客户端证书归属一致）、`keyId`、`witnessKey`（见证私钥 PEM，相对配置目录）、`tls`、`port`、`serverPin` 和可选 `servername`。

## 接收规则

- `POST /v1/frames` 通过已登记的 TLS 端点提交 JSON。正文包含 `claims`、`signature`、`content`。签名和正文均为标准 Base64。签名对键名递增的 UTF-8 JSON 声明执行 Ed25519。
- 声明字段为 `version`、`from`、`to`、`stream`、`id`、`seq`、`prior`、`sentAt`、`keyId`、`mediaType`、`handling`、`payloadDigest`。版本为 1，序号从 1 开始，前一帧字段分别填写前一份规范声明的 SHA-256 或首帧的 64 个 0。时间为 UTC、含三位毫秒，正文最多 192 KiB。支持纯文本、PDF 和 PNG，`handling` 接受 routine 或 review-required。
- 接收顺序以每个来源站和传输流的持久水位为准。有缺口的合规来件在允许的距离内暂存，先验证材料及身份，随后等缺口补齐。校验要求包括签发时密钥已生效、到达时符合接收时窗、正文与签发摘要一致。
- 连续帧遇到复核标记或路由、媒体不匹配会进入隔离。被拦材料的正文不会通过通信接口返回。媒体识别核对协议声明与基本格式标记，材料内容供后续业务核对。只标记为人工复核的来件可以放行。不可放行的材料由本地经办人拒绝，拒绝也会留下正式处置和签收序号。
- 同一材料编号或序号出现互斥的有效签发时，网关保全该流和签发证据，停止进一步接收和导出。其他站点与流独立。在来源或正文验证失败之前不产生签收凭据。
- `GET /v1/receipts/{stream}/{id}` 只按通信证书对应站点查本方来件。响应区分暂存、隔离、放行、拒绝和保全。发送簿先验证印鉴和来件绑定再更新本地状态；较旧的暂存凭据不覆盖较新的正式处置。
- `POST /v1/witness-reports` 接收独立见证的离线补报（同样走已登记 mTLS 端点）。正文为 `{ witness: { claims, signature }, frame }`，`frame` 是原发送站的完整签发信封。见证声明字段为 `version`、`witness`、`keyId`、`observedAt`、`from`、`stream`、`id`、`seq`、`frameDigest`、`payloadDigest`，版本为 1；见证签名对键名递增的 canonical JSON 声明执行 Ed25519，密钥必须是 `witness` 站登记的报文密钥，且在 `observedAt` 时点有效。`frameDigest` 是原声明 canonical SHA-256，`payloadDigest` 是正文摘要。
- 见证门控依次为：TLS 证书归属与 `witness` 声明一致；该协作站存在覆盖 `(from, stream)` 的预先登记授权；见证签名通过且见证密钥在观察时有效；观察时间不超出时钟偏差、提交距观察不超过批准的补报期限；见证摘要与所附原件逐字段绑定。随后网关仍用原发送站登记密钥独立验证 `frame` 签名、密钥在签发与观察时点的有效性、目标站、路由、正文摘要和媒体标记——在线 `maxAgeSeconds` 时窗只约束普通 `/v1/frames` 路径，见证路径改由补报期限约束，两条路径的独立签发来源都不放宽。
- 见证失败按类区分错误码：无任何见证授权为 `witness_unauthorized`（403），有授权但不含该来源流为 `witness_out_of_scope`（403），超过补报期限为 `witness_expired`（422）；签名/密钥/绑定失败分别为 `witness_signature_unverified`、`witness_key_inactive`、`witness_binding`。这些拒绝发生在写事务之前，不分配正式序号、不写材料行、不新增回执，也不更改已有确认签收。
- 合法见证补报与普通来件进入同一顺序处理核心：同编号同摘要的重复提交（无论来自普通路径还是见证路径）原样返回既有处置并标记 `replayed`，见证仍记录各自来由；同一 `(route,id)` 或 `(route,seq)` 出现互斥有效签发时照旧保全冲突证据。乱序时已暂存的第二帧等待缺口时，补报的第一帧经同一 `drain` 解除正确等待。每个材料最终只有一个处置和一份对原发送站的正式回执，回执声明的 `detail.witness` 留存见证站、观察时间与见证摘要；见证记录写入 `witness_reports`，可用 `gateway witness-log 配置 来源站 传输流` 核对。已放行见证材料在导出与 `audit` 时会重新验证原签发链和留存见证（含期限），审计完整性规则不变。

## 离线见证补报演练

`npm run acceptance` 在原有乱序、复核、签收和导出流程之后，自动用 OpenSSL 合成 mediation 协作站证书与 Ed25519 见证密钥：factory 在独立的 `identity` 流签发 `witness-first`，`sender frame` 导出原签发件；`bin/witness.js attest` 生成观察时间为两小时前的真实见证报文，`bin/witness.js submit` 经 mTLS 提交；网关放行后 `sender receipt` 由原发送站核对正式回执，`sender send` 再走普通路径重复同一帧并得到同一回执，`gateway export` 与 `gateway witness-log`、`gateway audit` 全部通过。`tests/witness.test.js` 覆盖成功接续、缺口解除与重启、三类拒绝、签名与绑定失败、同序号异材料冲突保全、复核不被见证绕过以及真实 TLS 端点。

## 本地复核与交付

以受信任的本地服务账户运行 CLI。使用 `holdings` 查询隔离声明，`review` 读取包含 `id`、`digest`、`decision`、`operator`、`reason` 的处置记录，`decision` 可为 release 或 deny。复核需匹配当前隔离条目和原签发摘要。重复提交同一处置可以取回原回执。

`export` 输出已经放行、正文及印鉴都通过检查的材料。导出返回下一页所用的签收序号。材料正文以 Base64 输出，不接收对端提供的文件名或路径。`witness-log` 列出某来源流上已入库的见证补报记录（见证站、观察与提交时间、结果、关联回执号）。`audit` 核对回执链与原签发证据，`audit-stream` 核对每条传输流的连续处置和水位。输出包括已检查的范围和问题，发现完整性问题时退出码为 2。分页核验可在受信任的本地数据库内定位异常，另行保管真实的对外签收凭据才能比对数据库尾部是否被截断。
