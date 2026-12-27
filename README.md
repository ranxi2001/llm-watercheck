<div align="center">

<img src="docs/images/logo.svg" width="72" alt="llm-watercheck logo" />

# llm-watercheck

### 你的 LLM 中转站，掺水了吗？

**答对，不代表没掺水。** 逐题测量**推理 token 密度**、拟合**输入计费**、验 **Claude 签名**——
盯住中转站造不了假的三个信号。

[简体中文](README.md) · [English](README.en.md)

[![在线版 watercheck.dev](https://img.shields.io/badge/在线版-watercheck.dev-1461ec.svg)](https://watercheck.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![Stars](https://img.shields.io/github/stars/ranxi2001/llm-watercheck?style=flat)](https://github.com/ranxi2001/llm-watercheck/stargazers)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](#参与贡献)

</div>

<a href="https://watercheck.dev/">
  <img src="docs/images/site-home.jpg" alt="watercheck.dev 首页：你的 LLM 中转站，掺水了吗？" width="100%" />
</a>

<div align="center">

**👆 这是配套站点 [watercheck.dev](https://watercheck.dev/)** —— [在线检测](https://watercheck.dev/check/) · [市场行情](https://watercheck.dev/market/) · [方法论博客](https://watercheck.dev/blog/) · [检测总论](https://watercheck.dev/blog/llm-api-watercheck-methods/)

</div>

---

| 工具 | 测什么 | 一句话 |
|---|---|---|
| `watercheck.py` | **推理降档** | 推理 token 密度分布——掺水渠道唯一造不了假的信号 |
| `tokencheck.py` | **输入 token 膨胀** | 已知计数探针 + 最小二乘拟合，分离固定注入与比例放大 |
| `sigparse.py` | **Claude 签名验真** | 解析 thinking 签名信封做筛查，篡改回传做决定性验证 |
| [在线版](https://watercheck.dev/check/) | 三项全测 | 填地址和 key 就出验真报告，支持 OpenAI / Anthropic / Gemini 三种协议 |

<table>
<tr>
<td width="50%"><a href="https://watercheck.dev/check/"><img src="docs/images/site-check.jpg" alt="在线检测：三平台三模块" /></a></td>
<td width="50%"><a href="https://watercheck.dev/market/"><img src="docs/images/site-market.jpg" alt="市场行情：上游供给报价汇总" /></a></td>
</tr>
<tr>
<td align="center">在线检测：三平台 · 三模块 · 出验真报告</td>
<td align="center">市场行情：价格偏差本身就是一种掺水信号</td>
</tr>
</table>

---

## 问题在哪

越来越多的第三方 API 中转以「官key」「满血版」的名义转售前沿推理模型，其中一些在偷偷动手脚：

- 你传的 `reasoning_effort` 在服务端被压低，传什么都没用；
- 你的请求被路由到更便宜的、推理受限的池子；
- 你的 prompt 里被塞进模板，平白多出几千 input token（注入）。

**跑分测不出来。** 公开题库的题目太浅，被压过的模型照样能答对大半。我们实测到过一条渠道：**答对数比真官key 基线还高，推理却是被封顶的**（见下表）。

## 核心洞察

渠道造不了假的，是 `reasoning_tokens`（`usage.completion_tokens_details.reasoning_tokens`）的**分布**：

- **真推理**的 token 量随题目难度大幅波动：简单题几十、难题几百，该多该少；
- **被压过的推理**会被钉在一个又低又窄的地板带里：effort 开到 high，五道不同类型的难题推理量整齐地贴着 14 左右，还快得整齐。

我们把这组特征叫**降档签名（downgrade signature）**。

## 实测对照

同题、同参数，2026-12-24 实测三条渠道（名称已匿名）：

| 渠道 | 糖果 ×8 | 硬题 ×10 | 硬题 Reason 中位 | 逐题 Reason | 单发耗时 |
|---|---|---|---|---|---|
| 健康官key（基线） | 8/8 | 8/10 | **61** | 59 / 60 / 68 / 75 / 266，随题波动 | 15–25s |
| 渠道 A（降档） | 8/8 | **10/10** | **14** | 14 / 14 / 14 / 15 / 79，贴地板 | 3–5s |
| 渠道 B（降档） | 6/8、7/8（两轮） | 9/10、10/10 | **14** | 9 / 10 / 14 / 25 / 145，贴地板 | 3–5s |

渠道 A 的答对数比基线还高，照样是降档货。只看分数，永远发现不了。

## 快速开始

```bash
git clone https://github.com/ranxi2001/llm-watercheck.git
cd llm-watercheck

echo "sk-..." > key1.txt   # key 只从文件读，绝不打印
python3 watercheck.py \
    --base-url https://your-relay.example/v1 \
    --key-file key1.txt \
    --model gpt-6.3-astra
```

一把命令 A/B 对照两条线（比如同一家的「标准版」和「顶配版」）：

```bash
python3 watercheck.py --base-url https://your-relay.example/v1 \
    --key-file standard.txt --key-file premium.txt
```

### 输出示例

```
===== key1 (premium.txt) =====
[candy x8 low] ok 8/8 | correct 8/8 | reason median 74 | in median 192 | time 6.1-24.7s
[hard x10 high] ok 10/10 | correct 8/10 | reason median(correct) 61 | reason median(all) 63 | in median 60
  round-table: OK r=266 21s | OK r=79 15s
  lattice-path: OK r=60 16s | OK r=119 19s
  ...
```

## 测法

全部请求走 `POST {base_url}/chat/completions`，body 只传三个字段（不传 temperature / max_tokens / stream），保证跨渠道可比：

```json
{
  "model": "gpt-6.3-astra",
  "messages": [{"role": "user", "content": "<题目>"}],
  "reasoning_effort": "low | high"
}
```

| 电池 | 设置 | 测什么 |
|---|---|---|
| 糖果题 ×8 发 | `reasoning_effort=low` | 答对数（标准答案 21）＋**注入检查**：`prompt_tokens` 应约 192，多出几千说明链路在偷塞模板 instructions |
| 硬题 5 题 ×2 发 | `reasoning_effort=high` | 推理密度：圆桌排列（960）、格点路径（110）、条件概率（1/3）、递推数列（24470）、错排（265） |

## 判读标准

| 信号 | 健康 | 降档签名 |
|---|---|---|
| 硬题 Reason 中位 | ~60+，随难度变化 | ~14，多数题贴在 9–27 的地板带 |
| 逐题波动 | 大（例：59 → 266） | 平——每道题「想」的一样多 |
| 难题单发耗时 | 15–25s | 整齐地 3–5s |
| 糖果题 prompt_tokens | ≈192 | ≈192（降档）或多出几千（注入，另一种掺水） |

四条经验：

1. **分布 > 分数**：定性看 Reason 分布，答对数只是旁证；
2. **至少跑两轮**：池子类渠道会轮换成员，单轮可能翻转，两轮同签名才算结论；
3. **速度是旁证**：快 + 推理贴地板同时出现基本实锤，只有快不算；
4. **被拦 ≠ 降智**：有些中转的 WAF 会拦脚本 UA，脚本已自带浏览器 UA，被拦是拦截问题、不要混淆。

## Claude 线：`sigparse.py` 签名取证

推理密度测法不适用于 Anthropic 线，但 Claude 有另一个更强的取证物：每个扩展思考块都带一个 `thinking.signature`——由 Anthropic 服务器签发的 Base64 嵌套 Protobuf **AEAD 信封**。里面的思考内容是密文、读不了，但 AEAD 的附加认证数据（AAD）头**只认证、不加密**，零依赖即可解析：

```bash
# 存好的 Anthropic 响应 JSON，或一串原始签名
python3 sigparse.py --file response.json

# 在线采样一个 Anthropic 兼容端点
python3 sigparse.py --fetch --base-url https://relay.example \
    --key-file key.txt --model claude-opus-5 --samples 6
```

AAD 泄露什么，取决于信封的密钥代际：

| 代际 | AAD 内容 | 能读出什么 |
|---|---|---|
| 旧槽位 | 明文写着真实模型名 + 上游**组织 UUID** | 中转标签背后的真模型、稳定的号池指纹 |
| 新槽位 | 16 字节头：只剩内部模型枚举 ID + `"thinking"` | 无名无 UUID——枚举字典靠 `--enum-map` 用已知真线采样自建 |

**静态解析只是筛查，不是证明。** 野外已经出现格式级完美的伪造签名：信封是程序合成的、模型名跟着请求走、静态检查全过。堵这个洞要靠两个主动检查：

1. **稳定性（`--samples N`）**——单账号线由同一个上游组织签发，组织 UUID 每次调用都相同，伪造者每发用 `uuid4()` 现编一个就会露；但真号池线本来就会在多个组织间轮换，UUID 不同只是提示去跑第 2 项，不是结论。
2. **回传篡改测试（`--tamper-test`）**——决定性测试。工具先取一段真 thinking 块，再分别用「改一个字符」「非 Base64 乱码」「截断一半」的签名回传续接：真上游全部 4xx 拒绝；凡是无条件剥离历史 thinking 块的网关、或根本不验签的假后端，会全部 200 放行——这就证明签名*经这条链路*没有任何密码学保证。

```bash
python3 sigparse.py --tamper-test --base-url https://relay.example \
    --key-file key.txt --model claude-opus-5
```

实测校准（2026-12-25，两条匿名商用 CC-Max 线、经中转网关采样）：两条都通过篡改测试（原样 200、三种篡改全 400）。但 AAD 格式完全不同——一条 135 字节、枚举 16、每发换组织（号池轮换）；另一条 347 字节、枚举 36、组织稳定，还多出嵌套字段和一个**随墙钟走的明文 Unix 时间戳**。结论：AAD 布局随代际和线路变化，枚举 ID 不能跨格式套用，「永远不泄露时间」也不对所有格式成立。解析要做通用，校准要逐线做。

隐私：组织 UUID 能定位真实上游账号，输出默认脱敏、只给一段 SHA-256 短指纹（足够判断同池/异池）。`--show-uuid` 仅限本地使用，真实 UUID 绝不要写进任何公开报告。

## 输入计费：`tokencheck.py` 测输入 token 膨胀

密度和签名管的是「输出侧」，输入侧有它自己的造假：**你按中转上报的 `prompt_tokens` 付钱，而不是按你实际发出的 token 数**——而上报数是可以注水的。促使我们写这个工具的实测线索是：同一个请求、零缓存、只回一个 OK，上报输入 token 一次 300、通常 633、异常时 1564。顺着这条线索逐线排查，注水分离出三种形态：

- **固定注入**——每请求恒定多报一个固定值：一条线对同一段正文报 578，干净线只报约 188（多出约 +390，是塞进去的模板）；另一条更夸张，固定 +约 3.5k；
- **比例放大**——某主打高速的线路，四条接入线表现完全一致：标准计数 1,967 的英文正文，上报 4,763（约 ×2.42）；换中文正文比例约 ×1.95；正文减半，上报按比例缩。同批其他线路全部精确报 1,967；
- **报数不稳定**——同一请求每次报数都不一样，计数器本身就是假的。

`tokencheck.py` 发一组已知计数的探针正文（短/中/长 × 英文/中文，`max_tokens=1`），每段重复发，读回上报数，做最小二乘拟合：

```
上报 ≈ a × 真实 + b
```

| 拟合结果 | 判定 |
|---|---|
| a ≈ 1，b ≈ 0 | 干净（b 里含聊天模板的固有开销） |
| a ≈ 1，b 明显 > 0 | 固定注入，每请求约 +b |
| a 明显 > 1 | 比例放大，约 ×a（b 同时报出，两者可并存） |
| 同一探针报数飘忽 | 报数不稳定，本身即红旗 |

```bash
python3 tokencheck.py --base-url https://relay.example/v1 \
    --key-file key1.txt [--key-file key2.txt] [--model gpt-6.3-astra]

python3 tokencheck.py --self-test   # 合成场景自检，不联网
```

辅助检查：差分斜率（相邻探针的上报差/真实差，不受固定注入影响）；给了两个 key 时再做一条线对另一条线的相对拟合。真实计数是内置的 cl100k_base 值；环境里装了 `tiktoken` 时会实时重算，`--encoding o200k_base` 可对齐新模型（中文计数随分词器版本变化大，英文基本不动）。

拟合这个思路来自一线，不是我们发明的：一位用户在自己的生产流量上把上报 token 对正文长度做回归，拟合出 `上报 ≈ 2.843 × 真实 + 67`——截距 67 是固定部分、斜率 2.843 是比例部分。这和上面受控探针的 ×2.42 不矛盾：斜率取决于正文构成。这个工具做的，是把他的方法固化成一组人人可跑的受控探针。

## 在线版：watercheck.dev/check

上面三个工具现在也有网页版：**<https://watercheck.dev/check/>**——填中转站地址和 key、勾选模块，逐项出判定，还能生成分享报告链接（报告编码在链接里，服务器零存储）。支持三种协议——OpenAI 兼容、Anthropic 原生、Gemini 原生（协议不同，端点、鉴权头、usage 字段都分开跑；探针与判定口径三家一致）。

- **膨胀**：tokencheck 的拟合在线跑，斜率/截距直接出；
- **密度**：缩小电池（糖果 ×4 + 难题 ×2），只是参考信号，只报健康/疑似，永不实锤；
- **签名**：sigparse 信封解析 + 篡改回传。静态解析永不单独当证据，只有篡改回传能下决定性结论。

key 只在单次请求的内存里使用——不落盘、不记日志、不回显。也不用信我们这一句话：本站服务端跑的代码就在本仓库 [`checker/`](checker/) 目录里（站点 Pages Functions 是它的逐字副本），你也可以自己跑同一份检测：

```bash
node checker/run.mjs --module inflation \
    --base-url https://relay.example/v1 --key-file key.txt \
    --model gpt-6.3-astra
# 模块：inflation | density | signature
```

方法论长文都在[博客](https://watercheck.dev/blog/)里：[检测总论](https://watercheck.dev/blog/llm-api-watercheck-methods/) · [怎么鉴别真假 Ada](https://watercheck.dev/blog/verify-ada-genuine/) · [Claude 签名验真](https://watercheck.dev/blog/claude-thinking-signature-verification/) · [输入 token 膨胀战报](https://watercheck.dev/blog/input-token-inflation/)。上游供给的价格水位看[市场行情](https://watercheck.dev/market/)——价格偏差太大，本身就是一种掺水信号。

## 适用范围与局限

- 需要接口回传 `reasoning_tokens`。不回传的渠道测不了密度，只能退回看答对率与耗时，证据强度弱；
- 题库是公开固定的，渠道理论上可以针对性过拟合。本工具的定位是**筛查**：过不了的一定有问题；过了的，建议换自备难题再复测；
- 池子类渠道是混合物，单轮只采样到几个成员，两轮中位数是下结论的最低要求。

## 路线图

- 自备 / 轮换题库支持
- JSON 报告输出（可接 CI 门禁）
- 更多模型家族的密度基线
- 新槽位 Claude 签名的「枚举 ID → 模型」共享字典（须真线采样验证）

## 参与贡献

欢迎 Issue 与 PR——尤其是带精确可判分答案的新难题、其他模型家族的实测基线。请勿提交点名真实商业渠道的报告，只接受匿名化数据。

## License

[MIT](LICENSE) © 2026 ranxi2001

<div align="center">

**[watercheck.dev](https://watercheck.dev/)** · 先测，再付钱。

</div>
