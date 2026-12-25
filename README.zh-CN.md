<div align="center">

# llm-watercheck

**你的 API 中转渠道掺水了吗？**

用**推理 token 密度**检测 OpenAI 兼容中转渠道的隐形降智 / 降档——
这是掺水渠道唯一造不了假的信号。

[English](README.md) · [简体中文](README.zh-CN.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](#参与贡献)

</div>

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
