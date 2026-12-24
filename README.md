# llm-watercheck

**你的 API 中转渠道掺水了吗？** —— 用推理 token 的「密度」检测模型降智 / 降档。

Detect watered-down LLM API relays. Accuracy scores can't catch a relay that silently caps your reasoning effort — reasoning-token density can.

## 为什么只看答对率测不出来

很多渠道卖的是「官key / 满血版」，实际后端却把 `reasoning_effort` 压低、或挂一个推理封顶的池子。这类货有个特点：**题目照样能答对大半**——题不够深时，浅层计算就够蒙对了。于是所有「跑分测降智」都会显示一切正常。

但有一项数据造不了假：`usage.completion_tokens_details.reasoning_tokens`。

- **真推理**的 token 量随题目难度大幅波动：简单题几十、难题几百，该多该少。
- **被压过的推理**会被钉在一个又低又窄的地板带里：effort 开到 high，5 道不同类型的难题推理量整齐地贴在 9–27，中位数只有 14。

我们把这组特征叫**降档签名（downgrade signature）**。

## 实测对照（同题同参数，2026-12-24）

| 渠道类型 | 糖果 ×8 | 硬题 ×10 | 硬题 Reason 中位 | 逐题 Reason | 单发耗时 |
|---|---|---|---|---|---|
| 健康官key（基线） | 8/8 | 8/10 | **61** | 59 / 60 / 68 / 75 / 266，随题波动 | 15–25s |
| 降档渠道 A | 8/8 | 10/10 | **14** | 14 / 14 / 14 / 15 / 79，贴地板 | 3–5s |
| 降档渠道 B | 6/8、7/8（两轮） | 9/10、10/10 | **14** | 9 / 10 / 14 / 25 / 145，贴地板 | 3–5s |

注意渠道 A：**答对数比基线还高，照样是降档货**。只看分数，你永远发现不了。

## 测法

全部请求走 `POST {base_url}/chat/completions`，body 只传三个字段（不传 temperature / max_tokens / stream）：

```json
{
  "model": "gpt-6.3-astra",
  "messages": [{"role": "user", "content": "<题目>"}],
  "reasoning_effort": "low | high"
}
```

- **糖果题 ×8 发**（effort=low）：一道经典的保证抽取组合题，标准答案 21。看答对数 + Reason + `prompt_tokens`（应约 192；多出几千说明链路在偷偷填充模板 instructions，是另一种掺水——注入）。
- **硬题 ×5 题各 2 发**（effort=high）：圆桌排列（960）、格点路径（110）、条件概率（1/3）、递推数列（24470）、错排（265）。看 Reason 的**中位数与逐题分布**，对照上面的判读标准。

判读要点：

1. **Reason 分布 > 答对数**。中位 ~60+ 且逐题大起大落 = 健康；中位 ~14 且多数题贴地板 = 降档签名。
2. **多轮复测再下结论**。单轮会因池内成员轮换翻转，同一 key 至少跑两轮、结论一致才算数。
3. **速度是旁证**。难题单发整齐地 3–5 秒而健康线要 15–25 秒，配合低 Reason 一起出现时基本实锤。
4. 脚本 UA 可能被某些中转的 WAF 拦截，脚本已自带浏览器 UA；被拦是拦截、不是降智，不要混淆。

## 运行

```bash
python3 watercheck.py --base-url https://your-relay.example/v1 \
    --key-file key1.txt --key-file key2.txt --model gpt-6.3-astra
```

- `--key-file` 可重复传多个，做 A/B 对照（key 只从文件读，绝不打印）。
- 输出每把 key 的糖果/硬题答对数、Reason 中位、In 中位、耗时，以及逐题明细（答案对错 + 该发 Reason + 耗时）。

## 适用范围

- 适用于会回传 `reasoning_tokens` 的 OpenAI 兼容接口（GPT 推理系列）。不回传该字段的渠道测不了推理密度，只能退回看答对率与耗时。
- 题目是固定的，渠道可以针对这套题过拟合——所以这套题的定位是**筛查**：过不了的一定有问题；过了的，建议换自备难题再复测。

## License

MIT © 2026 ranxi2001
