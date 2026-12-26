// Copyright (c) 2026 ranxi2001
// SPDX-License-Identifier: MIT
/**
 * Probe definitions for the watercheck.dev online checker.
 *
 * These are the SAME probes the command-line tools use — the point of
 * publishing them here is that anyone can audit exactly what the web
 * checker sends, and reproduce every verdict locally:
 *
 * - Inflation probes: tokencheck.py (PROBE_SPECS / REF_CL100K there).
 *   Probe text = unit repeated N times, joined with "\n". REF_CL100K is
 *   the true cl100k_base token count of the exact assembled string.
 * - Density battery: watercheck.py (CANDY / QUESTIONS there), shrunk
 *   for the web: candy x4 at effort=low, two hard problems at
 *   effort=high.
 * - Signature sampling prompt: sigparse.py's default --prompt.
 *
 * The web checker never sends anything except the requests built from
 * these definitions. There is no passthrough mode.
 */

// ---------------------------------------------------------------------
// Module 1: prompt-token inflation (tokencheck.py)
// ---------------------------------------------------------------------

export const EN_UNIT =
  "The city council announced on Tuesday that the new library will open " +
  "next spring, two months ahead of schedule. Officials said the reading " +
  "rooms can hold three hundred visitors at a time, and the building " +
  "includes a small cafe, a children's corner, and a hall for evening " +
  "lectures. Local teachers welcomed the news, saying students finally " +
  "have a quiet place to study after school.";

export const ZH_UNIT =
  "社区图书馆下个月就要重新开放了。这次改造增加了两层阅读区，" +
  "还专门辟出一间自习室，工作日晚上开放到十点。管理员介绍说，" +
  "新馆藏增加了三万多册书，其中不少是附近居民捐赠的。开馆当天" +
  "会举办一场旧书交换活动，感兴趣的居民可以带一本闲置的书来，" +
  "换一本别人分享的书带回家。";

// (id, lang, unit, repeats) — text is the unit joined by "\n", repeats times.
export const INFLATION_PROBES = [
  { id: "en-s", lang: "en", unit: EN_UNIT, repeats: 1 },
  { id: "en-m", lang: "en", unit: EN_UNIT, repeats: 9 },
  { id: "en-l", lang: "en", unit: EN_UNIT, repeats: 36 },
  { id: "zh-s", lang: "zh", unit: ZH_UNIT, repeats: 1 },
  { id: "zh-m", lang: "zh", unit: ZH_UNIT, repeats: 9 },
  { id: "zh-l", lang: "zh", unit: ZH_UNIT, repeats: 24 },
];

// True cl100k_base counts of the exact probe strings above.
export const INFLATION_REF_CL100K = {
  "en-s": 73, "en-m": 657, "en-l": 2628,
  "zh-s": 146, "zh-m": 1314, "zh-l": 3504,
};

export const INFLATION_SHOTS_PER_PROBE = 2; // stability: same text twice

// Fit bands, identical to tokencheck.py.
export const SLOPE_LO = 0.93;
export const SLOPE_HI = 1.07;
export const INTERCEPT_OK = 32; // chat-template framing overhead allowance

export function inflationProbeText(probe) {
  return Array(probe.repeats).fill(probe.unit).join("\n");
}

// ---------------------------------------------------------------------
// Module 2: reasoning-token density (watercheck.py, mini battery)
// ---------------------------------------------------------------------

export const CANDY =
  "在一个黑色的袋子里放有三种口味的糖果，每种糖果有两种不同的形状（圆形和五角星形，" +
  "不同的形状靠手感可以分辨）。现已知不同口味的糖和不同形状的数量统计如下表。参赛者需要" +
  "在活动前决定摸出的糖果数目，那么，最少取出多少个糖果才能保证手中同时拥有不同形状的" +
  "苹果味和桃子味的糖？（同时手中有圆形苹果味匹配五角星桃子味糖果，或者有圆形桃子味" +
  "匹配五角星苹果味糖果都满足要求）\n苹果味 桃子味 西瓜味\n圆形 7 9 8\n五角星形 7 6 4\n" +
  "只输出最终整数，不要解释。";
export const CANDY_ANSWER = "21";
export const CANDY_SHOTS = 4;

export const HARD_PROBES = [
  {
    id: "recurrence", expect: "24470",
    prompt: "数列满足 a_0=2，a_1=5，且对 n>=2 有 a_n=3*a_{n-1}-2*a_{n-2}+n。求 a_12。只输出最终整数，不要解释。",
  },
  {
    id: "derangement", expect: "265",
    prompt: "6 封不同的信装入 6 个写好地址的信封，每封信恰装一个信封。要求每封信都装错信封（不在自己地址的信封里），共有多少种装法？只输出最终整数，不要解释。",
  },
];

// ---------------------------------------------------------------------
// Module 3: Claude thinking-signature verification (sigparse.py)
// ---------------------------------------------------------------------

export const SIGNATURE_PROMPT =
  "Think step by step: what is 17 * 24? Answer with the number only.";
export const SIGNATURE_SAMPLES = 2;
