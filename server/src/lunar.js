// 农历换算（1900–2100）：经典编码表算法，零依赖。
// 每年一个整数：低 4 位 = 闰月月份（0 = 无闰月），
// bit16 (0x10000) = 闰月大月（30 天），
// bit15..bit4 依次 = 正月..腊月是否大月（30 天，0 = 29 天）。
// 数据表由时钟页同款 lunar-typescript@1.7.5 的 LunarYear 数据生成，
// 并用已知日期校验（见 test：2026 春节 2026-02-17、2025 闰六月等）。
// 基准日：1900-01-31 = 农历 1900 年正月初一。

const LUNAR_INFO = [
  0x04bd8, 0x04ae0, 0x0a570, 0x054d5, 0x0d260, 0x0d950, 0x16554, 0x056a0, 0x09ad0, 0x055d2,
  0x04ae0, 0x0a5b6, 0x0a4d0, 0x0d250, 0x1d255, 0x0b540, 0x0d6a0, 0x0ada2, 0x095b0, 0x14977,
  0x04970, 0x0a4b0, 0x0b4b5, 0x06a50, 0x06d40, 0x1ab54, 0x02b60, 0x09570, 0x052f2, 0x04970,
  0x06566, 0x0d4a0, 0x0ea50, 0x16a95, 0x05ad0, 0x02b60, 0x186e3, 0x092e0, 0x1c8d7, 0x0c950,
  0x0d4a0, 0x1d8a6, 0x0b550, 0x056a0, 0x1a5b4, 0x025d0, 0x092d0, 0x0d2b2, 0x0a950, 0x0b557,
  0x06ca0, 0x0b550, 0x15355, 0x04da0, 0x0a5b0, 0x14573, 0x052b0, 0x0a9a8, 0x0e950, 0x06aa0,
  0x0aea6, 0x0ab50, 0x04b60, 0x0aae4, 0x0a570, 0x05260, 0x0f263, 0x0d950, 0x05b57, 0x056a0,
  0x096d0, 0x04dd5, 0x04ad0, 0x0a4d0, 0x0d4d4, 0x0d250, 0x0d558, 0x0b540, 0x0b6a0, 0x195a6,
  0x095b0, 0x049b0, 0x0a974, 0x0a4b0, 0x0b27a, 0x06a50, 0x06d40, 0x0af46, 0x0ab60, 0x09570,
  0x04af5, 0x04970, 0x064b0, 0x074a3, 0x0ea50, 0x06b58, 0x05ac0, 0x0ab60, 0x096d5, 0x092e0,
  0x0c960, 0x0d954, 0x0d4a0, 0x0da50, 0x07552, 0x056a0, 0x0abb7, 0x025d0, 0x092d0, 0x0cab5,
  0x0a950, 0x0b4a0, 0x0baa4, 0x0ad50, 0x055d9, 0x04ba0, 0x0a5b0, 0x15176, 0x052b0, 0x0a930,
  0x07954, 0x06aa0, 0x0ad50, 0x05b52, 0x04b60, 0x0a6e6, 0x0a4e0, 0x0d260, 0x0ea65, 0x0d530,
  0x05aa0, 0x076a3, 0x096d0, 0x04afb, 0x04ad0, 0x0a4d0, 0x1d0b6, 0x0d250, 0x0d520, 0x0dd45,
  0x0b5a0, 0x056d0, 0x055b2, 0x049b0, 0x0a577, 0x0a4b0, 0x0aa50, 0x1b255, 0x06d20, 0x0ada0,
  0x14b63, 0x09370, 0x049f8, 0x04970, 0x064b0, 0x168a6, 0x0ea50, 0x06aa0, 0x1a6c4, 0x0aae0,
  0x092e0, 0x0d2e3, 0x0c960, 0x0d557, 0x0d4a0, 0x0da50, 0x05d55, 0x056a0, 0x0a6d0, 0x055d4,
  0x052d0, 0x0a9b8, 0x0a950, 0x0b4a0, 0x0b6a6, 0x0ad50, 0x055a0, 0x0aba4, 0x0a5b0, 0x052b0,
  0x0b273, 0x06930, 0x07337, 0x06aa0, 0x0ad50, 0x14b55, 0x04b60, 0x0a570, 0x054e4, 0x0d160,
  0x0e968, 0x0d520, 0x0daa0, 0x16aa6, 0x056d0, 0x04ae0, 0x0a9d4, 0x0a2d0, 0x0d150, 0x0f252,
  0x0d520,
];

export const LUNAR_MIN_YEAR = 1900;
export const LUNAR_MAX_YEAR = 2100;

function info(year) {
  if (year < LUNAR_MIN_YEAR || year > LUNAR_MAX_YEAR) return null;
  return LUNAR_INFO[year - LUNAR_MIN_YEAR];
}

// 当年闰月月份（1-12），无闰月返回 0，年份越界返回 null。
export function leapMonth(year) {
  const code = info(year);
  return code === null ? null : code & 0xf;
}

// 某农历月天数（29/30）。isLeap=true 且当年闰月不是该月时返回 null。
export function lunarMonthDays(year, month, isLeap = false) {
  const code = info(year);
  if (code === null || month < 1 || month > 12) return null;
  if (isLeap) {
    if ((code & 0xf) !== month) return null;
    return (code & 0x10000) ? 30 : 29;
  }
  return (code & (0x8000 >> (month - 1))) ? 30 : 29;
}

export function lunarYearDays(year) {
  const code = info(year);
  if (code === null) return null;
  let sum = 348; // 12 * 29
  for (let bit = 0x8000; bit > 0x8; bit >>= 1) {
    if (code & bit) sum += 1;
  }
  const leap = code & 0xf;
  if (leap) sum += (code & 0x10000) ? 30 : 29;
  return sum;
}

const DAY_MS = 24 * 60 * 60 * 1000;
// 基准：公历 1900-01-31 = 农历 1900-01-01。用 UTC 毫秒做纯日期运算，
// 不受时区/DST 影响（调用方负责先把时刻换算成北京时间日期）。
const BASE_UTC = Date.UTC(1900, 0, 31);

function civilToUtcMs({ y, m, d }) {
  return Date.UTC(y, m - 1, d);
}

function utcMsToCivil(ms) {
  const date = new Date(ms);
  return { y: date.getUTCFullYear(), m: date.getUTCMonth() + 1, d: date.getUTCDate() };
}

// 农历 -> 公历。day 超过当月天数时取当月最后一天（如腊月三十遇小月按廿九）。
// isLeap=true 但当年无此闰月时返回 null（调用方决定回落正月）。
export function lunarToSolar(year, month, day, isLeap = false) {
  const monthDays = lunarMonthDays(year, month, isLeap);
  if (monthDays === null || day < 1) return null;
  let offset = 0;
  for (let y = LUNAR_MIN_YEAR; y < year; y += 1) offset += lunarYearDays(y);
  const leap = leapMonth(year);
  for (let m = 1; m < month; m += 1) {
    offset += lunarMonthDays(year, m, false);
    if (leap === m) offset += lunarMonthDays(year, m, true);
  }
  if (isLeap) offset += lunarMonthDays(year, month, false);
  offset += Math.min(day, monthDays) - 1;
  return utcMsToCivil(BASE_UTC + offset * DAY_MS);
}

// 公历 -> 农历 {year, month, day, isLeap}，越界返回 null。
export function solarToLunar({ y, m, d }) {
  let offset = Math.round((civilToUtcMs({ y, m, d }) - BASE_UTC) / DAY_MS);
  if (offset < 0) return null;
  let year = LUNAR_MIN_YEAR;
  while (year <= LUNAR_MAX_YEAR) {
    const yearDays = lunarYearDays(year);
    if (offset < yearDays) break;
    offset -= yearDays;
    year += 1;
  }
  if (year > LUNAR_MAX_YEAR) return null;
  const leap = leapMonth(year);
  for (let month = 1; month <= 12; month += 1) {
    const normalDays = lunarMonthDays(year, month, false);
    if (offset < normalDays) {
      return { year, month, day: offset + 1, isLeap: false };
    }
    offset -= normalDays;
    if (leap === month) {
      const leapDays = lunarMonthDays(year, month, true);
      if (offset < leapDays) {
        return { year, month, day: offset + 1, isLeap: true };
      }
      offset -= leapDays;
    }
  }
  return null;
}

// 清明节气日期（4 月几日）：通用近似公式 [Y*0.2422+C]-L，
// 21 世纪 C=4.81，L 为闰年数。校验：2025-04-04、2026-04-05。
export function qingmingDay(year) {
  const y = year % 100;
  const leapCount = Math.floor(y / 4);
  return Math.floor(y * 0.2422 + 4.81) - leapCount;
}
