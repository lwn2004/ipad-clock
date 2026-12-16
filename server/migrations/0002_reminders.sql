-- 二期日期提醒。occurrence（某次发生日期）不落库，由服务端按
-- 北京时间日期现算；已读按 (reminder_id, occurrence_date) 记录，
-- occurrence_date 为北京时间 YYYY-MM-DD。

CREATE TABLE reminders (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'custom'
    CHECK (kind IN ('birthday', 'anniversary', 'festival', 'custom')),
  calendar_type TEXT NOT NULL
    CHECK (calendar_type IN ('solar_yearly', 'lunar_yearly', 'once', 'nth_weekday', 'qingming', 'lunar_last_day')),
  month INTEGER,                      -- solar/lunar/nth_weekday 用，1-12
  day INTEGER,                        -- solar 1-31 / lunar 1-30
  is_leap_month INTEGER NOT NULL DEFAULT 0,  -- lunar_yearly 闰月标记
  nth INTEGER,                        -- nth_weekday：第几个，1-5
  weekday INTEGER,                    -- nth_weekday：0=周日 .. 6=周六
  once_date TEXT,                     -- once：北京时间 YYYY-MM-DD
  start_year INTEGER,                 -- 出生/起始年份，年龄文案用，可空
  advance_days INTEGER NOT NULL DEFAULT 0 CHECK (advance_days BETWEEN 0 AND 30),
  preset_key TEXT UNIQUE,             -- 内置节日预置键，自建为 NULL
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX idx_reminders_enabled ON reminders (enabled);

-- 已读状态：任意设备已读即全设备已读；下一年新 occurrence_date 不受影响。
CREATE TABLE reminder_reads (
  reminder_id TEXT NOT NULL REFERENCES reminders (id),
  occurrence_date TEXT NOT NULL,      -- 北京时间 YYYY-MM-DD
  read_at INTEGER NOT NULL,
  device_id TEXT REFERENCES devices (id),
  PRIMARY KEY (reminder_id, occurrence_date)
);
