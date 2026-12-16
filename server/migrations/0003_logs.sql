-- 三期操作日志。detail 为简短中文说明（含对象标题/名称，
-- 不含密码、令牌等敏感信息）。保留 1 年，每小时定时任务清理。

CREATE TABLE audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at INTEGER NOT NULL,
  type TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_audit_logs_created ON audit_logs (created_at DESC, id DESC);
CREATE INDEX idx_audit_logs_type_created ON audit_logs (type, created_at DESC, id DESC);
