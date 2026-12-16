-- 一期初始表结构。所有时间均为 Unix epoch 毫秒（UTC），
-- 北京时间换算在应用层做；ID 除单行表外均为文本随机 ID。

-- 管理员：单账号，id 固定为 1，从结构上保证只能有一个。
CREATE TABLE admin_users (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,        -- PBKDF2-SHA256 派生结果（base64url）
  password_salt TEXT NOT NULL,        -- 随机盐（base64url）
  password_iterations INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

-- 管理员会话：只存令牌的 SHA-256 哈希，明文只在 Cookie 里。
CREATE TABLE admin_sessions (
  token_hash TEXT PRIMARY KEY,
  admin_id INTEGER NOT NULL REFERENCES admin_users (id),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,        -- 7 天滑动过期，每次鉴权续期
  last_seen_at INTEGER NOT NULL,
  ip TEXT,
  user_agent TEXT
);
CREATE INDEX idx_admin_sessions_expires ON admin_sessions (expires_at);

-- 登录与配对限流/审计记录。kind: login | pairing | pairing_claim。
-- 保留 1 年，清理任务后续再加。
CREATE TABLE login_attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,
  ip TEXT NOT NULL,
  username TEXT,
  success INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  user_agent TEXT
);
CREATE INDEX idx_login_attempts_lookup
  ON login_attempts (kind, ip, username, created_at);

-- 已配对设备：只存令牌哈希。禁用后 status='disabled'，记录不删除。
CREATE TABLE devices (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'enabled' CHECK (status IN ('enabled', 'disabled')),
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER,               -- 设备轮询心跳更新
  user_agent TEXT,
  screen_width INTEGER,
  screen_height INTEGER,
  orientation TEXT
);

-- 配对流程：pending -> claimed（管理员认领）-> consumed（设备领取令牌）。
-- 设备行与令牌在领取时才生成，明文令牌从不落库。
CREATE TABLE device_pairings (
  id TEXT PRIMARY KEY,
  code TEXT NOT NULL UNIQUE,          -- 8 位配对码
  provisional_secret_hash TEXT,       -- 设备临时密钥哈希，领取后置空
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'claimed', 'consuming', 'consumed', 'expired')),
  device_name TEXT,                   -- 管理员认领时填
  device_id TEXT REFERENCES devices (id),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,        -- 创建后 10 分钟
  claimed_at INTEGER,
  consumed_at INTEGER,
  ip TEXT,
  user_agent TEXT
);
CREATE INDEX idx_device_pairings_expires ON device_pairings (expires_at);

-- 消息主体：结构化字段，不存富文本 HTML。
CREATE TABLE messages (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL DEFAULT '',
  body TEXT NOT NULL DEFAULT '',
  font_size TEXT NOT NULL DEFAULT 'm' CHECK (font_size IN ('s', 'm', 'l', 'xl')),
  color TEXT NOT NULL DEFAULT '#ffffff',
  align TEXT NOT NULL DEFAULT 'center' CHECK (align IN ('left', 'center', 'right')),
  bold INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  deleted_at INTEGER
);

-- 发布批次：同一消息可多次发布，每次新批次独立计未读。
-- 是否处于显示期由 publish_at/expires_at 与当前时间现算，
-- status 只记录人工状态：published（已发布，含预约中）/ cancelled。
CREATE TABLE message_publications (
  id TEXT PRIMARY KEY,
  message_id TEXT NOT NULL REFERENCES messages (id),
  status TEXT NOT NULL DEFAULT 'published' CHECK (status IN ('published', 'cancelled')),
  publish_at INTEGER NOT NULL,        -- 预约发布时间，立即发布则为创建时间
  expires_at INTEGER,                 -- NULL = 永不过期
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  cancelled_at INTEGER
);
CREATE INDEX idx_publications_active
  ON message_publications (status, publish_at, expires_at);
CREATE INDEX idx_publications_message ON message_publications (message_id);

-- 已读状态：按发布批次，一行 = 已读。任意设备已读即全设备已读。
CREATE TABLE message_reads (
  publication_id TEXT PRIMARY KEY REFERENCES message_publications (id),
  read_at INTEGER NOT NULL,
  device_id TEXT REFERENCES devices (id)
);

-- 系统设置：键值 JSON，如 city_name / city_lat / city_lon。
CREATE TABLE settings (
  key TEXT PRIMARY KEY,
  value_json TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

-- 天气缓存：单行，服务端每小时更新（M5），所有设备共用。
CREATE TABLE weather_cache (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  city_name TEXT,
  latitude REAL,
  longitude REAL,
  payload_json TEXT,                  -- 归一化后的天气数据
  fetched_at INTEGER,
  status TEXT,                        -- ok | error
  error TEXT
);
