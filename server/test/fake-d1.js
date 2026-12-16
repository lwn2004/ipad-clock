// 内存假 D1：实现 prepare/bind/first/run/all 的最小子集，
// 足够跑通 M1 全部接口流程。只支持本项目实际用到的 SQL 形态：
// INSERT（列清单 + ?/字面量）、SELECT（WHERE col op ? AND ...、
// ORDER BY、LIMIT 1）、UPDATE ... SET ... WHERE ...、DELETE ... WHERE ...、
// SELECT 1。真实 D1 行为（类型、约束细节）以部署后迁移为准。

const UNIQUE_KEYS = {
  admin_users: ['id', 'username'],
  admin_sessions: ['token_hash'],
  devices: ['id', 'token_hash'],
  device_pairings: ['id', 'code'],
  messages: ['id'],
  message_publications: ['id'],
  message_reads: ['publication_id'],
  settings: ['key'],
  weather_cache: ['id'],
};

function parseValue(token, bindings, cursor) {
  const trimmed = token.trim();
  if (trimmed === '?') {
    const value = bindings[cursor.index];
    cursor.index += 1;
    return value;
  }
  if (trimmed === 'NULL') return null;
  if (/^'.*'$/.test(trimmed)) return trimmed.slice(1, -1).replace(/''/g, "'");
  if (/^-?\d+$/.test(trimmed)) return Number(trimmed);
  throw new Error(`fake-d1: unsupported value token: ${trimmed}`);
}

function parseWhere(where, bindings, cursor) {
  if (!where) return () => true;
  const conditions = where.split(/\s+AND\s+/i).map((part) => {
    const match = /^(\w+)\s*(=|<>|>=|<=|>|<|IS)\s*(.+)$/i.exec(part.trim());
    if (!match) throw new Error(`fake-d1: unsupported WHERE: ${part}`);
    const [, column, op, rawValue] = match;
    const value = parseValue(rawValue, bindings, cursor);
    return (row) => {
      const actual = row[column] ?? null;
      switch (op.toUpperCase()) {
        case '=': return actual === value;
        case '<>': return actual !== value;
        case '>': return actual > value;
        case '<': return actual < value;
        case '>=': return actual >= value;
        case '<=': return actual <= value;
        case 'IS': return actual === value;
        default: return false;
      }
    };
  });
  return (row) => conditions.every((condition) => condition(row));
}

class FakeStatement {
  constructor(db, sql) {
    this.db = db;
    this.sql = sql.replace(/\s+/g, ' ').trim();
    this.bindings = [];
  }

  bind(...values) {
    this.bindings = values;
    return this;
  }

  execute() {
    const { sql, bindings } = this;
    const cursor = { index: 0 };

    if (/^SELECT 1/i.test(sql)) return { rows: [{ ok: 1 }], changes: 0 };

    let match = /^INSERT INTO (\w+) \(([^)]+)\) VALUES \(([^)]+)\)$/i.exec(sql);
    if (match) {
      const [, table, columnList, valueList] = match;
      const columns = columnList.split(',').map((c) => c.trim());
      const values = valueList.split(',').map((v) => parseValue(v, bindings, cursor));
      const row = {};
      columns.forEach((column, i) => { row[column] = values[i]; });
      const rows = this.db.table(table);
      if (table === 'login_attempts' && row.id === undefined) {
        row.id = rows.length ? Math.max(...rows.map((r) => r.id)) + 1 : 1;
      }
      for (const key of UNIQUE_KEYS[table] || []) {
        if (row[key] !== undefined && row[key] !== null
          && rows.some((r) => r[key] === row[key])) {
          throw new Error(`UNIQUE constraint failed: ${table}.${key}`);
        }
      }
      rows.push(row);
      return { rows: [], changes: 1 };
    }

    match = /^SELECT (.+?) FROM (\w+)(?: WHERE (.+?))?(?: ORDER BY (\w+) (DESC|ASC))?(?: LIMIT (\d+))?$/i.exec(sql);
    if (match) {
      const [, , table, where, orderColumn, orderDirection, limit] = match;
      const predicate = parseWhere(where, bindings, cursor);
      let rows = this.db.table(table).filter(predicate);
      if (orderColumn) {
        rows = [...rows].sort((a, b) => (orderDirection === 'DESC'
          ? b[orderColumn] - a[orderColumn]
          : a[orderColumn] - b[orderColumn]));
      }
      if (limit) rows = rows.slice(0, Number(limit));
      return { rows: rows.map((row) => ({ ...row })), changes: 0 };
    }

    match = /^UPDATE (\w+) SET (.+?)(?: WHERE (.+))?$/i.exec(sql);
    if (match) {
      const [, table, assignmentList, where] = match;
      const assignments = assignmentList.split(',').map((part) => {
        const assign = /^(\w+)\s*=\s*(.+)$/.exec(part.trim());
        if (!assign) throw new Error(`fake-d1: unsupported SET: ${part}`);
        return [assign[1], parseValue(assign[2], bindings, cursor)];
      });
      const predicate = parseWhere(where, bindings, cursor);
      let changes = 0;
      for (const row of this.db.table(table)) {
        if (predicate(row)) {
          for (const [column, value] of assignments) row[column] = value;
          changes += 1;
        }
      }
      return { rows: [], changes };
    }

    match = /^DELETE FROM (\w+)(?: WHERE (.+))?$/i.exec(sql);
    if (match) {
      const [, table, where] = match;
      const predicate = parseWhere(where, bindings, cursor);
      const rows = this.db.table(table);
      const kept = rows.filter((row) => !predicate(row));
      this.db.tables[table] = kept;
      return { rows: [], changes: rows.length - kept.length };
    }

    throw new Error(`fake-d1: unsupported SQL: ${sql}`);
  }

  async first() {
    const { rows } = this.execute();
    return rows[0] ?? null;
  }

  async all() {
    const { rows } = this.execute();
    return { results: rows };
  }

  async run() {
    const { changes } = this.execute();
    return { meta: { changes } };
  }
}

export class FakeD1 {
  constructor() {
    this.tables = {};
  }

  table(name) {
    if (!this.tables[name]) this.tables[name] = [];
    return this.tables[name];
  }

  prepare(sql) {
    return new FakeStatement(this, sql);
  }
}
