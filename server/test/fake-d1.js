// 内存假 D1：实现 prepare/bind/first/run/all 的最小子集，
// 足够跑通 M1+M2 全部接口流程。只支持本项目实际用到的 SQL 形态：
// INSERT（列清单 + ?/字面量）、SELECT（WHERE col op ? AND ...、
// ORDER BY、LIMIT 1）、带别名投影的 JOIN / LEFT JOIN（ON 等值、
// WHERE alias.col op ?、多列 ORDER BY）、UPDATE ... SET ... WHERE ...、
// DELETE ... WHERE ...、SELECT 1。真实 D1 行为以部署后迁移为准。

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
  reminders: ['id', 'preset_key'],
  // 复合主键用数组表示
  reminder_reads: [['reminder_id', 'occurrence_date']],
  audit_logs: ['id'],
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
    // 行值比较（日志 cursor 分页）：(created_at, id) < (?, ?)
    const rowValue = /^\(\s*(\w+)\s*,\s*(\w+)\s*\)\s*(<=|>=|<|>)\s*\(\s*\?\s*,\s*\?\s*\)$/
      .exec(part.trim());
    if (rowValue) {
      const [, colA, colB, op] = rowValue;
      const valueA = parseValue('?', bindings, cursor);
      const valueB = parseValue('?', bindings, cursor);
      return (row) => {
        const a = row[colA] ?? null;
        const b = row[colB] ?? null;
        const cmp = a === valueA ? (b === valueB ? 0 : (b < valueB ? -1 : 1))
          : (a < valueA ? -1 : 1);
        switch (op) {
          case '<': return cmp < 0;
          case '<=': return cmp <= 0;
          case '>': return cmp > 0;
          case '>=': return cmp >= 0;
          default: return false;
        }
      };
    }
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
      if ((table === 'login_attempts' || table === 'audit_logs') && row.id === undefined) {
        row.id = rows.length ? Math.max(...rows.map((r) => r.id)) + 1 : 1;
      }
      for (const key of UNIQUE_KEYS[table] || []) {
        const columns = Array.isArray(key) ? key : [key];
        if (columns.every((c) => row[c] !== undefined && row[c] !== null)
          && rows.some((r) => columns.every((c) => r[c] === row[c]))) {
          throw new Error(`UNIQUE constraint failed: ${table}.${columns.join('+')}`);
        }
      }
      rows.push(row);
      return { rows: [], changes: 1 };
    }

    // JOIN / LEFT JOIN：别名投影 + ON 等值 + WHERE alias.col + 多列排序。
    match = /^SELECT (.+?) FROM (\w+) (\w+)((?: (?:LEFT )?JOIN \w+ \w+ ON \w+\.\w+ = \w+\.\w+)+)(?: WHERE (.+?))?(?: ORDER BY (.+?))?(?: LIMIT (\d+))?$/i.exec(sql);
    if (match) {
      const [, selectList, baseTable, baseAlias, joinClause, where, orderBy, limit] = match;
      let combined = this.db.table(baseTable).map((row) => ({ [baseAlias]: row }));
      const joinPattern = /(LEFT )?JOIN (\w+) (\w+) ON (\w+)\.(\w+) = (\w+)\.(\w+)/gi;
      let joinMatch;
      while ((joinMatch = joinPattern.exec(joinClause)) !== null) {
        const [, left, table, alias, leftAlias, leftColumn, rightAlias, rightColumn] = joinMatch;
        const next = [];
        for (const combo of combined) {
          const matches = this.db.table(table).filter((row) => {
            const candidate = { ...combo, [alias]: row };
            const leftValue = candidate[leftAlias] ? candidate[leftAlias][leftColumn] : null;
            const rightValue = candidate[rightAlias] ? candidate[rightAlias][rightColumn] : null;
            return leftValue !== null && leftValue !== undefined && leftValue === rightValue;
          });
          if (matches.length) {
            for (const row of matches) next.push({ ...combo, [alias]: row });
          } else if (left) {
            next.push({ ...combo, [alias]: null });
          }
        }
        combined = next;
      }
      if (where) {
        const conditions = where.split(/\s+AND\s+/i).map((part) => {
          const cond = /^(\w+)\.(\w+)\s*(=|<>|>=|<=|>|<|IS NOT|IS)\s*(.+)$/i.exec(part.trim());
          if (!cond) throw new Error(`fake-d1: unsupported JOIN WHERE: ${part}`);
          const [, alias, column, op, rawValue] = cond;
          const value = parseValue(rawValue, bindings, cursor);
          return (combo) => {
            const actual = combo[alias] ? (combo[alias][column] ?? null) : null;
            switch (op.toUpperCase()) {
              case '=': return actual === value;
              case '<>': return actual !== value;
              case '>': return actual > value;
              case '<': return actual < value;
              case '>=': return actual >= value;
              case '<=': return actual <= value;
              case 'IS': return actual === value;
              case 'IS NOT': return actual !== value;
              default: return false;
            }
          };
        });
        combined = combined.filter((combo) => conditions.every((c) => c(combo)));
      }
      if (orderBy) {
        const keys = orderBy.split(',').map((part) => {
          const key = /^(\w+)\.(\w+)\s+(DESC|ASC)$/i.exec(part.trim());
          if (!key) throw new Error(`fake-d1: unsupported JOIN ORDER BY: ${part}`);
          return { alias: key[1], column: key[2], desc: key[3].toUpperCase() === 'DESC' };
        });
        combined = [...combined].sort((a, b) => {
          for (const { alias, column, desc } of keys) {
            const av = a[alias] ? a[alias][column] : null;
            const bv = b[alias] ? b[alias][column] : null;
            if (av === bv) continue;
            if (av === null || av === undefined) return desc ? 1 : -1;
            if (bv === null || bv === undefined) return desc ? -1 : 1;
            const cmp = av < bv ? -1 : 1;
            return desc ? -cmp : cmp;
          }
          return 0;
        });
      }
      if (limit) combined = combined.slice(0, Number(limit));
      const projections = selectList.split(',').map((part) => {
        const proj = /^(\w+)\.(\w+)(?: AS (\w+))?$/i.exec(part.trim());
        if (!proj) throw new Error(`fake-d1: unsupported projection: ${part}`);
        return { alias: proj[1], column: proj[2], name: proj[3] || proj[2] };
      });
      const rows = combined.map((combo) => {
        const row = {};
        for (const { alias, column, name } of projections) {
          row[name] = combo[alias] ? (combo[alias][column] ?? null) : null;
        }
        return row;
      });
      return { rows, changes: 0 };
    }

    match = /^SELECT (.+?) FROM (\w+)(?: WHERE (.+?))?(?: ORDER BY (.+?))?(?: LIMIT (\?|\d+))?$/i.exec(sql);
    if (match) {
      const [, , table, where, orderBy, limit] = match;
      const predicate = parseWhere(where, bindings, cursor);
      let rows = this.db.table(table).filter(predicate);
      if (orderBy) {
        const keys = orderBy.split(',').map((part) => {
          const key = /^(\w+)\s+(DESC|ASC)$/i.exec(part.trim());
          if (!key) throw new Error(`fake-d1: unsupported ORDER BY: ${part}`);
          return { column: key[1], desc: key[2].toUpperCase() === 'DESC' };
        });
        rows = [...rows].sort((a, b) => {
          for (const { column, desc } of keys) {
            const av = a[column] ?? null;
            const bv = b[column] ?? null;
            if (av === bv) continue;
            if (av === null) return desc ? 1 : -1;
            if (bv === null) return desc ? -1 : 1;
            const cmp = av < bv ? -1 : 1;
            return desc ? -cmp : cmp;
          }
          return 0;
        });
      }
      if (limit) rows = rows.slice(0, parseValue(limit, bindings, cursor));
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

  // 模拟 D1 batch 事务：任一语句失败整体回滚到调用前快照。
  // 返回与真实 D1 一致：每条 { results, success, meta }，
  // SELECT 的结果行在 results 里（备份导出快照靠这个）。
  async batch(statements) {
    const snapshot = JSON.parse(JSON.stringify(this.tables));
    try {
      const results = [];
      for (const statement of statements) {
        const { rows, changes } = statement.execute();
        results.push({ results: rows, success: true, meta: { changes } });
      }
      return results;
    } catch (error) {
      this.tables = snapshot;
      throw error;
    }
  }
}
