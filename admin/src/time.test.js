import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { beijingLocalToEpoch, epochToBeijingLocal, formatBeijing } from './time.js'

describe('beijing time utils', () => {
  test('local input is interpreted as Asia/Shanghai regardless of device tz', () => {
    // 2026-12-16 18:30 北京时间 = 2026-12-16 10:30 UTC
    const epoch = beijingLocalToEpoch('2026-12-16T18:30')
    assert.equal(epoch, Date.UTC(2026, 11, 16, 10, 30))
    assert.equal(epochToBeijingLocal(epoch), '2026-12-16T18:30')
    assert.equal(formatBeijing(epoch), '2026-12-16 18:30')
  })

  test('round-trip across year boundary', () => {
    const epoch = beijingLocalToEpoch('2027-01-01T00:00')
    assert.equal(epoch, Date.UTC(2026, 11, 31, 16, 0))
    assert.equal(epochToBeijingLocal(epoch), '2027-01-01T00:00')
  })

  test('invalid inputs return null', () => {
    assert.equal(beijingLocalToEpoch(''), null)
    assert.equal(beijingLocalToEpoch('2026-02-30T10:00'), null)
    assert.equal(beijingLocalToEpoch('2026-13-01T10:00'), null)
    assert.equal(beijingLocalToEpoch('not-a-date'), null)
    assert.equal(beijingLocalToEpoch(null), null)
  })
})
