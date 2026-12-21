import { describe, it, expect } from 'vitest'

import { getPrevYearMonth, shouldArchivePrevMonth } from '../daily'

describe('getPrevYearMonth', () => {
  it('returns previous month in UTC', () => {
    expect(getPrevYearMonth(new Date('2026-03-15T12:00:00Z'))).toBe('2026-02')
    expect(getPrevYearMonth(new Date('2026-01-10T00:00:00Z'))).toBe('2025-12')
  })
})

describe('shouldArchivePrevMonth', () => {
  it('is true only on the first UTC day of month', () => {
    expect(shouldArchivePrevMonth(new Date('2026-06-01T00:00:01Z'))).toBe(true)
    expect(shouldArchivePrevMonth(new Date('2026-06-02T00:00:00Z'))).toBe(false)
  })
})
