import type { Agent, GenericRecord } from '@credo-ts/core'
import type { Exchange, ExchangeFilter, ExchangeLog } from './types.js'

// Exchanges are Credo generic records tagged with this marker, so they live in whatever store the platform provides.
const RECORD_TAG = { medusa: 'exchange' } as const

export interface ExchangeStore extends ExchangeLog {
  /** Creates or replaces the stored copy of `exchange`. */
  save(exchange: Exchange): Promise<void>
}

const isExchange = (record: GenericRecord | null): record is GenericRecord =>
  record !== null && record.getTag('medusa') === RECORD_TAG.medusa

const startedAt = (record: GenericRecord) => String(record.content.startedAt)

const toExchange = (record: GenericRecord) => structuredClone(record.content) as unknown as Exchange

export function createExchangeStore(agent: Agent): ExchangeStore {
  const records = agent.genericRecords

  const findAll = (filter: ExchangeFilter = {}) =>
    records.findAllByQuery({ ...RECORD_TAG, ...(filter.kind !== undefined && { kind: filter.kind }) })

  return {
    async save(exchange) {
      const content = structuredClone(exchange) as unknown as Record<string, unknown>
      const existing = await records.findById(exchange.id)
      if (isExchange(existing)) {
        existing.content = content
        await records.update(existing)
      } else {
        await records.save({ id: exchange.id, content, tags: { ...RECORD_TAG, kind: exchange.kind } })
      }
    },

    async list(filter) {
      // Exchanges made from one resolved offer share its start time; the one stored last comes first.
      const newestFirst = (a: GenericRecord, b: GenericRecord) =>
        startedAt(b).localeCompare(startedAt(a)) || b.createdAt.getTime() - a.createdAt.getTime()
      return (await findAll(filter)).sort(newestFirst).map(toExchange)
    },

    async get(id) {
      const record = await records.findById(id)
      return isExchange(record) ? toExchange(record) : undefined
    },

    async delete(id) {
      const record = await records.findById(id)
      if (isExchange(record)) await records.delete(record)
    },

    async deleteAll(filter) {
      for (const record of await findAll(filter)) await records.delete(record)
    },
  }
}
