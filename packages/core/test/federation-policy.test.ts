import { describe, expect, it } from 'vitest'
import type { EntityStatement } from '../src/federation/chain.js'
import { MetadataPolicyError, resolvedMetadata, resolveMetadataPolicy } from '../src/federation/policy.js'

/** OpenID Federation 1.0 §6.1 metadata policy: resolution down the chain, then application to the leaf's metadata. */

const TYPE = 'openid_credential_verifier'
const LEAF = 'https://verifier.medusa.test'
const INTERMEDIATE = 'https://intermediate.medusa.test'
const ANCHOR = 'https://anchor.medusa.test'

const statement = (iss: string, sub: string, payload: Record<string, unknown> = {}) =>
  ({ jws: undefined, iss, sub, exp: 0, payload: { iss, sub, ...payload } }) as unknown as EntityStatement

/**
 * A chain as `resolveTrustChain` gives it: the leaf's Entity Configuration with `metadata`, the intermediate's
 * statement about it with `lower`, the intermediate's configuration, the anchor's statement about the intermediate with
 * `upper`, and the anchor's configuration.
 */
const chain = (
  metadata: Record<string, unknown> | undefined,
  upper?: Record<string, unknown>,
  lower?: Record<string, unknown>,
  extra: { upper?: Record<string, unknown>; lower?: Record<string, unknown> } = {},
) => [
  statement(LEAF, LEAF, metadata ? { metadata: { [TYPE]: metadata } } : {}),
  statement(INTERMEDIATE, LEAF, { ...(lower && { metadata_policy: { [TYPE]: lower } }), ...extra.lower }),
  statement(INTERMEDIATE, INTERMEDIATE),
  statement(ANCHOR, INTERMEDIATE, { ...(upper && { metadata_policy: { [TYPE]: upper } }), ...extra.upper }),
  statement(ANCHOR, ANCHOR),
]

const fails = (statements: EntityStatement[], message: string | RegExp) =>
  expect(() => resolvedMetadata(statements, TYPE)).toThrow(
    expect.objectContaining({ name: 'MetadataPolicyError', message: expect.stringMatching(message) }),
  )

describe('federation metadata policy', () => {
  it('leaves the metadata as it is when no statement sets a policy', () => {
    expect(resolvedMetadata(chain({ client_name: 'Verifier' }), TYPE)).toEqual({
      metadata: { client_name: 'Verifier' },
      policy: 'none',
    })
  })

  it('applies the standard operators in their order', () => {
    const { metadata, policy } = resolvedMetadata(
      chain(
        {
          client_name: 'Verifier',
          contacts: ['ops@verifier.test'],
          algs: ['ES256', 'RS256'],
          grants: ['authorization_code'],
          tos_uri: 'https://verifier.test/tos',
        },
        {
          client_name: { value: 'Federated Verifier' },
          contacts: { add: ['federation@anchor.test'] },
          logo_uri: { default: 'https://anchor.test/logo.png' },
          response_mode: { default: 'direct_post.jwt', one_of: ['direct_post', 'direct_post.jwt'] },
          algs: { subset_of: ['ES256', 'ES384'] },
          grants: { superset_of: ['authorization_code'] },
          tos_uri: { value: null },
          jwks: { essential: false },
        },
      ),
      TYPE,
    )
    expect(policy).toBe('applied')
    expect(metadata).toEqual({
      client_name: 'Federated Verifier',
      contacts: ['ops@verifier.test', 'federation@anchor.test'],
      logo_uri: 'https://anchor.test/logo.png',
      response_mode: 'direct_post.jwt',
      algs: ['ES256'],
      grants: ['authorization_code'],
    })
  })

  it('merges the operators of each superior, the most superior first', () => {
    const policy = resolveMetadataPolicy(
      chain(
        undefined,
        { algs: { subset_of: ['ES256', 'ES384', 'RS256'], superset_of: ['ES256'] }, scope: { add: ['a'] } },
        {
          algs: { subset_of: ['ES256', 'ES384'], superset_of: ['ES384'] },
          scope: { add: ['b'] },
          jwks: { essential: true },
        },
      ),
      TYPE,
    )
    expect(policy).toEqual({
      algs: { subset_of: ['ES256', 'ES384'], superset_of: ['ES256', 'ES384'] },
      scope: { add: ['a', 'b'] },
      jwks: { essential: true },
    })
  })

  it('treats scope as a space-separated list', () => {
    const { metadata } = resolvedMetadata(
      chain({ scope: 'openid pid' }, { scope: { subset_of: ['pid', 'mdl'] } }),
      TYPE,
    )
    expect(metadata).toEqual({ scope: 'pid' })
  })

  it('ignores an operator it does not know, unless metadata_policy_crit names it', () => {
    const unknown = chain({ client_name: 'Verifier' }, { client_name: { regexp: '^V' } })
    expect(resolvedMetadata(unknown, TYPE)).toEqual({ metadata: { client_name: 'Verifier' }, policy: 'applied' })
    const critical = chain({ client_name: 'Verifier' }, { client_name: { regexp: '^V' } }, undefined, {
      upper: { metadata_policy_crit: ['regexp'] },
    })
    fails(critical, 'the critical operator regexp is not understood')
  })

  it.each<[string, Record<string, unknown>, Record<string, unknown> | undefined, string]>([
    ['two different values', { client_name: { value: 'A' } }, { client_name: { value: 'B' } }, 'two value operators'],
    ['two different defaults', { a: { default: 'A' } }, { a: { default: 'B' } }, 'two default operators'],
    ['one_of without a common value', { a: { one_of: ['x'] } }, { a: { one_of: ['y'] } }, 'no value in common'],
    ['one_of beside subset_of', { a: { one_of: ['x'], subset_of: ['x'] } }, undefined, 'cannot be combined'],
    ['add beside one_of after a merge', { a: { add: ['x'] } }, { a: { one_of: ['x'] } }, 'cannot be combined'],
    ['a value outside one_of', { a: { value: 'z', one_of: ['x'] } }, undefined, 'value is not among one_of'],
    ['add outside subset_of', { a: { add: ['z'], subset_of: ['x'] } }, undefined, 'add is not a subset of subset_of'],
    ['a null value that is essential', { a: { value: null, essential: true } }, undefined, 'value null'],
    ['an essential that is no boolean', { a: { essential: 'yes' } }, undefined, 'unsupported value'],
    ['a subset_of that is no array', { a: { subset_of: 'x' } }, undefined, 'unsupported value'],
  ])('fails on %s', (_case, upper, lower, message) => {
    fails(chain({}, upper, lower), message)
  })

  it.each<[string, Record<string, unknown>, Record<string, unknown>, string]>([
    ['an essential parameter absent', {}, { jwks: { essential: true } }, 'essential and absent'],
    ['a value outside one_of', { mode: 'query' }, { mode: { one_of: ['direct_post'] } }, 'is not one of'],
    ['a list missing what superset_of requires', { algs: ['RS256'] }, { algs: { superset_of: ['ES256'] } }, 'lacks'],
    ['subset_of on a string', { algs: 'ES256' }, { algs: { subset_of: ['ES256'] } }, 'needs an array'],
  ])('fails when the metadata breaks the policy: %s', (_case, metadata, upper, message) => {
    fails(chain(metadata, upper), message)
  })

  it('is a MetadataPolicyError naming the statement and parameter', () => {
    try {
      resolvedMetadata(chain({}, { a: { essential: 'yes' } }), TYPE)
      expect.unreachable()
    } catch (error) {
      expect(error).toBeInstanceOf(MetadataPolicyError)
      expect((error as Error).message).toContain(`metadata_policy of ${ANCHOR} for ${TYPE} a`)
    }
  })
})
