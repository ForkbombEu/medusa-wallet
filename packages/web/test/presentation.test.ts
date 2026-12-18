import { describe, expect, it } from 'vitest'
import {
  attesterKeyLabel,
  buildChoice,
  claimAt,
  deliveryLabel,
  describeQuery,
  disclosureOptions,
  minimumFor,
  pathLabel,
  picksFor,
} from '../src/lib/presentation.js'
import { credential, presentationRequest } from './support.js'

const MDOC = 'eu.europa.ec.eudi.pid.1'

describe('presentation', () => {
  it('writes claim paths as the credential view does, mdoc namespaces apart', () => {
    expect(pathLabel(['address', 'country'], 'dc+sd-jwt')).toBe('address.country')
    expect(pathLabel(['nationalities', null], 'dc+sd-jwt')).toBe('nationalities[*]')
    expect(pathLabel(['nationalities', 0], 'dc+sd-jwt')).toBe('nationalities[0]')
    expect(pathLabel([MDOC, 'given_name'], 'mso_mdoc')).toBe(`${MDOC} / given_name`)
    expect(claimAt({ address: { country: 'NL' } }, ['address', 'country'])).toBe('NL')
    expect(claimAt({ address: 'x' }, ['address', 'country'])).toBeUndefined()
  })

  it('names a query by format and type, and a delivery in words', () => {
    expect(
      describeQuery({
        ...presentationRequest().queries[0],
        meta: { doctype_value: MDOC },
        format: 'mso_mdoc',
      } as never),
    ).toBe(`mDoc · ${MDOC}`)
    expect(deliveryLabel({ type: 'plain' })).toBe('Plain, unsigned')
    expect(deliveryLabel({ type: 'by_value' })).toBe('By value')
  })

  it('names the attester key a Verifier Attestation verifies with, and where it came from', () => {
    expect(attesterKeyLabel({ source: 'configured', kid: 'k-1', thumbprint: 'tp' })).toBe(
      'k-1 · configured in Settings',
    )
    expect(attesterKeyLabel({ source: 'fetched', thumbprint: 'tp', url: 'https://attester.example/jwks.json' })).toBe(
      'thumbprint tp · fetched from https://attester.example/jwks.json, not trusted',
    )
  })

  it('offers an mdoc element by element, the requested ones locked on', () => {
    const mdoc = credential({ format: 'mso_mdoc', claims: { [MDOC]: { given_name: 'Ada', birth_date: '1815-12-10' } } })
    const options = disclosureOptions([[MDOC, 'given_name']], mdoc)
    expect(options.map(({ label, required }) => [label, required])).toEqual([
      [`${MDOC} / given_name`, true],
      [`${MDOC} / birth_date`, false],
    ])
  })

  it('builds the choice from the minimum plus the claims switched on, ignoring unknown picks', () => {
    const request = presentationRequest()
    const held = new Map([['cred-1', credential()]])
    expect(
      buildChoice(
        request,
        {
          pid: { credentialId: 'cred-1', extra: ['["portrait"]', '["nope"]'] },
          other: { credentialId: 'cred-1', extra: [] },
        },
        held,
      ),
    ).toEqual({ credentials: { pid: { credentialId: 'cred-1', disclosedPaths: [['given_name'], ['portrait']] } } })
  })

  describe('credential sets, claim sets and several credentials', () => {
    const [base] = presentationRequest().queries
    if (!base) throw new Error('the fixture has a query')
    const sets = presentationRequest({
      queries: [
        { ...base, id: 'pid', required: false },
        { ...base, id: 'other', required: false, multiple: true },
      ],
      credentialSets: [{ options: [['pid'], ['other']], required: true, satisfiable: [true, true] }],
      matches: {
        pid: [{ credentialId: 'cred-1', disclosedPaths: [['given_name']] }],
        other: [
          {
            credentialId: 'cred-2',
            disclosedPaths: [['given_name']],
            claimSets: [
              { index: 0, claimIds: ['given'], disclosedPaths: [['given_name']] },
              { index: 2, claimIds: ['family'], disclosedPaths: [['family_name']] },
            ],
          },
          { credentialId: 'cred-3', disclosedPaths: [['given_name']] },
        ],
      },
    })

    it('picks the queries of the option chosen, the first satisfiable one by default, keeping earlier picks', () => {
      expect(picksFor(sets, {})).toEqual({ pid: { credentialId: 'cred-1', extra: [] } })
      expect(picksFor(sets, { 0: 1 })).toEqual({ other: { credentialId: 'cred-2', extra: [] } })
      const kept = { other: { credentialId: 'cred-3', extra: ['x'] } }
      expect(picksFor(sets, { 0: 1 }, kept)).toEqual(kept)
      expect(() => picksFor(sets, { 0: null })).toThrow(/is required/)
    })

    it('discloses the claim set picked, and presents the other credentials of a multiple query after the first', () => {
      const [candidate] = sets.matches.other ?? []
      expect(minimumFor(candidate, 2)).toEqual([['family_name']])
      expect(minimumFor(candidate, 7)).toEqual([['given_name']])
      expect(minimumFor(candidate, undefined)).toEqual([['given_name']])
      const choice = buildChoice(
        sets,
        { other: { credentialId: 'cred-2', extra: [], claimSet: 2, more: ['cred-3', 'cred-2', 'gone'] } },
        new Map(),
      )
      expect(choice).toEqual({
        credentials: { other: { credentialId: 'cred-2', disclosedPaths: [['family_name']] } },
        additional: { other: [{ credentialId: 'cred-3', disclosedPaths: [['given_name']] }] },
      })
    })
  })
})
