import { describe, expect, it } from 'vitest'
import {
  buildChoice,
  claimAt,
  deliveryLabel,
  describeQuery,
  disclosureOptions,
  pathLabel,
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
})
