import type { IssuerCase, SessionOptions } from './capture-wallet.js'
import { expectedType } from './issuer-matrix.js'

/**
 * capture-wallet session options ("Advanced" on its start page) that change what medusa receives
 * without changing the credential configuration. They run on one representative PID configuration per
 * format rather than on every configuration: the options are orthogonal to the issuer, and the product
 * would mean hundreds of sessions per run.
 */
export interface SessionVariant {
  name: string
  options: SessionOptions
  /** Formats the option applies to. */
  formats: Format[]
  /** Claims the stored credential must carry, per format (mdoc claims are keyed by namespace). */
  claims?: Partial<Record<Format, Record<string, unknown>>>
}

export type Format = 'dc+sd-jwt' | 'mso_mdoc'

const BOTH: Format[] = ['dc+sd-jwt', 'mso_mdoc']
const PID_VCT = 'urn:eudi:pid:1'
const PID_DOCTYPE = 'eu.europa.ec.eudi.pid.1'

// capture-wallet's default offer is by value with this scheme; that combination is the base suite.
const BASELINE_SCHEME = 'openid-credential-offer://'
const OFFER_MODES = ['credential_offer', 'credential_offer_uri'] as const
const OFFER_SCHEMES = [BASELINE_SCHEME, 'eu-eaa-offer://', 'haip-vci://'] as const

/** The first runnable pre-authorized PID case of each format: fixture_id only applies to PIDs. */
export function representativeCases(cases: IssuerCase[]): IssuerCase[] {
  return BOTH.flatMap((format) => {
    const pidType = format === 'dc+sd-jwt' ? PID_VCT : PID_DOCTYPE
    const representative = cases.find(
      (candidate) =>
        !candidate.skipReason &&
        candidate.flow === 'pre_authorized_code' &&
        candidate.configuration.format === format &&
        expectedType(candidate.configuration) === pidType,
    )
    return representative ? [representative] : []
  })
}

/** The variants that apply to a configuration of this format. */
export function variantsFor(format: string): SessionVariant[] {
  return SESSION_VARIANTS.filter((variant) => (variant.formats as string[]).includes(format))
}

// Expected claims for a PID fixture. SD-JWT VC and mdoc PIDs name some claims differently.
type Claims = NonNullable<SessionVariant['claims']>

function pid(sdJwt: Record<string, unknown>, mdoc: Record<string, unknown>): Claims {
  return { 'dc+sd-jwt': sdJwt, mso_mdoc: { [PID_DOCTYPE]: mdoc } }
}

// Each capture-wallet PID fixture differs from pid_default along one value axis; assert that axis.
const FIXTURES: [string, Claims][] = [
  ['pid_default', pid({ document_number: 'CREDIMI-DEMO-001' }, { document_number: 'CREDIMI-DEMO-001' })],
  [
    'pid_person_b',
    pid(
      { given_name: 'Giulia', family_name: 'Bianchi', birthdate: '1985-07-14' },
      { given_name: 'Giulia', family_name: 'Bianchi', birth_date: '1985-07-14' },
    ),
  ],
  [
    'pid_under_18',
    pid({ birthdate: '2012-03-04', age_over_18: false }, { birth_date: '2012-03-04', age_over_18: false }),
  ],
  ['pid_family_name_uppercase', pid({ family_name: 'ROSSI' }, { family_name: 'ROSSI' })],
  ['pid_family_name_trailing_space', pid({ family_name: 'Rossi ' }, { family_name: 'Rossi ' })],
  [
    'pid_locality_diacritics',
    pid({ place_of_birth: { locality: 'München' }, address: { locality: 'München' } }, { resident_city: 'München' }),
  ],
  [
    'pid_locality_no_diacritics',
    pid({ place_of_birth: { locality: 'Munchen' }, address: { locality: 'Munchen' } }, { resident_city: 'Munchen' }),
  ],
  ['pid_multiple_nationalities', pid({ nationalities: ['FR', 'DE'] }, { nationality: ['FR', 'DE'] })],
  ['pid_expiry_2032', pid({ date_of_expiry: '2032-01-01' }, { expiry_date: '2032-01-01' })],
]

export const SESSION_VARIANTS: SessionVariant[] = [
  ...OFFER_MODES.flatMap((mode) =>
    OFFER_SCHEMES.filter((scheme) => mode !== 'credential_offer' || scheme !== BASELINE_SCHEME).map(
      (scheme): SessionVariant => ({
        name: `${mode} with ${scheme}`,
        options: { credential_offer_mode: mode, offer_scheme: scheme },
        formats: BOTH,
      }),
    ),
  ),
  // capture-wallet keeps advertising SHA-256 in its metadata; the credential's _sd_alg changes.
  ...(['sha-384', 'sha-512'] as const).map(
    (algorithm): SessionVariant => ({
      name: `disclosure digests with ${algorithm}`,
      options: { digest_algorithm: algorithm },
      formats: ['dc+sd-jwt'],
    }),
  ),
  ...FIXTURES.map(
    ([fixture, claims]): SessionVariant => ({
      name: `fixture ${fixture}`,
      options: { fixture_id: fixture },
      formats: BOTH,
      claims,
    }),
  ),
  {
    name: 'caller-selected document number',
    options: { document_number: 'MEDUSA-42' },
    formats: BOTH,
    claims: pid({ document_number: 'MEDUSA-42' }, { document_number: 'MEDUSA-42' }),
  },
  // Unredacted capture-wallet evidence, for debugging a run in its UI; medusa's side is unchanged.
  { name: 'full evidence', options: { evidence_mode: 'full' }, formats: BOTH },
]
