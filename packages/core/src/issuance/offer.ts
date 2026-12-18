import type { OpenId4VciResolvedCredentialOffer } from '@credo-ts/openid4vc'
import { OfferResolutionError, type TxCodeSpec } from '../errors.js'
import type { Finding } from '../findings.js'
import type { AssessedDocument } from './assessment.js'

const PRE_AUTHORIZED_GRANT = 'urn:ietf:params:oauth:grant-type:pre-authorized_code'

export interface OfferedCredentialConfiguration {
  id: string
  format: string
  /** `vct` or `doctype`, when the configuration declares one. */
  type: string | undefined
}

/** A credential offer with its issuer metadata resolved. */
export interface ResolvedOffer {
  credentialIssuer: string
  credentialConfigurations: OfferedCredentialConfiguration[]
  grants: {
    preAuthorizedCode?: { txCode: TxCodeSpec | undefined }
    authorizationCode?: { issuerState: string | undefined }
  }
  /**
   * What the issuer assessment found in the offer and the issuer's metadata (`vci.*`, `haip.vci.*`; see `STANDARDS.md`,
   * Findings and strict mode), before any request that changes state on the issuer. Empty when there is none.
   */
  findings: Finding[]
  /** The documents the assessment fetched, or tried to: the offer by reference, the issuer and server metadata. */
  documents: AssessedDocument[]
}

/** What `toResolvedOffer` keeps of the issuer assessment. */
export interface OfferAssessment {
  findings: Finding[]
  documents: AssessedDocument[]
}

// Credo's resolved offer stays private to core: frontends only see ResolvedOffer.
const credoOffers = new WeakMap<ResolvedOffer, OpenId4VciResolvedCredentialOffer>()

export function toResolvedOffer(
  credo: OpenId4VciResolvedCredentialOffer,
  { findings, documents }: OfferAssessment,
): ResolvedOffer {
  // Credo drops offered ids the issuer metadata does not define; an offer left with nothing to request is broken.
  const offeredIds = credo.credentialOfferPayload.credential_configuration_ids ?? []
  if (offeredIds.length === 0) throw new OfferResolutionError('The offer names no credential configuration')
  const undefinedIds = offeredIds.filter((id) => !Object.hasOwn(credo.offeredCredentialConfigurations, id))
  if (undefinedIds.length > 0) {
    throw new OfferResolutionError(
      `The issuer metadata does not define the offered credential configuration(s): ${undefinedIds.join(', ')}`,
    )
  }
  const grants = credo.credentialOfferPayload.grants ?? {}
  const preAuthorized = grants[PRE_AUTHORIZED_GRANT]
  const authorizationCode = grants.authorization_code
  const offer: ResolvedOffer = {
    credentialIssuer: credo.credentialOfferPayload.credential_issuer,
    credentialConfigurations: Object.entries(credo.offeredCredentialConfigurations).map(([id, configuration]) => {
      const typed = configuration as { vct?: unknown; doctype?: unknown }
      const type = typed.vct ?? typed.doctype
      return { id, format: configuration.format, type: typeof type === 'string' ? type : undefined }
    }),
    grants: {
      ...(preAuthorized && {
        preAuthorizedCode: {
          txCode: preAuthorized.tx_code && {
            ...(preAuthorized.tx_code.input_mode && { inputMode: preAuthorized.tx_code.input_mode }),
            ...(preAuthorized.tx_code.length !== undefined && { length: preAuthorized.tx_code.length }),
            ...(preAuthorized.tx_code.description && { description: preAuthorized.tx_code.description }),
          },
        },
      }),
      ...(authorizationCode && { authorizationCode: { issuerState: authorizationCode.issuer_state } }),
    },
    findings,
    documents,
  }
  credoOffers.set(offer, credo)
  return offer
}

export function credoOfferFor(offer: ResolvedOffer): OpenId4VciResolvedCredentialOffer {
  const credo = credoOffers.get(offer)
  if (!credo) throw new TypeError('ResolvedOffer must come from this wallet: use issuance.resolveOffer()')
  return credo
}

// RFC 8414 §2: what an authorization server supports when its metadata has no grant_types_supported.
const DEFAULT_GRANT_TYPES = ['authorization_code', 'implicit']

/**
 * A copy of `credo` whose authorization servers each list `grant` in `grant_types_supported`. Credo refuses a token
 * request for a grant the server does not list before sending it; the issuer assessment reports that
 * (`vci.as_metadata.grant_type_not_advertised`), and the server's own answer decides.
 */
export function advertisingGrant(
  credo: OpenId4VciResolvedCredentialOffer,
  grant: string,
): OpenId4VciResolvedCredentialOffer {
  const authorizationServers = credo.metadata.authorizationServers.map((server) => {
    const supported = server.grant_types_supported ?? DEFAULT_GRANT_TYPES
    return supported.includes(grant) ? server : { ...server, grant_types_supported: [...supported, grant] }
  })
  return { ...credo, metadata: { ...credo.metadata, authorizationServers } }
}
