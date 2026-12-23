import { type AgentContext, JwsService, JwtPayload, Kms, X509Certificate, X509KeyUsage } from '@credo-ts/core'
import type { MedusaAgent } from '../agent.js'
import { IssuanceError } from '../errors.js'
import { fetchErrorMessage } from '../exchanges/http.js'
import { base64UrlEncode, decodeJws } from '../federation/jws.js'
import type { Finding } from '../findings.js'
import type { AttestationInPlace } from '../issuance/authorization-details.js'
import { levelFindings, type ProofTypeMetadata, providerAttestationFindings } from './attestation-findings.js'
import type { AttestHolderKey, ProofType } from './holder-binding.js'
import { readKeyAttester, type SuppliedKeyAttester } from './supplied-attester.js'
import { requestKeyAttestation, type WalletProviderOptions } from './wallet-provider.js'

/**
 * The wallet's test key attester (OpenID4VCI 1.0 key attestations): a P-256 key with a self-signed
 * certificate. It vouches for holder keys to issuers that require key attestations; it proves
 * nothing about real key storage, which is fine for a wallet that exercises issuers.
 */
export interface KeyAttester {
  /** KMS key id of the attester's private key. */
  keyId: string
  /** Base64 DER self-signed certificate, sent as the attestation's x5c. */
  certificate: string
}

const ATTESTER_RECORD_ID = 'medusa-key-attester'
const ATTESTER_VALIDITY_YEARS = 10
const ATTESTATION_LIFETIME_SECONDS = 3600
// ISO 18045 attack potential levels claimed for the attested key; the highest a software key can plausibly claim.
const CLAIMED_RESISTANCE = ['iso_18045_moderate']

function isKeyAttester(content: Record<string, unknown>): content is Record<string, unknown> & KeyAttester {
  return typeof content.keyId === 'string' && typeof content.certificate === 'string'
}

/** Loads the wallet's attester, creating and storing it on first use so issuers see one stable certificate. */
export async function loadKeyAttester(agent: MedusaAgent): Promise<KeyAttester> {
  const record = await agent.genericRecords.findById(ATTESTER_RECORD_ID)
  if (record && isKeyAttester(record.content)) {
    return { keyId: record.content.keyId, certificate: record.content.certificate }
  }

  const { keyId, publicJwk } = await agent.kms.createKey({ type: { kty: 'EC', crv: 'P-256' } })
  const notAfter = new Date()
  notAfter.setFullYear(notAfter.getFullYear() + ATTESTER_VALIDITY_YEARS)
  const certificate = await agent.x509.createCertificate({
    authorityKey: Kms.PublicJwk.fromPublicJwk(publicJwk),
    issuer: { commonName: 'Medusa Test Key Attester', countryName: 'NL' },
    validity: { notAfter },
    extensions: { keyUsage: { usages: [X509KeyUsage.DigitalSignature] } },
  })
  const attester: KeyAttester = { keyId, certificate: certificate.toString('base64') }
  if (record) await agent.genericRecords.delete(record)
  await agent.genericRecords.save({ id: ATTESTER_RECORD_ID, content: { ...attester } })
  return attester
}

// What medusa's own attester and a supplied one alike claim of `attestedKey`.
function attestationClaims(attestedKey: Kms.PublicJwk, nonce: string | undefined) {
  const iat = Math.floor(Date.now() / 1000)
  return {
    iat,
    exp: iat + ATTESTATION_LIFETIME_SECONDS,
    attested_keys: [attestedKey.toJson({ includeKid: true })],
    key_storage: CLAIMED_RESISTANCE,
    user_authentication: CLAIMED_RESISTANCE,
    ...(nonce !== undefined && { nonce }),
  }
}

const attestationHeader = (certificate: string) => ({
  alg: 'ES256' as const,
  typ: 'key-attestation+jwt',
  x5c: [certificate],
})

/**
 * Signs a `key-attestation+jwt` listing `attestedKey`, under its `kid`, the KMS key id. `nonce`, the issuer's
 * `c_nonce`, makes the attestation a proof on its own (the `attestation` proof type).
 */
export async function createKeyAttestation(
  agentContext: AgentContext,
  attester: KeyAttester,
  attestedKey: Kms.PublicJwk,
  nonce?: string,
): Promise<string> {
  const { iat, exp, ...additionalClaims } = attestationClaims(attestedKey, nonce)
  return agentContext.resolve(JwsService).createJwsCompact(agentContext, {
    key: { keyId: attester.keyId },
    payload: new JwtPayload({ iat, exp, additionalClaims }),
    protectedHeaderOptions: attestationHeader(attester.certificate),
  })
}

/** Gives the wallet its supplied attester; whatever it resolves to is checked before it signs. */
export type SupplyKeyAttester = () => Promise<SuppliedKeyAttester>

/**
 * The same attestation, signed by the attester `supply` gives, outside the KMS: its key is not the wallet's, so it is
 * never stored. Throws IssuanceError when there is none or it cannot sign.
 */
async function createSuppliedKeyAttestation(
  supply: SupplyKeyAttester,
  attestedKey: Kms.PublicJwk,
  nonce: string | undefined,
): Promise<string> {
  let signer: Awaited<ReturnType<typeof readKeyAttester>>
  try {
    signer = await readKeyAttester(await supply())
  } catch (cause) {
    throw new IssuanceError(`The supplied key attester cannot sign: ${fetchErrorMessage(cause)}`, undefined, { cause })
  }
  const encode = (part: object) => base64UrlEncode(new TextEncoder().encode(JSON.stringify(part)))
  const input = `${encode(attestationHeader(signer.certificate))}.${encode(attestationClaims(attestedKey, nonce))}`
  return `${input}.${base64UrlEncode(await signer.sign(new TextEncoder().encode(input)))}`
}

/** A key attestation the wallet sent, or was about to send, to an issuer: who signed it and what it claims. */
export interface KeyAttestationLog {
  credentialConfigurationId: string
  /** The proof it goes in: the `key_attestation` header of a `jwt` proof, or the `attestation` proof itself. */
  proofType: ProofType
  /**
   * `medusa`, the wallet's own self-signed test attester, `supplied`, the one the caller gave the wallet
   * (`keyAttester`), or `wallet_provider`, the one at `url`.
   */
  attester: { type: 'medusa' } | { type: 'supplied' } | { type: 'wallet_provider'; url: string }
  /** The subject of the certificate it is signed with (the `x5c` leaf), when it carries a readable one. */
  signedBy?: string
  /** What the attester claims of the key's storage and of the user's authentication (ISO 18045 levels, or others). */
  keyStorage?: string[]
  userAuthentication?: string[]
}

/** What the attestations of one issuance are told to, and what they need to know of the issuer. */
export interface KeyAttestationListener {
  /** Hears of each attestation obtained. */
  log: (attestation: KeyAttestationLog) => void
  /** Hears of what is wrong with each, one refused included. */
  report: (...findings: Finding[]) => void
  /** The issuer's metadata for a proof type of a configuration; undefined when it has none. */
  metadataOf: (credentialConfigurationId: string, proofType: ProofType) => ProofTypeMetadata | undefined
  /** Hears of a wallet provider's attestation, given to Credo as a stand-in the credential request must not leave with. */
  inPlace: (attestation: AttestationInPlace) => void
}

/**
 * What Credo is given for a wallet provider's attestation: one of the same key and nonce, with a well-formed header and
 * claims and no real signature. Credo reads the key and the nonce of it, and checks nothing else.
 */
function standInFor(attestedKey: Kms.PublicJwk, nonce: string | undefined): string {
  const encode = (part: object) => base64UrlEncode(new TextEncoder().encode(JSON.stringify(part)))
  const header = { alg: 'ES256', typ: 'key-attestation+jwt', kid: 'medusa:stand-in' }
  return `${encode(header)}.${encode(attestationClaims(attestedKey, nonce))}.${base64UrlEncode(new Uint8Array(64))}`
}

/** `value` when it is an array of strings, as Appendix D.1 has both claims; undefined for anything else. */
const strings = (value: unknown): string[] | undefined =>
  Array.isArray(value) && value.every((entry) => typeof entry === 'string') ? value : undefined

function signerSubject(x5c: unknown): string | undefined {
  try {
    return X509Certificate.fromEncodedCertificate(String((x5c as unknown[])[0])).subject
  } catch {
    return undefined
  }
}

/** Who attests the holder keys instead of medusa's own attester. */
export type ExternalAttester =
  | { type: 'wallet_provider'; provider: WalletProviderOptions }
  | { type: 'supplied'; supply: SupplyKeyAttester }

/**
 * What attests the wallet's holder keys: `external` when there is one, else medusa's own attester, never one in place
 * of the other.
 */
export function createKeyAttestations(
  agent: MedusaAgent,
  external: ExternalAttester | undefined,
): (listener: KeyAttestationListener) => AttestHolderKey {
  // Loaded once per wallet session; the binding runs per credential configuration.
  let own: Promise<KeyAttester> | undefined
  const attester = () => {
    own ??= loadKeyAttester(agent).catch((error: unknown) => {
      own = undefined
      throw error
    })
    return own
  }
  return ({ log, report, metadataOf, inPlace }) =>
    async (agentContext, holderKey, { credentialConfigurationId, proofType, nonce }) => {
      const metadata = metadataOf(credentialConfigurationId, proofType)
      let attestation: string
      let signer: KeyAttestationLog['attester']
      if (external?.type === 'wallet_provider') {
        const { provider } = external
        attestation = await requestKeyAttestation(provider, {
          holderKey,
          nonce,
          inspect: async (answer) =>
            report(...(await providerAttestationFindings(agent, provider.url, answer, metadata))),
        })
        signer = { type: 'wallet_provider', url: provider.url }
      } else if (external?.type === 'supplied') {
        attestation = await createSuppliedKeyAttestation(external.supply, holderKey, nonce)
        signer = { type: 'supplied' }
      } else {
        attestation = await createKeyAttestation(agentContext, await attester(), holderKey, nonce)
        signer = { type: 'medusa' }
      }
      const decoded = decodeJws(attestation)
      const { header, payload } = decoded
      // medusa signed these itself; of what they say, only the levels they claim can explain a refusal.
      if (signer.type !== 'wallet_provider') {
        const what =
          signer.type === 'medusa' ? "medusa's own key attestation" : "the supplied attester's key attestation"
        report(...levelFindings(what, decoded, metadata?.key_attestations_required))
      }
      const signedBy = signerSubject(header.x5c)
      const keyStorage = strings(payload.key_storage)
      const userAuthentication = strings(payload.user_authentication)
      log({
        credentialConfigurationId,
        proofType,
        attester: signer,
        ...(signedBy !== undefined && { signedBy }),
        ...(keyStorage && { keyStorage }),
        ...(userAuthentication && { userAuthentication }),
      })
      if (signer.type !== 'wallet_provider') return attestation
      const standIn = standInFor(holderKey, nonce)
      const { keyId } = holderKey
      inPlace({
        standIn,
        attestation,
        sign: async (data) => {
          const signed = await agent.kms.sign({
            keyId,
            algorithm: 'ES256',
            data,
            expectedPublicJwk: holderKey.toJson(),
          })
          return signed.signature
        },
      })
      return standIn
    }
}
