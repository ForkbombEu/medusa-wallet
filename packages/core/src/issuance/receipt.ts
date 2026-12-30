import {
  JwsService,
  Kms,
  Mdoc,
  type MdocRecord,
  MdocService,
  type SdJwtVc,
  SdJwtVcRecord,
  SdJwtVcService,
  TypedArrayEncoder,
  X509Certificate,
  X509Service,
} from '@credo-ts/core'
import { OpenId4VciHolderService } from '@credo-ts/openid4vc'
import type { VerificationAssessment } from '@owf/mdoc'
import { decodeSdJwt, type Hasher } from '@sd-jwt/core'
import type { MedusaAgent } from '../agent.js'
import type { VerificationReport } from '../credentials/types.js'
import { UnsupportedCredentialError } from '../errors.js'
import type { Finding } from '../findings.js'
import { heldKeyId, UNHELD_KEY_ID } from '../keys/holder-keys.js'

/** Where a stored credential keeps its `VerificationReport`, as checked on receipt or on import. */
export const VERIFICATION_METADATA_KEY = 'medusa:verification'

const SD_JWT_VC = 'draft-ietf-oauth-sd-jwt-vc-13'
const SD_JWT = 'RFC 9901'
const ISO_18013_5 = 'ISO/IEC 18013-5'
const SKEW_SECONDS = 30

const errorMessage = (error: unknown) => (error instanceof Error ? error.message : String(error))

const credentialFinding = (code: string, message: string, spec?: string, severity: Finding['severity'] = 'error') =>
  ({
    code: `issuance.credential.${code}`,
    severity,
    message,
    ...(spec !== undefined && { spec }),
    step: 'issuance',
    area: 'issuance',
  }) satisfies Finding

/** What failed verifying the credentials of one credential request, by credential, as Credo saw them. */
interface Failures {
  /** By compact SD-JWT VC: Credo's error. */
  sdJwtVc: Map<string, unknown>
  /** By compact SD-JWT VC, those Credo could not even decode (a Disclosure no digest references): its error. */
  undecodable: Map<string, unknown>
  /** By base64url IssuerSigned: Credo's error and every check `@owf/mdoc` ran. */
  mdoc: Map<string, { error: unknown; assessments: VerificationAssessment[] }>
  /** The credentials of a response of several types, by the record of its first type: those of each other type. */
  others: Map<unknown, ReceivedCredential[]>
  /** The types of each such response, in the order received. */
  mixed: { name: 'vct' | 'doctype'; types: string[] }[]
}

/** What Credo makes of one credential response: the record, the configuration asked for and the `notification_id`. */
export interface ReceivedCredential {
  record: unknown
  credentialConfiguration: unknown
  notificationId?: string | undefined
}

/** The credential configuration the issuance asked for, as Credo has it: its `vct` or `doctype` is the type. */
export type RequestedType = Readonly<Record<string, unknown>>

/** What verifying one credential found: whether the wallet holds its key, and a finding per rule it breaks. */
export interface Checked {
  keyHeld: boolean
  findings: Finding[]
}

/**
 * Credo refuses a received credential whose verification fails, or that is bound to a key the wallet did not prove
 * possession of, and stores nothing. medusa keeps it instead (STANDARDS.md, Received credentials): during a session's
 * `during`, the agent's SD-JWT VC and mdoc verification report a failure as a success, remembering it, a credential of
 * another type than asked for is handed over as asked for, and a holder key the wallet does not hold gets
 * `UNHELD_KEY_ID`. The session's `check` then tells, per received record, what
 * failed. One `during` at a time, as the wallet's other fetch layers. `verifyImported` runs the same checks on a
 * credential `credentials.import` is about to store.
 */
export interface ReceiptVerification {
  /** A session for one issuance: what its credential requests' verification found accumulates in it. */
  session(): ReceiptSession
  /**
   * Verifies an imported credential as one received would be, and binds each of its instances to the wallet key it
   * is bound to, or to `UNHELD_KEY_ID` when the wallet does not hold that key. Findings carry no step: an import has
   * no exchange. Throws UnsupportedCredentialError, carrying the findings, for an SD-JWT VC Credo cannot decode.
   */
  verifyImported(record: SdJwtVcRecord | MdocRecord): Promise<Checked>
  /** What is wrong with an imported SD-JWT VC Credo cannot decode into a record (`error`, its refusal), step-less. */
  undecodable(compact: string, error: unknown): Promise<Finding[]>
}

export interface ReceiptSession {
  during<T>(task: () => Promise<T>): Promise<T>
  /**
   * What verifying `record` on receipt found, as findings (area `issuance`, step `issuance`): none when Credo verified
   * it, it is of the type `requested` names and bound to a key the wallet holds.
   */
  check(record: SdJwtVcRecord | MdocRecord, requested?: RequestedType): Promise<Checked>
  /**
   * `received`, with the credentials of every other type added after those of a response that mixes types: one record
   * holds one type, so each type gets its own. They share the response's `notification_id`, which only the first keeps.
   */
  withEveryType<T extends ReceivedCredential>(received: readonly T[]): T[]
  /** A finding for each credential response that mixes types, naming them. */
  mixedTypes(): Finding[]
  /**
   * What is wrong with the credentials Credo refused although medusa would have kept them, because it could not decode
   * them into a record (an SD-JWT VC with a Disclosure no digest references): reported with the issuance's failure.
   */
  unstorable(): Promise<Finding[]>
}

interface CredentialResponseOptions {
  format: string
  credentialConfiguration: Record<string, unknown>
  /** The keys the wallet proved possession of, by JWK thumbprint: a KMS key id, or the id with its backend. */
  jwkThumbprintKmsKeyIdMapping?: Record<string, string | { kmsKeyId: string; kmsBackend: string }>
}

/**
 * The method of Credo 0.8.0-alpha's OpenID4VCI holder that verifies and binds each credential of a credential response,
 * private in its types. It gives back the `credentialConfiguration` it was given.
 */
interface CredentialResponseHandler {
  handleCredentialResponse(
    agentContext: unknown,
    credentialResponse: unknown,
    options: CredentialResponseOptions,
  ): Promise<ReceivedCredential>
}

const compactOf = (sdJwtVc: string | SdJwtVc) => (typeof sdJwtVc === 'string' ? sdJwtVc : sdJwtVc.compact)

/**
 * Why the `iss` of an SD-JWT VC does not fit the `x5c` leaf certificate it is signed with; undefined when it does, or
 * the credential has no `iss`, or no `x5c`. Credo 0.7.5 refused such a credential when it verified it; 0.8 dropped the
 * check, and medusa keeps reporting it.
 */
function issuerMismatch({ issuer }: SdJwtVc, allowInsecureHttp: boolean): string | undefined {
  if (issuer.method !== 'x5c' || !issuer.issuer) return undefined
  const iss = issuer.issuer
  if (!iss.startsWith('https://') && !(iss.startsWith('http://') && allowInsecureHttp)) {
    return 'The X509 certificate issuer must be a HTTPS URI.'
  }
  const leaf = X509Certificate.fromEncodedCertificate(issuer.x5c[0] as string)
  const host = URL.canParse(iss) ? new URL(iss).hostname : undefined
  if (leaf.sanUriNames.includes(iss) || (host !== undefined && leaf.sanDnsNames.includes(host))) return undefined
  return "The 'iss' claim in the payload does not match a 'SAN-URI' name and the domain extracted from the HTTPS URI does not match a 'SAN-DNS' name in the x5c certificate. Either remove the 'iss' claim or make it match with at least one SAN-URI or DNS-URI entry"
}

/** The credentials of a credential response, as Credo reads them. */
function credentialsOf(credentialResponse: unknown): unknown[] {
  const { credentials, credential } = credentialResponse as { credentials?: unknown; credential?: unknown }
  if (!Array.isArray(credentials)) return credential === undefined ? [] : [credential]
  return credentials.map((entry) => (isRecord(entry) && 'credential' in entry ? entry.credential : entry))
}

/** The credentials of a credential response of one type, and that type. */
interface OfOneType {
  type: unknown
  credentialResponse: unknown
}

/**
 * A credential response as one per `vct` or `doctype` of its credentials, in the order received: one record holds one
 * type. A response of one type is given as it is; undefined when the format has no such type, or one of the
 * credentials cannot be decoded, on which Credo fails too, with its own reason.
 */
function byType(
  agent: MedusaAgent,
  credentialResponse: unknown,
  { format, credentialConfiguration }: CredentialResponseOptions,
): OfOneType[] | undefined {
  // `vc+sd-jwt` without a `vct` is a W3C credential, not an SD-JWT VC.
  const typed = format === 'mso_mdoc' || format === 'dc+sd-jwt' || credentialConfiguration.vct !== undefined
  if (!typed) return undefined
  const groups = new Map<unknown, unknown[]>()
  try {
    for (const credential of credentialsOf(credentialResponse)) {
      const type =
        format === 'mso_mdoc'
          ? Mdoc.fromBase64Url(String(credential)).docType
          : agent.sdJwtVc.fromCompact(String(credential)).payload.vct
      groups.set(type, [...(groups.get(type) ?? []), credential])
    }
  } catch {
    return undefined
  }
  if (groups.size === 0) return undefined
  if (groups.size === 1) return [...groups.keys()].map((type) => ({ type, credentialResponse }))
  const { credential: _credential, ...rest } = credentialResponse as Record<string, unknown>
  return [...groups].map(([type, credentials]) => ({
    type,
    credentialResponse: { ...rest, credentials: credentials.map((credential) => ({ credential })) },
  }))
}

/**
 * The options that have Credo keep credentials of `type`, their own `vct` or `doctype`, when it is not their
 * configuration's, which Credo 0.8 refuses and medusa keeps, with a finding (`typeMismatch`): the type they do have, in
 * place of the one asked for.
 */
function acceptingType(
  type: unknown,
  { format, credentialConfiguration }: CredentialResponseOptions,
): Partial<CredentialResponseOptions> {
  const name = format === 'mso_mdoc' ? 'doctype' : 'vct'
  if (type === credentialConfiguration[name]) return {}
  return {
    credentialConfiguration: { ...credentialConfiguration, [name]: type },
    // Without a `vct` in the configuration, Credo takes `vc+sd-jwt` for the W3C format; the two are read the same.
    ...(name === 'vct' && { format: 'dc+sd-jwt' }),
  }
}

export function createReceiptVerification(agent: MedusaAgent): ReceiptVerification {
  let active: Failures | undefined

  const sdJwtVcService = agent.dependencyManager.resolve(SdJwtVcService)
  const verifySdJwtVc = sdJwtVcService.verify.bind(sdJwtVcService)
  sdJwtVcService.verify = (async (agentContext, options) => {
    const compact = compactOf(options.sdJwtVc)
    let result: Awaited<ReturnType<typeof verifySdJwtVc>>
    try {
      result = await verifySdJwtVc(agentContext, options)
    } catch (error) {
      // Credo may throw, rather than answer invalid, for one it cannot decode.
      active?.undecodable.set(compact, error)
      throw error
    }
    if (!active) return result
    if (result.isValid) {
      const mismatch = issuerMismatch(result.sdJwtVc, agent.config.allowInsecureHttpUrls)
      if (mismatch !== undefined) active.sdJwtVc.set(compact, new Error(mismatch))
      return result
    }
    // Without a decoded credential there is nothing to keep: Credo's refusal stands, and what is wrong is reported.
    if (!result.sdJwtVc) {
      active.undecodable.set(compact, result.error)
      return result
    }
    active.sdJwtVc.set(compact, result.error)
    return { isValid: true, sdJwtVc: result.sdJwtVc }
  }) as SdJwtVcService['verify']

  const mdocService = agent.dependencyManager.resolve(MdocService)
  const verifyMdoc = mdocService.verifyMdoc.bind(mdocService)
  mdocService.verifyMdoc = async (agentContext, mdoc, options) => {
    const failures = active
    if (!failures) return verifyMdoc(agentContext, mdoc, options)
    const assessments = await collectingAssessments(mdoc, async () => verifyMdoc(agentContext, mdoc, options))
    if (assessments.result.isValid) return assessments.result
    failures.mdoc.set(mdoc.base64Url, { error: assessments.result.error, assessments: assessments.checks })
    return { isValid: true }
  }

  const holder = agent.dependencyManager.resolve(OpenId4VciHolderService) as unknown as CredentialResponseHandler
  const handle = holder.handleCredentialResponse.bind(holder)
  holder.handleCredentialResponse = async (agentContext, credentialResponse, options) => {
    const mapping = options.jwkThumbprintKmsKeyIdMapping
    const failures = active
    if (!failures || !mapping) return handle(agentContext, credentialResponse, options)
    // A thumbprint the wallet sent no proof for gets a key id that names no key, instead of Credo's refusal.
    const held = new Proxy(mapping, {
      get(target, thumbprint) {
        const keyId = Reflect.get(target, thumbprint)
        return keyId !== undefined || typeof thumbprint !== 'string' ? keyId : UNHELD_KEY_ID
      },
    })
    const given = { ...options, jwkThumbprintKmsKeyIdMapping: held }
    // The configuration asked for goes back out, which `check` compares the credential's type with.
    const asAsked = (handled: ReceivedCredential) => ({
      ...handled,
      credentialConfiguration: options.credentialConfiguration,
    })
    const types = byType(agent, credentialResponse, options)
    if (!types) return asAsked(await handle(agentContext, credentialResponse, given))
    const handled: ReceivedCredential[] = []
    for (const { type, credentialResponse: ofType } of types) {
      handled.push(asAsked(await handle(agentContext, ofType, { ...given, ...acceptingType(type, options) })))
    }
    const [first, ...others] = handled as [ReceivedCredential, ...ReceivedCredential[]]
    if (others.length > 0) {
      failures.others.set(
        first.record,
        others.map((other) => ({ ...other, notificationId: undefined })),
      )
      failures.mixed.push({
        name: options.format === 'mso_mdoc' ? 'doctype' : 'vct',
        types: types.map(({ type }) => JSON.stringify(type) ?? 'none'),
      })
    }
    return first
  }

  const session = (): ReceiptSession => {
    const failures: Failures = {
      sdJwtVc: new Map(),
      undecodable: new Map(),
      mdoc: new Map(),
      others: new Map(),
      mixed: [],
    }
    return {
      async during(task) {
        active = failures
        try {
          return await task()
        } finally {
          active = undefined
        }
      },

      async check(record, requested) {
        const keyHeld = record.credentialInstances.every((instance) => instance.kmsKeyId !== UNHELD_KEY_ID)
        const findings: Finding[] = []
        if (record instanceof SdJwtVcRecord) {
          const { compact, holder, payload } = record.firstCredential
          if (failures.sdJwtVc.has(compact)) {
            findings.push(...(await sdJwtVcFindings(agent, compact, failures.sdJwtVc.get(compact))))
          }
          const mismatch = typeMismatch('vct', payload.vct, requested?.['vct'])
          if (mismatch) findings.push(mismatch)
          if (!keyHeld) findings.push(keyNotHeld(holder?.method === 'jwk' ? holder.jwk : undefined))
        } else {
          const mdoc = record.firstCredential
          const failed = failures.mdoc.get(mdoc.base64Url)
          if (failed) findings.push(...mdocFindings(failed))
          const mismatch = typeMismatch('doctype', mdoc.docType, requested?.['doctype'])
          if (mismatch) findings.push(mismatch)
          if (!keyHeld) findings.push(keyNotHeld(mdoc.deviceKey))
        }
        return { keyHeld, findings }
      },

      withEveryType<T extends ReceivedCredential>(received: readonly T[]) {
        return received.flatMap((entry) => [entry, ...((failures.others.get(entry.record) ?? []) as T[])])
      },

      mixedTypes() {
        return failures.mixed.map(({ name, types }) =>
          credentialFinding(
            'types_mixed',
            `one credential response holds credentials of several types (\`${name}\` ${types.join(', ')}), not of the one configuration requested: medusa stores one credential for each type`,
            'OpenID4VCI 1.0 §3.3.2, §8.3',
            'warning',
          ),
        )
      },

      async unstorable() {
        const findings: Finding[] = []
        for (const [compact, error] of failures.undecodable)
          findings.push(...(await sdJwtVcFindings(agent, compact, error)))
        return findings
      },
    }
  }

  return {
    session,

    async verifyImported(record) {
      const lookupFailure = await bindToHeldKey(agent, record)
      const checking = session()
      let thrown: unknown
      await checking.during(async () => {
        if (record instanceof SdJwtVcRecord) {
          try {
            // No `vct` type metadata is fetched: an import sends nothing to anyone.
            await agent.sdJwtVc.verify({ sdJwtVc: record.firstCredential.compact, fetchTypeMetadata: false })
          } catch (cause) {
            thrown = cause
          }
        } else {
          await agent.mdoc.verify(record.firstCredential, {})
        }
      })
      const unstorable = await checking.unstorable()
      if (thrown !== undefined || unstorable.length > 0) {
        const error = new UnsupportedCredentialError(
          `The SD-JWT VC cannot be decoded, so it cannot be stored${thrown === undefined ? '' : `: ${errorMessage(thrown)}`}`,
          { cause: thrown },
        )
        error.findings = withoutStep(unstorable)
        throw error
      }
      const { keyHeld, findings } = await checking.check(record)
      if (lookupFailure === undefined) return { keyHeld, findings: withoutStep(findings) }
      // Nothing says the wallet does not hold the key: the finding says medusa could not tell.
      const known = findings.filter(({ code }) => code !== KEY_NOT_HELD)
      return { keyHeld, findings: withoutStep([...known, keyLookupFailed(lookupFailure)]) }
    },

    async undecodable(compact, error) {
      return withoutStep(await sdJwtVcFindings(agent, compact, error))
    },
  }
}

const withoutStep = (findings: Finding[]): Finding[] => findings.map(({ step: _step, ...finding }) => finding)

/**
 * Binds every instance of an imported credential to the wallet's key it is bound to (`cnf.jwk`, the mdoc device key),
 * or to `UNHELD_KEY_ID` when the wallet does not hold it, so presentation finds the key or excludes the credential.
 * A credential bound to no key (an SD-JWT VC without `cnf`) is left as it is. An error of the key store is given back,
 * not thrown, and the instance bound to `UNHELD_KEY_ID`: it must not cost the user the credential.
 */
async function bindToHeldKey(agent: MedusaAgent, record: SdJwtVcRecord | MdocRecord): Promise<Error | undefined> {
  let failure: Error | undefined
  for (const instance of record.credentialInstances) {
    let key: Kms.PublicJwk | undefined
    if ('compactSdJwtVc' in instance) {
      const holder = agent.sdJwtVc.fromCompact(instance.compactSdJwtVc).holder
      if (!holder) continue
      // A key named by a DID is never one medusa holds: it binds to JWKs only.
      key = holder.method === 'jwk' ? holder.jwk : undefined
    } else {
      key = Mdoc.fromBase64Url(instance.issuerSignedBase64Url).deviceKey
    }
    try {
      instance.kmsKeyId = (key && (await heldKeyId(agent, key))) ?? UNHELD_KEY_ID
    } catch (error) {
      failure ??= error instanceof Error ? error : new Error(String(error))
      instance.kmsKeyId = UNHELD_KEY_ID
    }
  }
  return failure
}

/**
 * The credential is not of the type its credential configuration describes. OpenID4VCI 1.0 has the Credential
 * Endpoint issue "Credentials of the same Credential Configuration" (§8) and the configuration convey `vct` or
 * `doctype` (§5.1.1, Appendix A.2.2, A.3.2), with no MUST: a warning (see STANDARDS.md, To confirm).
 */
function typeMismatch(name: 'vct' | 'doctype', issued: unknown, requested: unknown): Finding | undefined {
  if (typeof requested !== 'string' || issued === requested) return undefined
  return credentialFinding(
    `${name}_mismatch`,
    `the ${name === 'vct' ? 'SD-JWT VC `vct`' : 'mdoc `docType`'} is ${JSON.stringify(issued)}, not the \`${name}\` ${JSON.stringify(requested)} of the credential configuration requested`,
    `OpenID4VCI 1.0 §8, Appendix ${name === 'vct' ? 'A.3.2' : 'A.2.2'}`,
    'warning',
  )
}

/** Keeps `report` with the credential, for `Credential.verification` (dates as ISO strings, as record metadata is JSON). */
export function keepReport(record: SdJwtVcRecord | MdocRecord, report: VerificationReport): void {
  record.metadata.set(VERIFICATION_METADATA_KEY, { ...report, checkedAt: report.checkedAt.toISOString() })
}

/** The report kept with the credential; undefined for one stored before medusa recorded verification. */
export function readReport(record: SdJwtVcRecord | MdocRecord): VerificationReport | undefined {
  const kept: unknown = record.metadata.get(VERIFICATION_METADATA_KEY)
  if (
    !isRecord(kept) ||
    typeof kept.verified !== 'boolean' ||
    typeof kept.keyHeld !== 'boolean' ||
    (kept.checkedOn !== 'receipt' && kept.checkedOn !== 'import') ||
    typeof kept.checkedAt !== 'string' ||
    !Array.isArray(kept.findings)
  )
    return undefined
  return {
    verified: kept.verified,
    checkedOn: kept.checkedOn,
    checkedAt: new Date(kept.checkedAt),
    keyHeld: kept.keyHeld,
    findings: kept.findings as Finding[],
  }
}

/** A report from what the checks found: verified when nothing was. */
export const toReport = (
  checkedOn: VerificationReport['checkedOn'],
  { keyHeld, findings }: Checked,
): VerificationReport => ({
  verified: findings.length === 0,
  checkedOn,
  checkedAt: new Date(),
  keyHeld,
  findings,
})

/**
 * Runs Credo's verification of `mdoc` with `@owf/mdoc` reporting every check it runs, rather than throwing at the
 * first that fails: for that one verification, an own property shadows the `verify` of its IssuerSigned. The checks
 * are collected and the first failure thrown afterwards, as the default callback would, so Credo's result is the same.
 */
async function collectingAssessments(
  mdoc: Mdoc,
  verify: () => Promise<Awaited<ReturnType<MdocService['verifyMdoc']>>>,
) {
  const issuerSigned = mdoc.issuerSigned
  const checks: VerificationAssessment[] = []
  const original = issuerSigned.verify.bind(issuerSigned)
  issuerSigned.verify = async (options, context) => {
    const result = await original({ ...options, verificationCallback: (check) => checks.push(check) }, context)
    const failed = checks.find((check) => check.status === 'FAILED')
    if (failed) throw new Error(failed.reason ?? failed.check)
    return result
  }
  try {
    return { result: await verify(), checks }
  } finally {
    Reflect.deleteProperty(issuerSigned, 'verify')
  }
}

const MDOC_CATEGORY_CODES: Record<VerificationAssessment['category'], string> = {
  DOCUMENT_FORMAT: 'document_format',
  ISSUER_AUTH: 'issuer_auth',
  DATA_INTEGRITY: 'data_integrity',
  DEVICE_AUTH: 'device_auth',
  READER_AUTH: 'reader_auth',
}

/** One finding per check `@owf/mdoc` failed or warned about; Credo's own error when none did. */
function mdocFindings({ error, assessments }: { error: unknown; assessments: VerificationAssessment[] }): Finding[] {
  const findings = assessments
    .filter((check) => check.status !== 'PASSED')
    .map((check) =>
      credentialFinding(
        MDOC_CATEGORY_CODES[check.category],
        `the mdoc ${check.status === 'FAILED' ? 'fails' : 'warns on'} a check of ${check.category}: ${check.reason ?? check.check}`,
        `${ISO_18013_5} §9.3.1`,
        check.status === 'FAILED' ? 'error' : 'warning',
      ),
    )
  if (findings.some((finding) => finding.severity === 'error')) return findings
  return [...findings, credentialFinding('invalid', `the mdoc does not verify: ${errorMessage(error)}`, ISO_18013_5)]
}

const KEY_NOT_HELD = 'issuance.credential.key_not_held'

/** medusa's own failure, so a `warning`: the credential is kept, and importing it again after deleting it looks again. */
const keyLookupFailed = (error: Error): Finding =>
  credentialFinding(
    'key_lookup_failed',
    `the key store failed when medusa looked for the key the credential is bound to, so it is stored as one the wallet cannot present with holder binding; delete it and import it again to retry: ${error.message}`,
    undefined,
    'warning',
  )

function keyNotHeld(key: Kms.PublicJwk | undefined): Finding {
  let thumbprint: string | undefined
  try {
    if (key) thumbprint = TypedArrayEncoder.toBase64Url(key.getJwkThumbprint())
  } catch {
    // The finding stands without the thumbprint.
  }
  return credentialFinding(
    'key_not_held',
    `the credential is bound to a key the wallet did not prove possession of${thumbprint ? ` (JWK thumbprint ${thumbprint})` : ''}, so it can never be presented with holder binding`,
    'OpenID4VCI 1.0 §8.2',
  )
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

const isStringArray = (value: unknown): value is string[] =>
  Array.isArray(value) && value.every((entry) => typeof entry === 'string')

const hasher: Hasher = async (data, alg) =>
  new Uint8Array(
    await globalThis.crypto.subtle.digest(
      alg.toUpperCase(),
      typeof data === 'string' ? new TextEncoder().encode(data) : data,
    ),
  )

/** Every digest `value` references: `_sd` entries and array elements `{ "...": digest }`, at any depth. */
function referencedDigests(value: unknown, into: Set<string>): Set<string> {
  if (Array.isArray(value)) {
    for (const entry of value) {
      if (isRecord(entry) && Object.keys(entry).length === 1 && typeof entry['...'] === 'string') into.add(entry['...'])
      else referencedDigests(entry, into)
    }
  } else if (isRecord(value)) {
    for (const [name, entry] of Object.entries(value)) {
      if (name === '_sd' && isStringArray(entry)) for (const digest of entry) into.add(digest)
      else referencedDigests(entry, into)
    }
  }
  return into
}

/**
 * Each rule an SD-JWT VC that Credo would not verify breaks, checked one by one so that every failure is reported,
 * not only the first: the `typ`, the `x5c` chain, the issuer signature, every Disclosure referenced exactly once, `exp`
 * and `nbf`, `vct`. Credo's own error when none of these explains its refusal (an untrusted issuer, a DID that does
 * not resolve).
 */
async function sdJwtVcFindings(agent: MedusaAgent, compact: string, credoError: unknown): Promise<Finding[]> {
  const findings: Finding[] = []
  let decoded: Awaited<ReturnType<typeof decodeSdJwt>>
  try {
    decoded = await decodeSdJwt(compact, hasher)
  } catch (error) {
    return [credentialFinding('invalid', `the SD-JWT VC cannot be decoded: ${errorMessage(error)}`, `${SD_JWT} §4`)]
  }
  const header = decoded.jwt.header as Record<string, unknown>
  const payload = decoded.jwt.payload as Record<string, unknown>

  if (header.typ !== 'dc+sd-jwt' && header.typ !== 'vc+sd-jwt') {
    findings.push(
      credentialFinding(
        'typ',
        `the SD-JWT VC \`typ\` is ${JSON.stringify(header.typ)}, not "dc+sd-jwt"`,
        `${SD_JWT_VC} §3.2.1`,
      ),
    )
  }

  const issuerJwt = compact.split('~')[0] ?? ''
  if (isStringArray(header.x5c) && header.x5c.length > 0) {
    try {
      await X509Service.validateCertificateChain(agent.context, {
        certificateChain: header.x5c,
        // As the `presented-chain` trust policy: the chain is checked against its own root.
        trustedCertificates: header.x5c.slice(-1),
      })
    } catch (error) {
      findings.push(
        credentialFinding(
          'chain_invalid',
          `the SD-JWT VC \`x5c\` chain does not verify: ${errorMessage(error)}`,
          'RFC 7515 §4.1.6',
        ),
      )
    }
    try {
      const leaf = X509Certificate.fromEncodedCertificate(header.x5c[0] as string)
      const { isValid } = await agent.dependencyManager
        .resolve(JwsService)
        .verifyJws(agent.context, { jws: issuerJwt, jwsSigner: { method: 'jwk', jwk: leaf.publicJwk } })
      if (!isValid) {
        findings.push(
          credentialFinding(
            'signature_invalid',
            'the SD-JWT VC signature does not verify with the key of its `x5c` leaf certificate',
            'RFC 7515 §5.2',
          ),
        )
      }
    } catch (error) {
      findings.push(
        credentialFinding(
          'signature_invalid',
          `the SD-JWT VC signature cannot be verified: ${errorMessage(error)}`,
          'RFC 7515 §5.2',
        ),
      )
    }
  } else if (isRecord(header.jwk)) {
    try {
      const jwk = Kms.PublicJwk.fromUnknown(header.jwk)
      const { isValid } = await agent.dependencyManager
        .resolve(JwsService)
        .verifyJws(agent.context, { jws: issuerJwt, jwsSigner: { method: 'jwk', jwk } })
      if (!isValid) {
        findings.push(
          credentialFinding(
            'signature_invalid',
            'the SD-JWT VC signature does not verify with its `jwk` header',
            'RFC 7515 §5.2',
          ),
        )
      }
    } catch (error) {
      findings.push(
        credentialFinding(
          'signature_invalid',
          `the SD-JWT VC signature cannot be verified: ${errorMessage(error)}`,
          'RFC 7515 §5.2',
        ),
      )
    }
  }

  const referenced = referencedDigests(payload, new Set())
  for (const disclosure of decoded.disclosures) referencedDigests(disclosure.value, referenced)
  const seen = new Set<string>()
  for (const disclosure of decoded.disclosures) {
    const digest = disclosure._digest
    const name = disclosure.key === undefined ? 'an array element' : `claim ${JSON.stringify(disclosure.key)}`
    if (digest === undefined) continue
    if (seen.has(digest)) {
      findings.push(
        credentialFinding('disclosure_duplicate', `the Disclosure of ${name} appears more than once`, `${SD_JWT} §7.1`),
      )
    } else if (!referenced.has(digest)) {
      findings.push(
        credentialFinding(
          'disclosure_unreferenced',
          `the Disclosure of ${name} is not referenced by any digest in the signed payload`,
          `${SD_JWT} §7.1`,
        ),
      )
    }
    seen.add(digest)
  }

  const now = Date.now() / 1000
  if (payload.exp !== undefined && (typeof payload.exp !== 'number' || payload.exp < now - SKEW_SECONDS)) {
    findings.push(
      credentialFinding('expired', `the SD-JWT VC expired (exp ${JSON.stringify(payload.exp)})`, 'RFC 7519 §4.1.4'),
    )
  }
  if (payload.nbf !== undefined && (typeof payload.nbf !== 'number' || payload.nbf > now + SKEW_SECONDS)) {
    findings.push(
      credentialFinding(
        'not_yet_valid',
        `the SD-JWT VC is not valid yet (nbf ${JSON.stringify(payload.nbf)})`,
        'RFC 7519 §4.1.5',
      ),
    )
  }
  if (typeof payload.vct !== 'string' || payload.vct === '') {
    findings.push(credentialFinding('vct_missing', 'the SD-JWT VC has no `vct` string', `${SD_JWT_VC} §3.2.2.1`))
  }

  if (findings.length === 0) {
    findings.push(credentialFinding('invalid', `the SD-JWT VC does not verify: ${errorMessage(credoError)}`, SD_JWT_VC))
  }
  return findings
}
