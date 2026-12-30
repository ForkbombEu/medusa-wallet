import { type AgentContext, CredoWebCrypto, X509Certificate } from '@credo-ts/core'
import type { MedusaAgent } from '../agent.js'
import { readListedStatus } from '../credentials/status.js'
import { readStatusReference, statusName } from '../credentials/status-list.js'
import { type DecodedJws, verifyWithKey } from '../federation/jws.js'
import type { Finding } from '../findings.js'
import { signedBy } from '../presentation/verifier-x509.js'
import { acceptedJwk, isDerSequence } from './jwk-form.js'

/*
 * What is wrong with a key attestation, reported so the log of an issuance an issuer refused tells whether the wallet
 * provider was at fault. Every finding is a `warning`: the provider, not the issuer under test, broke the rule, so
 * strict mode never refuses for one and the attestation is sent as it came. What makes it useless to the wallet
 * (another key, another nonce, expired) is an error of `wallet-provider.ts` instead. Whether the provider is one the
 * issuer trusts is not checked: medusa has no trusted list of wallet providers.
 */

const D1 = 'OpenID4VCI 1.0 Appendix D.1'
const HAIP = 'OpenID4VC HAIP 1.0 §4.5.1'
const REQUIRED = 'OpenID4VCI 1.0 §12.2.4'
const RFC_5280 = 'RFC 5280 §6.1'
const TS3 = 'EUDI TS3 1.5.2'
// Accepted clock skew, as for a Status List Token.
const SKEW_SECONDS = 30
const DAY_SECONDS = 24 * 60 * 60
// TS3 §2.4.2: how long the provider keeps the status up to date, at least, when an issuer gets the attestation.
const STATUS_PERIOD_DAYS = 31

/** What the issuer's metadata says of the proof type the attestation goes in: an entry of `proof_types_supported`. */
export interface ProofTypeMetadata {
  proof_signing_alg_values_supported?: readonly unknown[] | undefined
  key_attestations_required?:
    | { key_storage?: readonly string[] | undefined; user_authentication?: readonly string[] | undefined }
    | undefined
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)
const isStrings = (value: unknown): value is string[] =>
  Array.isArray(value) && value.length > 0 && value.every((entry) => typeof entry === 'string')
const errorMessage = (error: unknown) => (error instanceof Error ? error.message : String(error))
const isoDate = (seconds: number) => {
  const date = new Date(seconds * 1000)
  return Number.isNaN(date.getTime()) ? String(seconds) : date.toISOString()
}

const finding = (code: string, message: string, spec: string): Finding => ({
  code: `vci.key_attestation.${code}`,
  severity: 'warning',
  message,
  spec,
  step: 'issuance',
  area: 'issuance',
})

/**
 * The levels an attestation claims against those the issuer accepts for the proof type (`key_attestations_required`):
 * one finding for each of `key_storage` and `user_authentication` of which it claims none. The values are compared as
 * they are: §12.2.4 lists the accepted ones, and has no stronger level stand for a weaker.
 */
export function levelFindings(
  what: string,
  { payload }: Pick<DecodedJws, 'payload'>,
  required: ProofTypeMetadata['key_attestations_required'],
): Finding[] {
  return (['key_storage', 'user_authentication'] as const).flatMap((claim) => {
    const accepted = required?.[claim]
    if (!isStrings(accepted)) return []
    const claimed = payload[claim]
    if (isStrings(claimed) && claimed.some((level) => accepted.includes(level))) return []
    const says = isStrings(claimed) ? `claims ${claim} ${claimed.join(', ')}` : `claims no ${claim}`
    return finding(
      `${claim}_not_accepted`,
      `${what} ${says}, and the issuer accepts only ${accepted.join(', ')}`,
      REQUIRED,
    )
  })
}

/** Everything wrong with the attestation of the wallet provider at `url`; fetches the status list it names, if any. */
export async function providerAttestationFindings(
  agent: MedusaAgent,
  url: string,
  attestation: DecodedJws,
  proofType: ProofTypeMetadata | undefined,
  now = new Date(),
): Promise<Finding[]> {
  const what = `the key attestation of the wallet provider ${url}`
  return [
    ...headerFindings(what, attestation),
    ...(await signatureFindings(agent.context, what, attestation, proofType, now)),
    ...claimFindings(what, attestation, now),
    ...levelFindings(what, attestation, proofType?.key_attestations_required),
    ...(await statusFindings(agent, what, attestation, now)),
  ]
}

/** The JWK parameters that hold private or symmetric key material (RFC 7518 §6). */
const PRIVATE_PARAMETERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k']
const hasPrivateKey = (jwk: unknown) => isObject(jwk) && PRIVATE_PARAMETERS.some((name) => jwk[name] !== undefined)

/**
 * The header parameters whose form a recipient may refuse the attestation for, as medusa's own OpenID4VCI library does;
 * `alg`, `typ` and `x5c` are checked apart. An extension marked critical makes the JWS invalid for a recipient that does
 * not support it (RFC 7515 §4.1.11): medusa supports none, and leaves it to the issuer.
 */
function headerFindings(what: string, { header }: DecodedJws): Finding[] {
  const findings: Finding[] = []
  const malformed = (message: string, spec: string) =>
    findings.push(finding('header_malformed', `the header of ${what} ${message}`, spec))
  if (header.crit !== undefined) {
    findings.push(
      finding(
        'crit_unsupported',
        `${what} marks header parameters as critical (crit ${JSON.stringify(header.crit)}): an issuer that does not support them must refuse it`,
        'RFC 7515 §4.1.11',
      ),
    )
  } else if (header.b64 !== undefined) malformed('has b64 without crit', 'RFC 7797 §6')
  for (const name of ['kid', 'cty', 'jku', 'x5u']) {
    if (header[name] === '') malformed(`has an empty ${name}`, 'RFC 7515 §4.1')
  }
  for (const name of ['x5t', 'x5t#S256']) {
    const value = header[name]
    if (value !== undefined && !(typeof value === 'string' && /^[\w-]+$/.test(value))) {
      malformed(`has an ${name} that is not base64url`, 'RFC 7515 §4.1.7, §4.1.8')
    }
  }
  if (hasPrivateKey(header.jwk)) malformed('has a jwk with a private key', 'RFC 7515 §4.1.3')
  if (isObject(header.jwk)) {
    for (const { message, spec } of acceptedJwk(header.jwk).problems) malformed(`has a jwk with ${message}`, spec)
  }
  const { trust_chain: chain } = header
  if (chain !== undefined && !(isStrings(chain) && chain.every((entry) => entry !== ''))) {
    malformed('has a trust_chain that is not a non-empty array of entity statements', 'OpenID Federation 1.0 §4.3')
  }
  return findings
}

async function signatureFindings(
  agentContext: AgentContext,
  what: string,
  attestation: DecodedJws,
  proofType: ProofTypeMetadata | undefined,
  now: Date,
): Promise<Finding[]> {
  const { header } = attestation
  const { alg } = header
  const findings: Finding[] = []
  const asymmetric = typeof alg === 'string' && alg !== 'none' && !/^HS\d+$/.test(alg)
  const offered = proofType?.proof_signing_alg_values_supported
  if (!asymmetric) {
    const says = alg === undefined ? 'has no alg' : `has alg ${JSON.stringify(alg)}`
    findings.push(finding('alg_invalid', `${what} ${says}, not a digital signature algorithm`, D1))
  } else if (Array.isArray(offered) && !offered.includes(alg)) {
    findings.push(
      finding(
        'alg_not_offered',
        `${what} is signed with ${alg}, and the issuer lists only ${offered.join(', ')} for the proof type`,
        'OpenID4VCI 1.0 Appendix F.1, F.3',
      ),
    )
  }

  let key: LeafKey | undefined
  if (header.x5c !== undefined) {
    const checked = await chainFindings(agentContext, what, header.x5c, now)
    findings.push(...checked.findings)
    key = checked.key
  } else {
    if (isObject(header.jwk)) key = { jwk: header.jwk, name: 'the jwk of its header' }
    const instead = ['jwk', 'kid', 'trust_chain'].filter((name) => header[name] !== undefined)
    findings.push(
      finding(
        'x5c_missing',
        `${what} carries no x5c${instead.length > 0 ? `, only ${instead.join(' and ')}` : ''}: HAIP has the key it is signed with there`,
        HAIP,
      ),
    )
  }
  if (!asymmetric) return findings
  const unverified = (reason: string) =>
    findings.push(finding('signature_unverified', `the signature of ${what} could not be verified: ${reason}`, D1))
  if (!key) {
    unverified(header.x5c === undefined ? 'its header carries no key medusa can use' : 'its x5c holds no usable key')
    return findings
  }
  try {
    if (!(await verifyWithKey(attestation, key.jwk))) {
      findings.push(finding('signature_invalid', `the signature of ${what} does not verify with ${key.name}`, D1))
    }
  } catch (error) {
    unverified(`${key.name}: ${errorMessage(error)}`)
  }
  return findings
}

interface LeafKey {
  jwk: Record<string, unknown>
  /** What it is, for messages. */
  name: string
}

/** The `x5c` of an attestation, leaf first, and the leaf's key. No anchor is checked: medusa has none for providers. */
async function chainFindings(
  agentContext: AgentContext,
  what: string,
  x5c: unknown,
  now: Date,
): Promise<{ findings: Finding[]; key?: LeafKey }> {
  const findings: Finding[] = []
  const report = (code: string, message: string, spec: string) =>
    findings.push(finding(code, `the x5c of ${what} ${message}`, spec))
  if (!isStrings(x5c)) {
    report('x5c_invalid', 'is not a non-empty array of certificates', 'RFC 7515 §4.1.6')
    return { findings }
  }
  // Readable all the same, as base64url is: medusa goes on with what it says.
  const encoded = x5c.findIndex((certificate) => !isDerSequence(certificate))
  const read = x5c.map((encoded, index) => {
    try {
      return X509Certificate.fromEncodedCertificate(encoded)
    } catch (error) {
      report('x5c_invalid', `has a certificate ${index + 1} that cannot be read: ${errorMessage(error)}`, RFC_5280)
      return undefined
    }
  })
  if (encoded !== -1 && read[encoded]) {
    report('x5c_invalid', `has a certificate ${encoded + 1} that is not in standard base64`, 'RFC 7515 §4.1.6')
  }
  const webCrypto = new CredoWebCrypto(agentContext)
  for (const [index, certificate] of read.entries()) {
    if (!certificate) continue
    const { subject } = certificate
    const { notBefore, notAfter } = certificate.data
    if (notBefore > now) {
      report('x5c_not_yet_valid', `holds ${subject}, not valid before ${notBefore.toISOString()}`, RFC_5280)
    }
    if (notAfter < now) report('x5c_expired', `holds ${subject}, which expired at ${notAfter.toISOString()}`, RFC_5280)
    if (await signedBy(webCrypto, certificate, certificate)) {
      if (index === 0) report('x5c_self_signed', `has a self-signed signing certificate, ${subject}`, HAIP)
      else report('x5c_trust_anchor_included', `includes a trust anchor, the self-signed ${subject}`, HAIP)
    }
    const issuer = read[index + 1]
    if (issuer && !(await signedBy(webCrypto, certificate, issuer))) {
      report(
        'x5c_chain_broken',
        `is broken: ${subject} is not signed by the next certificate, ${issuer.subject}`,
        RFC_5280,
      )
    }
  }
  const leaf = read[0]
  if (!leaf) return { findings }
  try {
    const jwk = leaf.publicJwk.toJson() as Record<string, unknown>
    return { findings, key: { jwk, name: `the key of its x5c leaf, ${leaf.subject}` } }
  } catch (error) {
    report('x5c_invalid', `has a leaf, ${leaf.subject}, whose key medusa cannot read: ${errorMessage(error)}`, RFC_5280)
    return { findings }
  }
}

/** The claims Appendix D.1 requires or gives a form for; `attested_keys` and `nonce` are `wallet-provider.ts`'s. */
function claimFindings(what: string, { payload }: DecodedJws, now: Date): Finding[] {
  const findings: Finding[] = []
  const { iat, certification, status } = payload
  if (iat === undefined) findings.push(finding('iat_missing', `${what} has no iat`, D1))
  else if (typeof iat === 'number' && iat - SKEW_SECONDS > now.getTime() / 1000) {
    findings.push(finding('iat_future', `${what} was issued in the future, at ${isoDate(iat)}`, `${D1}, F.4`))
  }
  const malformed = (claim: string, form: string, spec = D1) =>
    findings.push(
      finding('claim_malformed', `${what} has a ${claim} that is not ${form}: ${JSON.stringify(payload[claim])}`, spec),
    )
  for (const claim of ['iat', 'exp']) {
    if (payload[claim] !== undefined && !Number.isInteger(payload[claim])) malformed(claim, 'an integer')
  }
  for (const claim of ['key_storage', 'user_authentication']) {
    if (payload[claim] !== undefined && !isStrings(payload[claim])) malformed(claim, 'a non-empty array of strings')
  }
  if (certification !== undefined && !(typeof certification === 'string' && URL.canParse(certification))) {
    malformed('certification', 'a URL')
  }
  if (status !== undefined && !isObject(status)) malformed('status', 'a JSON object')
  for (const [claim, spec] of [
    ['iss', 'RFC 7519 §4.1.1'],
    ['sub', 'RFC 7519 §4.1.2'],
    ['jti', 'RFC 7519 §4.1.7'],
  ] as const) {
    const value = payload[claim]
    if (value !== undefined && (typeof value !== 'string' || (claim === 'jti' && value === ''))) {
      malformed(claim, claim === 'jti' ? 'a non-empty string' : 'a string', spec)
    }
  }
  const { cnf } = payload
  if (cnf !== undefined) {
    const confirmation = isObject(cnf) ? cnf : {}
    const named = ['jwk', 'jwe', 'jku', 'jkt'].filter((name) => confirmation[name] !== undefined)
    if (!isObject(cnf) || named.length > 1 || (confirmation.jwk !== undefined && confirmation.kid !== undefined)) {
      // RFC 7800 §3.1 allows one key, and at most one of `jwk`, `jwe` and `jku`; a `kid` or `jkt` beside a `jwk` may
      // name the same key, which the library refuses all the same.
      malformed('cnf', 'an object that names one key in one way', 'RFC 7800 §3.1')
    } else if (hasPrivateKey(confirmation.jwk)) {
      // Not the claim itself: the log keeps it, and no message repeats a private key.
      findings.push(finding('claim_malformed', `${what} has a cnf whose jwk holds a private key`, 'RFC 7800 §3.2'))
    }
  }
  return findings
}

/**
 * The status of the attestation (`status`, Appendix D.1) and of the key storage (`key_storage_status`, EUDI TS3 §2.3.2)
 * in the Token Status List each points at. An attestation without either is not reported: `status` is optional in
 * OpenID4VCI, and nothing says a provider follows TS3.
 */
async function statusFindings(
  agent: MedusaAgent,
  what: string,
  { payload }: DecodedJws,
  now: Date,
): Promise<Finding[]> {
  const findings: Finding[] = []
  const { key_storage_status: storage } = payload
  const claims: { name: string; status: unknown; spec: string }[] = []
  if (isObject(payload.status)) claims.push({ name: 'status', status: payload.status, spec: D1 })
  if (storage !== undefined) {
    const spec = `${TS3} §2.3.2`
    const status = isObject(storage) ? storage.status : undefined
    const exp = isObject(storage) ? storage.exp : undefined
    if (isObject(status)) claims.push({ name: 'key_storage_status', status, spec })
    else findings.push(finding('status_malformed', `${what} has a key_storage_status without a status object`, spec))
    if (typeof exp !== 'number') {
      findings.push(finding('status_malformed', `${what} has a key_storage_status without a numeric exp`, spec))
    } else if (exp - now.getTime() / 1000 < STATUS_PERIOD_DAYS * DAY_SECONDS) {
      findings.push(
        finding(
          'status_period_short',
          `${what} has its key_storage_status maintained until ${isoDate(exp)}, less than ${STATUS_PERIOD_DAYS} days from now`,
          `${TS3} §2.4.2`,
        ),
      )
    }
  }
  for (const { name, status, spec } of claims) {
    const read = readStatusReference(status)
    if (!read) continue
    if ('problem' in read) {
      findings.push(finding('status_malformed', `${what} has a malformed ${name}: ${read.problem}`, spec))
      continue
    }
    const { reference } = read
    const listed = await readListedStatus(agent, reference, { carrier: 'key attestation', now })
    const problems = listed.findings.map(({ message }) => message).join('; ')
    const value = listed.value === undefined ? undefined : `${statusName(listed.value)} (${listed.value})`
    if (!listed.verified || value === undefined) {
      const says = value === undefined ? '' : ` (the list, not verified, says ${value})`
      findings.push(
        finding('status_unknown', `the ${name} of ${what} could not be established${says}: ${problems}`, spec),
      )
      continue
    }
    if (listed.value !== 0) {
      const where = `in ${reference.uri} at index ${reference.idx}`
      findings.push(finding('status_not_valid', `the ${name} of ${what} is ${value} ${where}`, spec))
    }
    if (problems !== '') {
      findings.push(finding('status_list_invalid', `the status list of the ${name} of ${what}: ${problems}`, spec))
    }
  }
  return findings
}
