import { verify, X509Certificate } from 'node:crypto'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { OpenId4VciCredentialBindingOptions } from '@credo-ts/openid4vc'
import { nodePlatform } from '@medusa-wallet/node'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { createAgent, type MedusaAgent } from '../src/agent.js'
import { IssuanceError } from '../src/index.js'
import { p256JwkBinding } from '../src/keys/holder-binding.js'
import { createKeyAttestations, loadKeyAttester } from '../src/keys/key-attestation.js'

const decodePart = (part: string | undefined) => JSON.parse(Buffer.from(part ?? '', 'base64url').toString('utf8'))

describe('key attestation', () => {
  let dir: string
  let agent: MedusaAgent

  async function open(): Promise<MedusaAgent> {
    const opened = createAgent({ platform: nodePlatform({ path: join(dir, 'wallet.db') }) })
    await opened.initialize()
    return opened
  }

  // medusa's own attester, as a wallet without a wallet provider uses it.
  const ownAttester = () =>
    createKeyAttestations(
      agent,
      undefined,
    )({ log: () => undefined, report: () => undefined, metadataOf: () => undefined, inPlace: () => undefined })

  // Just enough of Credo's binding options for medusa's resolver: the jwt proof type alone, unless `proofTypes` says.
  function bindingOptions(
    keyAttestationsRequired?: object,
    proofTypes: { jwt?: boolean; attestation?: boolean } = { jwt: true },
  ): OpenId4VciCredentialBindingOptions {
    const proofType = { supportedSignatureAlgorithms: ['ES256'], keyAttestationsRequired }
    return {
      agentContext: agent.context,
      credentialConfigurationId: 'pid',
      cNonce: 'c-nonce-1',
      proofTypes: {
        jwt: proofTypes.jwt ? proofType : undefined,
        attestation: proofTypes.attestation ? proofType : undefined,
      },
    } as unknown as OpenId4VciCredentialBindingOptions
  }

  async function attestationClaims(binding: Awaited<ReturnType<ReturnType<typeof p256JwkBinding>>>) {
    expect(binding.method).toBe('attestation')
    const [header, payload] = (binding.method === 'attestation' ? binding.keyAttestationJwt : '').split('.')
    expect(decodePart(header)).toMatchObject({ typ: 'key-attestation+jwt' })
    return decodePart(payload)
  }

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-key-attestation-test-'))
    agent = await open()
  })
  afterEach(async () => {
    await agent.shutdown()
    await rm(dir, { recursive: true, force: true })
  })

  it('keeps one attester per wallet across reopening', async () => {
    const first = await loadKeyAttester(agent)
    expect(await loadKeyAttester(agent)).toEqual(first)

    await agent.shutdown()
    agent = await open()

    expect(await loadKeyAttester(agent)).toEqual(first)
  })

  it('binds a plain jwk when the issuer does not require key attestation', async () => {
    const binding = await p256JwkBinding(ownAttester())(bindingOptions())

    expect(binding).toMatchObject({ method: 'jwk' })
  })

  it('attests the holder key when the issuer requires key attestation, even with no level', async () => {
    const attester = await loadKeyAttester(agent)
    const binding = await p256JwkBinding(ownAttester())(bindingOptions({}))

    expect(binding.method).toBe('attestation')
    const jwt = binding.method === 'attestation' ? binding.keyAttestationJwt : ''
    const [header, payload, signature] = jwt.split('.')
    expect(decodePart(header)).toEqual({ alg: 'ES256', typ: 'key-attestation+jwt', x5c: [attester.certificate] })

    const claims = decodePart(payload)
    expect(claims.exp - claims.iat).toBe(3600)
    expect(claims.key_storage).toEqual(['iso_18045_moderate'])
    // Credo signs the proof with the attested key, which the binding names beside the attestation.
    const [attestedKey] = claims.attested_keys
    expect(attestedKey).toMatchObject({ kty: 'EC', crv: 'P-256', kid: expect.any(String) })
    await expect(agent.kms.getPublicKey({ keyId: attestedKey.kid })).resolves.toMatchObject({
      publicKey: { x: attestedKey.x },
    })
    expect(binding.method === 'attestation' && binding.keys.map((key) => key.keyId)).toEqual([attestedKey.kid])

    const certificate = new X509Certificate(Buffer.from(attester.certificate, 'base64'))
    expect(certificate.subject).toContain('CN=Medusa Test Key Attester')
    const signed = verify(
      'sha256',
      Buffer.from(`${header}.${payload}`),
      { key: certificate.publicKey, dsaEncoding: 'ieee-p1363' },
      Buffer.from(signature ?? '', 'base64url'),
    )
    expect(signed).toBe(true)
  })

  it('leaves the nonce out of the attestation of a jwt proof, so Credo sends the jwt proof type', async () => {
    const binding = await p256JwkBinding(ownAttester())(bindingOptions({}, { jwt: true, attestation: true }))

    expect((await attestationClaims(binding)).nonce).toBeUndefined()
  })

  it('puts the c_nonce in the attestation when the attestation proof type is asked for', async () => {
    const binding = await p256JwkBinding(
      ownAttester(),
      'attestation',
    )(bindingOptions(undefined, { jwt: true, attestation: true }))

    const claims = await attestationClaims(binding)
    expect(claims.nonce).toBe('c-nonce-1')
    expect(claims.attested_keys).toEqual([
      expect.objectContaining({ kty: 'EC', crv: 'P-256', kid: expect.any(String) }),
    ])
  })

  it('sends the attestation proof type to a configuration that offers only that', async () => {
    const binding = await p256JwkBinding(ownAttester())(bindingOptions(undefined, { attestation: true }))

    expect((await attestationClaims(binding)).nonce).toBe('c-nonce-1')
  })

  it('refuses an attestation proof with no c_nonce to put in it, rather than letting Credo send a jwt proof', async () => {
    const options = { ...bindingOptions(undefined, { jwt: true, attestation: true }), cNonce: undefined }
    const binding = p256JwkBinding(
      ownAttester(),
      'attestation',
    )(options as unknown as OpenId4VciCredentialBindingOptions)

    await expect(binding).rejects.toThrow('No c_nonce for the attestation proof of credential configuration pid')
  })

  it('refuses a proof type the configuration does not offer', async () => {
    const binding = p256JwkBinding(ownAttester(), 'attestation')(bindingOptions())

    await expect(binding).rejects.toThrow(IssuanceError)
    await expect(binding).rejects.toThrow('pid does not offer the attestation proof type')
  })
})
