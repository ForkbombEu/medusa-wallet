import { MedusaError } from '../errors.js'
import type {
  DeclineResult,
  PresentationChoice,
  PresentationErrorCode,
  PresentationResult,
  ResolvedPresentationRequest,
} from './types.js'

export interface ResolveRequestOptions {
  /**
   * When the request cannot be resolved but names a `response_uri`, tell the verifier: an Authorization Error Response
   * (OpenID4VP 1.0 §8.5) with the failure's `errorCode`, encrypted for `direct_post.jwt` when the request gives a key,
   * sent in the same exchange; `PresentationRequestError.sentErrorResponse` says how it went. Off by default: §15.1 has
   * the wallet ask the user before it answers with an error, so the frontends ask first (an opt-in flag or switch).
   */
  notifyVerifier?: boolean
}

export interface PresentOptions {
  /** What to present; default `defaultPresentationChoice(request)`: the first candidate of each needed query. */
  choice?: PresentationChoice
  /**
   * When presenting fails before anything is sent for a reason the request is answerable for (no credential satisfies
   * it: `access_denied`; `transaction_data` medusa cannot sign: `invalid_transaction_data`), tell the verifier with an
   * Authorization Error Response carrying the error's `errorCode`, as ResolveRequestOptions.notifyVerifier. A choice
   * the caller got wrong tells the verifier nothing.
   */
  notifyVerifier?: boolean
}

export interface DeclineOptions {
  /** The OpenID4VP 1.0 §8.5 code to send; default `access_denied`. */
  error?: PresentationErrorCode
  /** `error_description`, sent as given. */
  errorDescription?: string
}

/**
 * OpenID4VP 1.0 presentation with DCQL: `direct_post` and `direct_post.jwt`, requests plain, by value or by reference.
 *
 * Each `present` or `decline` call is one `verification` exchange, starting with the `request` step `resolveRequest`
 * recorded, and stored whatever its outcome: a request resolved and never answered leaves nothing, unless resolving it
 * failed (its failed exchange is stored, and PresentationRequestError names it). Answering one resolved request twice
 * logs two exchanges; the verifier is likely to refuse the second.
 */
export interface Presentation {
  /**
   * Parses an authorization request URI (`openid4vp://`, `haip-vp://`, `https://`..., any scheme; by value, by
   * reference or plain), fetches and verifies its Request Object, reports the verifier and whether the trust policy
   * trusts it (report only), and matches its DCQL query against the wallet's credentials. Unmatched queries are
   * reported, not errors. Fails with PresentationRequestError.
   */
  resolveRequest(requestUri: string, options?: ResolveRequestOptions): Promise<ResolvedPresentationRequest>
  /**
   * Presents the chosen credentials, disclosing the chosen claims, with a key binding (KB-JWT, mdoc DeviceAuth) to
   * the request's nonce and client id, and the `transaction_data` hashes in the presentation of the first query each
   * entry names that the choice answers. Fails with NoMatchingCredentialError when no credential satisfies a needed
   * query, PresentationError when the choice is not one the request accepts, the presentation cannot be built or
   * sent, or the verifier refuses it (non-2xx).
   */
  present(request: ResolvedPresentationRequest, options?: PresentOptions): Promise<PresentationResult>
  /**
   * Declines the request: sends the verifier an Authorization Error Response (OpenID4VP 1.0 §8.5), encrypted for
   * `direct_post.jwt`, `access_denied` unless `options.error` says otherwise. Fails with PresentationError when it
   * cannot be sent or the verifier refuses it (non-2xx).
   */
  decline(request: ResolvedPresentationRequest, options?: DeclineOptions): Promise<DeclineResult>
}

/** Until OpenID4VP lands in core: every call fails with MedusaError. */
export function createPresentation(): Presentation {
  const notImplemented = async (): Promise<never> => {
    throw new MedusaError('OpenID4VP presentation is not implemented yet')
  }
  return { resolveRequest: notImplemented, present: notImplemented, decline: notImplemented }
}
