/**
 * Public API of the medusa headless wallet.
 *
 * Everything exported here is the contract with frontends (the CLI, tests,
 * other tools). Credo types stay internal: map them to medusa domain types.
 */
export type { TrustPolicy } from './agent.js'
export type { CredentialRepository, DeleteOptions } from './credentials/repository.js'
export type {
  CheckStatusOptions,
  CredentialStatus,
  EstablishedCredentialStatus,
  StatusListAggregation,
  StatusListFormat,
  StatusListInfo,
  StatusListSigner,
  UnestablishedCredentialStatus,
} from './credentials/status.js'
export type { StatusName, StatusReference } from './credentials/status-list.js'
export type {
  Credential,
  CredentialFormat,
  StatusOnReceipt,
  VerificationReport,
  VerificationState,
} from './credentials/types.js'
export {
  CredentialNotFoundError,
  IssuanceError,
  MedusaError,
  NoMatchingCredentialError,
  OfferResolutionError,
  PresentationError,
  PresentationRequestError,
  StatusCheckError,
  StrictModeError,
  TrustAnchorError,
  TxCodeRequiredError,
  type TxCodeSpec,
  UnsupportedCredentialError,
  type UnsupportedPresentationFeature,
  UnsupportedPresentationRequestError,
  WalletOpenError,
} from './errors.js'
export type {
  Exchange,
  ExchangeError,
  ExchangeFilter,
  ExchangeKind,
  ExchangeLog,
  ExchangeMessage,
  ExchangeRequest,
  ExchangeResponse,
  ExchangeStatus,
  ExchangeStep,
  ExchangeStepName,
} from './exchanges/types.js'
export {
  type FetchedTrustAnchor,
  fetchTrustAnchor,
  jwkThumbprint,
  trustAnchorProblem,
} from './federation/anchors.js'
export {
  describeIssuerTrust,
  type FederationJwk,
  type FederationMetadataCheck,
  type FederationTrustAnchor,
  type IssuerTrust,
  type TrustChainStatement,
} from './federation/types.js'
export {
  FINDING_SEVERITIES,
  type Finding,
  type FindingSeverity,
  formatFinding,
  isFindingSeverity,
  isFindingShown,
  isStrict,
  isStrictArea,
  STRICT_AREAS,
  STRICT_OFF,
  type StrictArea,
  type StrictMode,
  strictRefusals,
} from './findings.js'
export type { AssessedDocument } from './issuance/assessment.js'
export type { DocumentKind } from './issuance/assessment-checks.js'
export {
  type AuthorizationOptions,
  type AuthorizationSession,
  DEFAULT_CLIENT_ID,
  DEFAULT_REDIRECT_URI,
  isRedirectToWallet,
  type StartedAuthorization,
} from './issuance/authorization.js'
export type { Issuance, ReceivePreAuthorizedOptions } from './issuance/issuance.js'
export { issuerTrustAnchorProblem } from './issuance/issuer-x509.js'
export type { IssuerNotification, NotificationEvent } from './issuance/notification.js'
export type { OfferedCredentialConfiguration, ResolvedOffer } from './issuance/offer.js'
export { PROOF_TYPES, type ProofType } from './keys/holder-binding.js'
export type { KeyAttestationLog, SupplyKeyAttester } from './keys/key-attestation.js'
export { keyAttesterProblem, type SuppliedKeyAttester } from './keys/supplied-attester.js'
export { walletProviderUrlProblem } from './keys/wallet-provider.js'
export type { WalletPlatform } from './platform.js'
export { defaultPresentationChoice } from './presentation/choice.js'
export {
  DC_API_PROTOCOLS,
  type DcApiInspection,
  type DcApiInspectOptions,
  type DcApiInspector,
  type DcApiProtocol,
  type DcApiRequest,
  type DcApiResponseMode,
  isWebOrigin,
} from './presentation/dc-api.js'
export {
  type ExchangeProfiles,
  formatProfileSummary,
  HAIP_SPECS,
  type HaipRule,
  type ProfileItem,
  type ProfileReport,
} from './presentation/haip.js'
export { buildPresentationChoice, type PresentationPreferences } from './presentation/preferences.js'
export type {
  DeclineOptions,
  Presentation,
  PresentOptions,
  ResolveRequestOptions,
} from './presentation/presentation.js'
export type {
  RequestUriPostLog,
  RequestUriPostOptions,
  WalletNonceCheck,
} from './presentation/request-uri-post.js'
export type { UserAgentControl } from './presentation/transport.js'
export {
  type AttesterKeySummary,
  type CandidateClaimSet,
  type ClaimPath,
  type ClaimsPathPointer,
  type DeclineResult,
  type DecodedDisclosure,
  type DecodedPresentation,
  describeVerifierTrust,
  PRESENTATION_ERROR_CODES,
  type PresentationCandidate,
  type PresentationChoice,
  type PresentationCredentialSet,
  type PresentationErrorCode,
  type PresentationQuery,
  type PresentationRequestDelivery,
  type PresentationRequestSigner,
  type PresentationResponseMode,
  type PresentationResult,
  type PresentationSelection,
  type PresentationTransactionData,
  type PresentationVerifier,
  type QueryMatchLog,
  type RequestedClaim,
  type ResolvedPresentationRequest,
  type ResponseEncryptionLog,
  type SentErrorResponse,
  type SignerCertificate,
  type TransactionDataHashLog,
  type UnmatchedQuery,
  type VerificationErrorResponseLog,
  type VerificationLog,
  type VerificationPresentationLog,
  type VerificationRequestLog,
  type VerifierAttestationSummary,
  type VerifierClientIdPrefix,
  type VerifierResponse,
  type VerifierTrust,
} from './presentation/types.js'
export {
  type VerifierAttester,
  type VerifierAttesterJwk,
  verifierAttesterProblem,
} from './presentation/verifier-attesters.js'
export { verifierTrustedClientIdProblem } from './presentation/verifier-client-id.js'
export { verifierTrustAnchorProblem } from './presentation/verifier-x509.js'
export { openWallet, type Wallet, type WalletOptions } from './wallet.js'
