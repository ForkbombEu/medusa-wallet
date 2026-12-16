import { chainMetadata, type EntityStatement } from './chain.js'

/**
 * OpenID Federation 1.0 §6.1 metadata policy: the `metadata_policy` of each Subordinate Statement in a trust chain is
 * validated and merged, from the most superior down (§6.1.4.1), then applied to the subject's metadata after the
 * `metadata` its immediate superior sets (§6.1.4.2). Only the standard operators (§6.1.3.1) are understood: another
 * operator is ignored, unless a `metadata_policy_crit` names it (§6.1.3.2). Any policy error makes the chain invalid
 * (§6.1.4), and is thrown as MetadataPolicyError. The `scope` parameter is a space-separated list (§6.1.3.1.8).
 */

export class MetadataPolicyError extends Error {
  override readonly name = 'MetadataPolicyError'
}

type Operators = Record<string, unknown>
type ParameterPolicies = Record<string, Operators>

const OPERATORS = ['value', 'add', 'default', 'one_of', 'subset_of', 'superset_of', 'essential'] as const
type Operator = (typeof OPERATORS)[number]
const isOperator = (name: string): name is Operator => (OPERATORS as readonly string[]).includes(name)

/** Which other operators each may sit beside in one parameter policy (§6.1.3.1). */
const COMBINABLE: Record<Operator, readonly Operator[]> = {
  value: ['add', 'default', 'one_of', 'subset_of', 'superset_of', 'essential'],
  add: ['value', 'default', 'subset_of', 'superset_of', 'essential'],
  default: ['value', 'add', 'one_of', 'subset_of', 'superset_of', 'essential'],
  one_of: ['value', 'default', 'essential'],
  subset_of: ['value', 'add', 'default', 'superset_of', 'essential'],
  superset_of: ['value', 'add', 'default', 'subset_of', 'essential'],
  essential: ['value', 'add', 'default', 'one_of', 'subset_of', 'superset_of'],
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)
const isScalar = (value: unknown) => ['string', 'number', 'boolean'].includes(typeof value)

function equal(a: unknown, b: unknown): boolean {
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((item, i) => equal(item, b[i]))
  if (isObject(a) && isObject(b)) {
    const keys = Object.keys(a)
    return keys.length === Object.keys(b).length && keys.every((key) => key in b && equal(a[key], b[key]))
  }
  return a === b
}
const includes = (values: readonly unknown[], value: unknown) => values.some((item) => equal(item, value))
const isSubset = (values: readonly unknown[], of: readonly unknown[]) => values.every((value) => includes(of, value))
const union = (a: readonly unknown[], b: readonly unknown[]) => [...a, ...b.filter((value) => !includes(a, value))]
const intersection = (a: readonly unknown[], b: readonly unknown[]) => a.filter((value) => includes(b, value))

const fail = (where: string, message: string): never => {
  throw new MetadataPolicyError(`metadata_policy ${where}: ${message}`)
}

/** Checks one parameter policy's operator values and combinations (§6.1.3), `where` naming it for errors. */
function validate(operators: Operators, where: string, critical: ReadonlySet<string>): void {
  const present = Object.keys(operators).filter(isOperator)
  for (const name of Object.keys(operators)) {
    if (!isOperator(name) && critical.has(name)) fail(where, `the critical operator ${name} is not understood`)
  }
  for (const name of present) {
    const value = operators[name]
    const valid =
      name === 'value'
        ? value === null || isScalar(value) || Array.isArray(value)
        : name === 'default'
          ? isScalar(value) || Array.isArray(value)
          : name === 'essential'
            ? typeof value === 'boolean'
            : Array.isArray(value)
    if (!valid) fail(where, `${name} has an unsupported value ${JSON.stringify(value)}`)
    for (const other of present) {
      if (other !== name && !COMBINABLE[name].includes(other)) fail(where, `${name} cannot be combined with ${other}`)
    }
  }
  const { value, add, one_of: oneOf, subset_of: subsetOf, superset_of: supersetOf, essential } = operators
  const values = Array.isArray(value) ? value : undefined
  if (value === null && 'default' in operators) fail(where, 'value null cannot be combined with default')
  if (value === null && essential === true) fail(where, 'value null cannot be combined with essential true')
  if ('value' in operators && value !== null && Array.isArray(oneOf) && !includes(oneOf, value)) {
    fail(where, 'value is not among one_of')
  }
  if (Array.isArray(add) && 'value' in operators && !(values && isSubset(add, values))) {
    fail(where, 'add is not a subset of value')
  }
  if (Array.isArray(subsetOf)) {
    if ('value' in operators && value !== null && !(values && isSubset(values, subsetOf))) {
      fail(where, 'value is not a subset of subset_of')
    }
    if (Array.isArray(add) && !isSubset(add, subsetOf)) fail(where, 'add is not a subset of subset_of')
    if (Array.isArray(supersetOf) && !isSubset(supersetOf, subsetOf)) {
      fail(where, 'subset_of is not a superset of superset_of')
    }
  }
  if (
    Array.isArray(supersetOf) &&
    'value' in operators &&
    value !== null &&
    !(values && isSubset(supersetOf, values))
  ) {
    fail(where, 'value is not a superset of superset_of')
  }
}

/** Merges a subordinate parameter policy's operators into the current one (§6.1.4.1). */
function merge(current: Operators, next: Operators, where: string): Operators {
  const merged: Operators = { ...current }
  for (const [name, value] of Object.entries(next)) {
    if (!(name in merged) || !isOperator(name)) {
      merged[name] = value
      continue
    }
    const previous = merged[name]
    if (name === 'value' || name === 'default') {
      if (!equal(previous, value)) fail(where, `two ${name} operators differ`)
    } else if (name === 'essential') {
      merged[name] = previous === true || value === true
    } else if (name === 'add' || name === 'superset_of') {
      merged[name] = union(previous as unknown[], value as unknown[])
    } else {
      const common = intersection(previous as unknown[], value as unknown[])
      if (name === 'one_of' && common.length === 0) fail(where, 'two one_of operators have no value in common')
      merged[name] = common
    }
  }
  return merged
}

/**
 * The metadata policy for `entityType` the chain resolves to, or undefined when no Subordinate Statement sets one.
 * `statements` are as `resolveTrustChain` gives them: the subject's Entity Configuration first, then each Subordinate
 * Statement followed by its issuer's Entity Configuration, the anchor's last.
 */
export function resolveMetadataPolicy(
  statements: readonly EntityStatement[],
  entityType: string,
): ParameterPolicies | undefined {
  const subordinate = statements.filter((statement) => statement.iss !== statement.sub)
  const critical = new Set(
    subordinate.flatMap(({ payload }) =>
      Array.isArray(payload.metadata_policy_crit)
        ? payload.metadata_policy_crit.filter((name): name is string => typeof name === 'string')
        : [],
    ),
  )
  let resolved: ParameterPolicies | undefined
  // From the statement the most superior entity issued down to the one about the subject.
  for (const statement of [...subordinate].reverse()) {
    const policy = statement.payload.metadata_policy
    if (policy === undefined) continue
    const by = `of ${statement.iss}`
    if (!isObject(policy)) fail(by, 'is not an object')
    const forType = (policy as Record<string, unknown>)[entityType]
    if (forType === undefined) continue
    if (!isObject(forType)) fail(`${by} for ${entityType}`, 'is not an object')
    for (const [parameter, operators] of Object.entries(forType as Record<string, unknown>)) {
      const where = `${by} for ${entityType} ${parameter}`
      if (!isObject(operators)) fail(where, 'is not an object')
      validate(operators as Operators, where, critical)
      resolved ??= {}
      const current = resolved[parameter]
      const next = current ? merge(current, operators as Operators, where) : { ...(operators as Operators) }
      if (current) validate(next, where, critical)
      resolved[parameter] = next
    }
  }
  return resolved
}

/** Applies one parameter's resolved policy to its value, in the operators' order (§6.1.3.1); undefined removes it. */
function applyOperators(parameter: string, input: unknown, operators: Operators): unknown {
  const where = `on ${parameter}`
  // `scope` is a space-separated string the operators treat as an array (§6.1.3.1.8).
  const isScope = parameter === 'scope' && typeof input === 'string'
  let value: unknown = isScope ? (input as string).split(' ').filter(Boolean) : input
  const asArray = (operator: string): unknown[] =>
    Array.isArray(value) ? value : fail(where, `${operator} needs an array, the metadata has ${JSON.stringify(value)}`)

  if ('value' in operators) value = operators.value === null ? undefined : operators.value
  if (Array.isArray(operators.add)) value = value === undefined ? operators.add : union(asArray('add'), operators.add)
  if ('default' in operators && value === undefined) value = operators.default
  if (Array.isArray(operators.one_of) && value !== undefined && !includes(operators.one_of, value)) {
    fail(where, `${JSON.stringify(value)} is not one of ${JSON.stringify(operators.one_of)}`)
  }
  if (Array.isArray(operators.subset_of) && value !== undefined) {
    value = intersection(asArray('subset_of'), operators.subset_of)
  }
  if (Array.isArray(operators.superset_of) && value !== undefined) {
    const missing = operators.superset_of.filter((item) => !includes(asArray('superset_of'), item))
    if (missing.length > 0) fail(where, `the metadata lacks ${JSON.stringify(missing)}, which superset_of requires`)
  }
  if (operators.essential === true && value === undefined) fail(where, 'the parameter is essential and absent')
  return isScope && Array.isArray(value) ? value.join(' ') : value
}

/**
 * The metadata of `entityType` the chain gives its subject: the subject's own, with the `metadata` its immediate
 * superior sets, then the resolved metadata policy applied (`policy: 'applied'`) when the chain has one. Throws
 * MetadataPolicyError when the policy cannot be resolved or the metadata does not comply with it.
 */
export function resolvedMetadata(
  statements: readonly EntityStatement[],
  entityType: string,
): { metadata: Record<string, unknown> | undefined; policy: 'none' | 'applied' } {
  const { metadata } = chainMetadata(statements, entityType)
  const policy = resolveMetadataPolicy(statements, entityType)
  if (!policy) return { metadata, policy: 'none' }
  const result: Record<string, unknown> = { ...metadata }
  for (const [parameter, operators] of Object.entries(policy)) {
    const value = applyOperators(parameter, result[parameter], operators)
    if (value === undefined) delete result[parameter]
    else result[parameter] = value
  }
  return { metadata: metadata || Object.keys(result).length > 0 ? result : undefined, policy: 'applied' }
}
