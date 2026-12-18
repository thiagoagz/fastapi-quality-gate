# Contract comparison

`fqg compare --base OLD --target NEW` matches operations by *normalised* path template and method,
then compares parameters, request bodies, responses, security and the schemas they reference.

## Classes

| Class | Default severity | Meaning |
|---|---|---|
| **breaking** | HIGH | An existing, correct client will fail. |
| **potentially-breaking** | MEDIUM | Some clients may fail; the contract cannot show whether any do. |
| **non-breaking** | INFO | Existing clients are unaffected. |

When the impact cannot be determined statically, the class is *potentially-breaking*. A few
changes override the default severity (for example `path-parameter-renamed` is LOW, and
`security-requirement-removed` is MEDIUM even though it is non-breaking, because loosening access
control deserves review).

## Direction matters

Data flows two ways, and a change that is safe in one direction breaks the other:

| Edit | In a **request** | In a **response** |
|---|---|---|
| Type `integer` -> `number` | non-breaking (accepts more) | breaking (clients may parse integers) |
| `maxLength` 10 -> 5 | breaking (rejects old input) | non-breaking |
| `maxLength` 5 -> 10 | non-breaking | potentially breaking |
| Enum value removed | breaking | non-breaking |
| Enum value added | non-breaking | potentially breaking |
| New **required** property | breaking | non-breaking |
| Property removed | potentially breaking | potentially breaking (breaking if it was required) |
| `additionalProperties` -> `false` | potentially breaking | non-breaking |
| `oneOf` alternative removed | breaking | non-breaking |
| `oneOf` alternative added | non-breaking | breaking |

## Normalisation (what is *not* a change)

* Key order, `summary`, `description`, tags and other documentation.
* `anyOf: [X, {type: null}]`, `type: [X, "null"]` and OpenAPI 3.0 `nullable: true` are the same.
* `allOf` is flattened, so splitting a schema across `allOf` members is not a change.
* Moving a schema inline <-> `$ref`, or renaming a component, is not a change; a change *inside*
  a component is reported at every operation that uses it.
* Media types are compared case-insensitively and without parameters.
* FastAPI's automatic `422` `HTTPValidationError` response is ignored (its presence depends on
  whether the route has validated inputs, not on the API's design). A custom `422` is compared.
* A path-parameter rename (`/u/{id}` -> `/u/{user_id}`) is **not** a removal: the URL shape is the
  same. It is reported as `path-parameter-renamed` (SDKs generated from the contract differ).
* Recursive and mutually recursive schemas terminate (co-inductive comparison) and a change inside
  a cycle is reported once.

## Security changes

`security` requirements are compared as alternatives. Adding a requirement is breaking; removing
one is non-breaking (but MEDIUM). Dropping one of several alternatives is *potentially* breaking
(only clients that used it fail); dropping all that a client could satisfy, or adding scopes to
every alternative, is breaking. Changing the type, `in`, `name` or `scheme` of a scheme that is
*in use* is breaking; OAuth/OIDC URL changes are potentially breaking.

## Using it in CI

See [ci.md](ci.md). Commit the released contract (`openapi.json`) and compare it with the one
exported from the branch under review.
