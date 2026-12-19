# ADR-0012: Identity through standard OIDC at the issuer; Keycloak as the reference provider
Status: accepted (operator, 2026-12-05). Date: 2026-12-05.

## Decision
- Keycloak integrates at the **issuer only**: a person signs in with OIDC (passkey, MFA; the CLI uses the OIDC device
  authorization grant), and the issuer mints the short-lived user certificate. Keycloak issues no SSH certificates.
- The issuer uses standard OIDC only, with no provider-specific code: Keycloak is the reference provider; Entra ID,
  Authentik and Zitadel work the same way.
- Groups or roles map to individual principals and rule roles, never to a wildcard.
- A rule may demand step-up (an `acr` value, for example a fresh passkey sign-in) before the issuer mints.
- Tenancy (ADR-0010): one realm or organisation per fleet; never one realm shared across customers' roots.
- Approvers may sign in through Keycloak; a KeyClerk approval proof is such a sign-in.
- The node never talks to Keycloak and keeps working while it is down.

## Consequence
A person disabled in Keycloak keeps a valid certificate until it expires: short lifetimes plus the bundle deny list
bound the gap (the same open item as KeyClerk's removed-people logout).

Cases: I1-I4.
