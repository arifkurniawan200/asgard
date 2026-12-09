# Asgard

Canonical domain language for Asgard, the identity-aware access gateway and unified portal protecting internal engineering tools.

## Language

### Identity & Sessions

**User**:
An authenticated human identity within Asgard that holds credentials and belongs to zero or more **Group** memberships.
_Avoid_: Account, member, principal, profile

**Group**:
A named collection of **User** identities representing a team or operational role used as the primary target in a **Policy**.
_Avoid_: Role, team, department

**Session**:
A time-bounded, revocable server-side authentication state issued to a **User** after verification and presented across protected domains.
_Avoid_: Token, login cookie, JWT

**Session Revocation**:
The immediate invalidation of one or all active **Session** records belonging to a **User**, ending access prior to natural expiration.
_Avoid_: Logout-all, kick, force expire

**Superadmin**:
A **User** with unrestricted administrative authority over users, groups, **Protected App** entries, **Policy** rules, and **Session Revocation**.
_Avoid_: Root, owner, god-mode

### Access Control

**Protected App**:
An internal web application or tool registered under a distinct hostname and guarded by the **ForwardAuth Gate**.
_Avoid_: Service, target, upstream, backend

**Policy**:
An explicit authorization rule binding a **User** or **Group** subject to a **Protected App**, path pattern, and HTTP methods with an allow or deny effect.
_Avoid_: Permission, ACL, rule, firewall

**Access Decision**:
The deterministic outcome (`allow`, `deny`, or `unauthenticated`) produced when evaluating a request against active **Policy** rules and **Session** state.
_Avoid_: Verdict, check result, auth status

**Default-Deny**:
The invariant stating that any request lacking an explicit allow **Policy**—or targeting an unregistered or disabled **Protected App**—results in a deny **Access Decision**.
_Avoid_: Fail-open, implicit allow

**Bypass Path**:
An explicitly configured path prefix or exact path on a **Protected App** exempt from **Session** verification for non-sensitive probes.
_Avoid_: Public route, whitelist path, ignore path

**Policy Simulation**:
A non-mutating diagnostic evaluation that computes the hypothetical **Access Decision** and matching **Policy** for a given **User**, host, path, and HTTP method.
_Avoid_: Dry run, test rule, preview

### Edge & Observability

**ForwardAuth Gate**:
The internal verification boundary invoked by the edge proxy on every incoming request to produce an **Access Decision** before forwarding traffic upstream.
_Avoid_: Auth middleware, webhook check, proxy filter

**Trusted Identity Headers**:
The sanitized identity headers injected by the **ForwardAuth Gate** into an allowed upstream request so a **Protected App** identifies the **User** without separate login.
_Avoid_: Forwarded headers, user headers, SSO headers

**Redirect Destination (`rd`)**:
The validated post-login target URL belonging to a registered **Protected App** or the **Portal**, ensuring a **User** returns safely after authentication.
_Avoid_: Return URL, callback, next

**Portal**:
The unified launcher presenting only the **Protected App** entries for which the authenticated **User** holds a valid allow **Policy**.
_Avoid_: Dashboard, home, app directory

**Audit Event**:
An immutable, chronological record of every authentication action, administrative change, and **Access Decision** with actor, target, and correlation context.
_Avoid_: Activity log, system log, trace

### Phase 2 Concepts

**Step-Up Authentication**:
A stricter re-verification requirement enforced by a **Policy** demanding recent secondary factor proof before granting access to a sensitive **Protected App**.
_Avoid_: Elevated session, re-login, sudo mode

**Upstream IdP**:
An external identity provider integrated via federated login to authenticate a **User** and synchronize **Group** memberships into Asgard.
_Avoid_: Social login, external auth, OAuth provider

**Service Token**:
A scoped, non-interactive credential issued for automated callers to satisfy the **ForwardAuth Gate** within explicit **Policy** boundaries.
_Avoid_: API key, machine secret, PAT
