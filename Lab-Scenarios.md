Analyzed hashicorp-vault-api.md:L1-103
Analyzed ADR-004-separate-vault-management-identity.md:L1-28
Searched developer.hashicorp.com for "identity/entity/id" "identity/lookup/entity" "identity/entity-alias" vault api policy capabilities list read
Searched developer.hashicorp.com for vault enterprise namespaces identity entity parent child namespace token policy access

Here is the exact least-privilege HCL policy for an AppRole that can **only read and list Vault Identity Entities, their linked Okta OIDC aliases, and the Okta auth mount accessor** — with zero ability to modify identities, read Okta client secrets, or touch any KV secrets.

---

### 1. The Read-Only Identity + Okta Lookup Policy (HCL)

This policy lives in the **`admin` namespace** (the same namespace where the Okta OIDC auth mount and its Entities are stored):

```hcl
# 1. List all entity IDs (GET /v1/identity/entity/id?list=true)
#    Note: Vault requires the parent path WITHOUT "/*" to allow listing.
path "identity/entity/id" {
  capabilities = ["list"]
}

# 2. Read a specific entity AND its embedded Okta aliases/metadata
#    (GET /v1/identity/entity/id/<uuid>)
path "identity/entity/id/*" {
  capabilities = ["read"]
}

# 3. Look up an entity by Okta username/email + mount accessor
#    (POST /v1/identity/lookup/entity)
#    Uses "update" because Vault's lookup endpoint is HTTP POST, not GET.
#    It is still strictly read-only — it cannot create or modify entities.
path "identity/lookup/entity" {
  capabilities = ["update"]
}

# 4. (Optional) List & read entity aliases directly
#    Useful if you want to browse all Okta-linked aliases without knowing entity IDs first
path "identity/entity-alias/id" {
  capabilities = ["list"]
}

path "identity/entity-alias/id/*" {
  capabilities = ["read"]
}

# 5. Read mounted auth methods to get the Okta mount_accessor (e.g. auth_oidc_xxxx)
#    Safe: exposes mount metadata only — does NOT expose auth/oidc/config (client secrets).
path "sys/auth" {
  capabilities = ["read"]
}
```

> **Optional addition:** If you also want to look up entities by their Vault entity name (`GET /v1/identity/entity/name/<name>` or `?list=true`), add `identity/entity/name` (`["list"]`) and `identity/entity/name/*` (`["read"]`).

---

### 2. What You Actually Get Back (No `auth/oidc/*` Needed)

You do **not** need permission on `auth/oidc/*` to see a user's linked Okta info. When a user signs in through Okta OIDC, Vault stores the Okta link inside the Entity's `aliases` array. Calling `POST /v1/identity/lookup/entity` or `GET /v1/identity/entity/id/<uuid>` returns both sides together:

```json
{
  "data": {
    "id": "bab5101e-32f7-42d9-f7c3-13145ebceb46",
    "name": "entity_a1b2c3d4",
    "namespace_id": "ns_admin_id",
    "aliases": [
      {
        "id": "e4f5a6b7-...",
        "canonical_id": "bab5101e-32f7-42d9-f7c3-13145ebceb46",
        "mount_type": "oidc",
        "mount_path": "auth/oidc/",
        "mount_accessor": "auth_oidc_9f8e7d6c",
        "name": "alice@company.com",
        "metadata": {
          "email": "alice@company.com",
          "sub": "00u123456789abcdef"
        }
      }
    ]
  }
}
```

*(Any Okta claims mapped via `claim_mappings` on the Okta OIDC role show up under `aliases[].metadata` automatically.)*

---

### 3. Critical Vault Enterprise Rule: Where the AppRole Must Live (`admin` vs `admin/all-consumers`)

This is the #1 place people hit a wall in HCP Vault Dedicated / Vault Enterprise. Namespace access in Vault is strictly **top-down** — a token can act on its own namespace and children below it, **never upward** into a parent namespace.

| Where the AppRole Lives | Can it read Okta Entities in `admin`? | What Happens |
| :--- | :---: | :--- |
| **`admin/all-consumers`** (child) | **No** | Returns `403` (or empty results scoped only to `admin/all-consumers`). A child token cannot inspect parent `admin` identities. |
| **`admin`** (parent) | **Yes** | Sends `X-Vault-Namespace: admin` to read/list Okta Entities and aliases in `admin`. |

**What this means for Passport's architecture at work:**
- **Option A (Two clean AppRoles — cleanest isolation):**
  - Keep a tiny read-only AppRole in **`admin`** with only the HCL above to resolve Okta users → Entity UUIDs.
  - Keep your existing management AppRole in **`admin/all-consumers`** to create policies/groups and attach those `admin` Entity UUIDs to `member_entity_ids` (Vault *does* allow an internal group in a child namespace to reference a parent `admin` Entity UUID).
- **Option B (One AppRole in `admin` reaching downward):**
  - Authenticate in **`admin`** (`X-Vault-Namespace: admin`), put the identity read rules at the root of the policy, and scope the management rules explicitly down into the child namespace using the child prefix (`path "all-consumers/sys/policies/acl/*"`, `path "all-consumers/identity/group/*"`).

---

### 4. Three Quick Gotchas to Watch When Asking Your Vault Team

1. **`identity/entity/id` vs `identity/entity/id/*`:** If they only give you `identity/entity/id/*` with `["read", "list"]`, `GET /v1/identity/entity/id?list=true` will still return **`403`**. The exact path `identity/entity/id` without `/*` is required for `list`.
2. **Why `update` is on `identity/lookup/entity`:** Security reviewers sometimes push back when they see `"update"` in a read-only policy. Be ready to point out that `identity/lookup/entity` is a `POST` search endpoint in Vault's API — Vault maps `POST` to `"update"`, and the endpoint cannot write anything.
3. **Never-logged-in users return `204 No Content`:** Just like we handled in `inc-03` ([hashicorp-vault-api.md](file:///d:/workshop/sandbox/hashicorp_vault/passport_learning/docs/references/hashicorp-vault-api.md#L49)), if an Okta user has never logged into Vault once, Vault has not created their Entity yet, so `POST identity/lookup/entity` returns HTTP `204` (empty body), not `404`.


Ran list Vault infrastructure client files
Analyzed VaultProvisioningClient.cs:L1-91
Analyzed VaultMembershipClient.cs:L1-120
Analyzed VaultRetirementClient.cs:L1-123

### My Recommendation: Split by **Blast Radius & Namespace** (4 Policies Total)

Do **not** cram everything into one mega-policy, and do **not** split every endpoint into tiny fragments. Group policies by **who uses them** and **which namespace they live in**:

| Perspective | Policy Name(s) | Who Creates It | Where It Lives (Work) | Why Separate? |
| :--- | :--- | :--- | :--- | :--- |
| **Passport App (Read-Only Identity)** | `passport-identity-reader` | Vault Platform Team (once) | `admin` | Okta OIDC Entities live in `admin`. Separating read-only identity lookup keeps security review simple and respects Vault's top-down namespace boundary. |
| **Passport App (Path Management)** | `passport-kv-mgmt` | Vault Platform Team (once) | `admin/all-consumers` | Owns creating/updating/deleting team ACL policies and Identity Groups. Keeps write rights isolated to the shared consumer namespace and explicitly excludes secret values (`data/*`). |
| **Human Team Owner** | `ba_xxxx_owner` *(lowercase)* | Passport (per BA path) | `admin/all-consumers` | Full secret CRUD + soft-delete/undelete inside `BA_xxxx` and all subpaths, attached to Identity Group `BA_xxxx_Owner`. |
| **Human Team Viewer** | `ba_xxxx_viewer` *(lowercase)* | Passport (per BA path) | `admin/all-consumers` | Read-only access inside `BA_xxxx` and all subpaths, attached to Identity Group `BA_xxxx_Viewer`. |

*(In our single-namespace `nimopc` lab, Policies 1 and 2 are combined into one file — [passport-vault-mgmt.hcl](file:///d:/workshop/sandbox/hashicorp_vault/config/policies/passport-vault-mgmt.hcl) — only because Vault OSS has no child namespaces. At work on Enterprise/HCP, keeping them as two policies lets you attach them either to two separate AppRoles or both to one `admin` AppRole using child-namespace prefixes.)*

---

### Part 1: Policies From Passport's Perspective (Static)

> **Built-in freebie:** Every Vault token automatically gets Vault's built-in `default` policy, which already grants `GET auth/token/lookup-self` for Passport's connection check (`inc-01`). You do not need to write a rule for it.

#### 1A. `passport-identity-reader` (in `admin` namespace)
Used in `inc-03` ([VaultMembershipClient.cs](file:///d:/workshop/sandbox/hashicorp_vault/lab/src/VaultLab.Infrastructure/Vault/VaultMembershipClient.cs#L17-L89)) to resolve an Okta user to their Vault Entity UUID.

```hcl
# Resolve Okta OIDC mount accessor (exposes mount metadata only, never OIDC client secrets)
path "sys/auth" {
  capabilities = ["read"]
}

# Look up a user's Vault Entity by Okta alias + mount accessor
# ("update" is required because Vault's lookup endpoint uses HTTP POST, even though it is read-only)
path "identity/lookup/entity" {
  capabilities = ["update"]
}

# List and read Entities (includes embedded Okta aliases & metadata)
path "identity/entity/id" {
  capabilities = ["list"]
}
path "identity/entity/id/*" {
  capabilities = ["read"]
}

# Optional: browse Okta Entity Aliases directly
path "identity/entity-alias/id" {
  capabilities = ["list"]
}
path "identity/entity-alias/id/*" {
  capabilities = ["read"]
}
```

#### 1B. `passport-kv-mgmt` (in `admin/all-consumers` namespace)
Used in `inc-02`, `inc-03`, and `inc-04` ([VaultProvisioningClient.cs](file:///d:/workshop/sandbox/hashicorp_vault/lab/src/VaultLab.Infrastructure/Vault/VaultProvisioningClient.cs), [VaultRetirementClient.cs](file:///d:/workshop/sandbox/hashicorp_vault/lab/src/VaultLab.Infrastructure/Vault/VaultRetirementClient.cs)) to stamp policies, manage group membership, and retire paths.

```hcl
# Create, update, read, list, and delete team ACL policies
path "sys/policies/acl/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}
path "sys/policies/acl" {
  capabilities = ["list"]
}

# Create, read, update (membership), list, and delete internal Identity Groups
path "identity/group/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}
path "identity/group/name" {
  capabilities = ["list"]
}

# DELIBERATELY OMITTED (ADR-004):
# - NO "{mount}/data/*"     -> Passport gets 403 if anything tries to read or write secret values.
# - NO "auth/approle/*"     -> Passport can never mint or rotate its own secret_id.
```

> **Two quick hardening knobs your Vault team may ask about:**
> 1. **Tighter prefix guard (recommended for prod):** If your Vault team doesn't want Passport able to touch *all* policies/groups in `admin/all-consumers`, narrow the wildcards to your BA naming prefix:
>    - `path "sys/policies/acl/ba_*"` instead of `sys/policies/acl/*`
>    - `path "identity/group/name/BA_*"` instead of `identity/group/name/*`
>    *(Prevents Passport from ever modifying its own management policy or non-BA groups.)*
> 2. **Optional permanent secret wipe on retirement:** Only add `path "{mount}/metadata/BA_*/*" { capabilities = ["list", "delete"] }` if stakeholders decide in Sprint 5 that retiring a path must also destroy stored secret versions. It still grants zero access to read secret values (`data/*`).

---

### Part 2: Policies From the User's Perspective (Dynamic — 2 Per `BA_xxxx` Path)

Generated by Passport's pure Core rules ([KvPathProvisioningRules.cs](file:///d:/workshop/sandbox/hashicorp_vault/lab/src/VaultLab.Core/Vault/KvPathProvisioningRules.cs#L46-L62)) and attached to `BA_xxxx_Owner` / `BA_xxxx_Viewer` internal Identity Groups. *(Replace `{mount}` with `all-consumers` in lab or `kv-shared` at work, and `BA_xxxx` with the real BA ID.)*

#### 2A. `{ba_xxxx}_owner` (lowercase name enforced by Vault)
```hcl
# Full CRUD on secrets under BA_xxxx and ALL nested subpaths (e.g., BA_xxxx/db/prod)
path "{mount}/data/BA_xxxx/*" {
  capabilities = ["create", "read", "update", "patch", "delete", "list"]
}

# View version history, browse sub-folders, and permanently destroy metadata under BA_xxxx/*
path "{mount}/metadata/BA_xxxx/*" {
  capabilities = ["read", "list", "delete"]
}

# List keys/folders directly inside BA_xxxx itself (required by Vault UI when opening BA_xxxx)
path "{mount}/metadata/BA_xxxx" {
  capabilities = ["list"]
}

# Soft-delete and recover specific secret versions under BA_xxxx/*
path "{mount}/delete/BA_xxxx/*" {
  capabilities = ["update"]
}
path "{mount}/undelete/BA_xxxx/*" {
  capabilities = ["update"]
}
```

#### 2B. `{ba_xxxx}_viewer` (lowercase name enforced by Vault)
```hcl
# Read-only on secrets under BA_xxxx and ALL nested subpaths
path "{mount}/data/BA_xxxx/*" {
  capabilities = ["read", "list"]
}

# Browse sub-folders and read version metadata under BA_xxxx/*
path "{mount}/metadata/BA_xxxx/*" {
  capabilities = ["read", "list"]
}

# List keys/folders directly inside BA_xxxx itself
path "{mount}/metadata/BA_xxxx" {
  capabilities = ["list"]
}
```

---

### Why This Blocks Other Teams' `BA_yyyy` Paths Automatically

| Action a `BA_0001` User Tries | Result | Why |
| :--- | :---: | :--- |
| Open `BA_0001` (`LIST {mount}/metadata/BA_0001`) | **`200 OK`** | Explicitly allowed by `metadata/BA_0001` (`list`). |
| Read/write nested subpath `BA_0001/payments/stripe/key` | **`200 OK`** | `*` in Vault HCL matches arbitrary nested slashes (`data/BA_0001/*` and `metadata/BA_0001/*`). |
| List mount root (`LIST {mount}/metadata`) to see other BAs | **`403 Forbidden`** | Mount root `{mount}/metadata` is **omitted**, and Vault is deny-by-default. That is why Alice saw an empty mount screen until navigating directly to `BA00001` — she cannot enumerate `BA_0002` or `LABTEST`. |
| Guess another team's path (`GET {mount}/data/BA_0002/db`) | **`403 Forbidden`** | No rule matches `BA_0002`. |

*(Remember: give users the direct Vault UI deep-link from Passport — `https://<vault-host>/ui/vault/secrets/{mount}/kv/list/BA_xxxx/?namespace=admin/all-consumers` — so they land straight inside their folder instead of seeing the empty mount root.)*