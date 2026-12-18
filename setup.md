# Setting up Google Cloud for Lid

One Google Cloud credential in Lid is a **service account's JSON key**. It serves two different
uses. Set up the roles for the use you want:

- **Models**: Lid calls Vertex AI with the credential (a Vertex connection in Lid).
- **Sandbox**: the agent's sandbox uses Google Cloud (`gcloud`, the client libraries, Terraform's
  google provider, and optionally the gcloud MCP server) through the `gcloud` integration.

The key stays in Lid. Lid exchanges it for a short-lived access token and applies that to requests
to Google (`*.googleapis.com`, `*.gke.goog`). The sandbox holds only a placeholder key file. Give
each use its own service account when you can.

## What Lid asks for

| Where | Name | What to enter |
|---|---|---|
| Credential slot | Google Cloud service account key | The whole contents of the account's JSON key file, in Lid's credential form (never in the chat) |
| Integration | Project | The default project id (for example `my-project-123`). Optional: when empty, the key's own `project_id` |
| Integration | Region | The default region, for example `us-central1`. Optional |
| Attachment | `mcp` (default off) | On adds Google's remote Cloud CLI MCP server (`cloudcli.googleapis.com`). It runs `gcloud` and `bq` commands inside Google Cloud as this account, where Lid cannot see them |
| Vertex connection | project and location | The project id, and a regional location such as `us-east5` or `europe-west1` |

Lid accepts only a JSON key whose `type` is `service_account`, with an RSA private key of 2048 to
4096 bits in PKCS#8 form. Connecting does the first token exchange, so a wrong or disabled key is
refused at once, and Lid shows the account's email.

## Create the service account and key

1. In the Google Cloud console open **IAM & Admin**, **Service accounts**, **Create service
   account** (<https://console.cloud.google.com/iam-admin/serviceaccounts/create>). Select the
   project, enter a name (the ID cannot be changed later), and click **Create and continue**.
2. Optionally choose the IAM roles (see below) on the project in the next step, then
   **Continue**, **Done**; you can also grant them later. Skip the optional user and admin role fields.
3. Open the service account, the **Keys** tab, **Add key**, **Create new key**, key type
   **JSON**, **Create**. The file downloads once. Paste its contents into Lid's credential form,
   then delete the file.

You need the role **Create Service Accounts** to create the account, **Project IAM Admin** to
grant it roles, and **Service Account Key Admin** (`roles/iam.serviceAccountKeyAdmin`) to create
the key.

Sources: [Create service accounts](https://docs.cloud.google.com/iam/docs/service-accounts-create),
[Create and delete service account keys](https://docs.cloud.google.com/iam/docs/keys-create-delete).

## If key creation is blocked by an organization policy

Creating the key fails with `FAILED_PRECONDITION: Key creation is not allowed on this service
account.` The constraint `iam.disableServiceAccountKeyCreation` (or the managed
`iam.managed.disableServiceAccountKeyCreation`) is enforced; organizations created since 3 May
2024 enforce it by default. An organization policy administrator (`roles/orgpolicy.policyAdmin`)
can allow it for one project:

1. **IAM & Admin**, **Organization policies**, pick the **project**, click the constraint, **Manage
   policy**.
2. For example: under **Applies to** choose **Override parent's policy**, **Add a rule**, set
   **Enforcement** to **Off**, then **Set policy**. The console steps may differ for the managed
   constraint.

Lid cannot use another sign-in method: it takes a key. If the policy can't be relaxed, ask the
administrator for an exemption (a tag-based exception on the project), or use a different way to
reach models.

Source: [Restricting service account usage](https://docs.cloud.google.com/resource-manager/docs/organization-policy/restricting-service-accounts).

## Roles for models (Vertex AI)

1. Turn on the Vertex AI API in the project (`aiplatform.googleapis.com`, **APIs & Services**).
2. Grant the service account `roles/aiplatform.user` on the project. Google now names it **Agent Platform User**; it was **Vertex AI User**. It is broad (it can also create and delete resources); this guide knows no narrower predefined role for calling models.
3. For **Gemini** models this guide knows of nothing more. **Claude** models on Vertex must be enabled once in the
   project: open **Model Garden**, the model's card, click **Enable**, and follow the prompts. That
   needs a person with a procurement role, which depends on the offer: for a Standard Offer on the
   billing account, `roles/consumerprocurement.orderAdmin` (least privilege) or Billing Admin; for a
   project-level entitlement, `roles/consumerprocurement.entitlementManager` on the project.
   The service account does not need it. Some advanced models also ask you to accept an
   addendum once per project, which needs `aiplatform.consents.update` (`roles/aiplatform.admin`).
4. In Lid's Vertex connection use a **regional** location of the continent you need (for example
   `us-east5`, `europe-west1`). The multi-region locations `us` and `eu` are not supported. Use a
   location where the model is available.

Sources: [Enable partner models](https://docs.cloud.google.com/gemini/platform/models/partner-models/enable-partner-models),
[Use Claude models](https://docs.cloud.google.com/vertex-ai/generative-ai/docs/partner-models/claude/use-claude),
[Vertex AI access control](https://docs.cloud.google.com/vertex-ai/docs/general/access-control).

## Roles for the sandbox (the `gcloud` integration)

Give the service account only what the agent's tasks need; it can do whatever its IAM roles allow.
Start from nothing and add, for example:

- Look around: a narrow predefined viewer role for the services in use. The basic **Viewer** role (`roles/viewer`) is broad, and Google advises against basic roles in production.
- Cloud Storage: **Storage Object User** (`roles/storage.objectUser`) on the one bucket.
- Cloud Run: **Cloud Run Developer** (`roles/run.developer`), and **Service Account User** on the
  service's runtime account.
- GKE: **Kubernetes Engine Developer** (`roles/container.developer`).
- Artifact Registry: **Artifact Registry Writer** (`roles/artifactregistry.writer`).
- Enabling an API needs a Service Usage role; prefer enabling APIs yourself.

**Before turning `mcp` on:** enable the Cloud CLI Execution API (`cloudcli.googleapis.com`) in the project and grant the service account `roles/mcp.toolUser` (Google's MCP Tool User role). IAM is the limit: whatever the roles allow, the agent can do there. Do not grant roles that mint credentials or act as other accounts (for example Service Account Token Creator, Key Admin, Admin or User, Security Admin, Owner, Editor). The `project` setting should be set: the test run makes one read-only call (`gcloud projects describe`) on it. Without `project` the test still passes, but makes no signed call, so it proves nothing about access. Commands need `--billing-project=PROJECT` (or `--project=PROJECT`), with `=` before the value. Through the MCP server Lid refuses more commands than in a sandbox: anything naming `iam service-accounts` or `iam workload-identity`, `gcloud auth` or `application-default`, the `print-access-token` and `print-identity-token` commands, `generate-access-token`, `generate-id-token`, `sign-url`, `sign-jwt`, `sign-blob`, `--impersonate-service-account`, and creating service account or HMAC keys. They work only in a sandbox (for example `gcloud auth print-identity-token`), so don't suggest them through the MCP server.

For GKE, `gcloud container clusters get-credentials NAME --location LOC --dns-endpoint` works. A
private Cloud Run service takes an ID token: `gcloud auth print-identity-token --audiences=URL`.

**Refused by design, even with the roles:** signed URLs made with the key itself (`gcloud storage
sign-url`), impersonating another service account (`--impersonate-service-account`,
`generateAccessToken`, `signJwt`, `signBlob`), and creating service account keys. To act as another
account, connect that account's own key as another credential.

The key file and application default credentials in the sandbox are placeholders; do not look for
the real key. Login shells also get `GOOGLE_APPLICATION_CREDENTIALS` and, with a project set,
`CLOUDSDK_CORE_PROJECT`.

## Failures

| What you see | Cause and fix |
|---|---|
| Lid refuses the key before Google sees it | It must be the JSON key file of a service account: `type` `service_account`, an unencrypted PKCS#8 RSA `private_key`, a `client_email` ending `.iam.gserviceaccount.com`, and a 40-character `private_key_id`. A `.p12` key, a user's `authorized_user` file or an `external_account` file is refused. |
| `Google rejected this key (invalid_grant). If the key was created in the last minute, wait and try again; otherwise check it hasn't been deleted or disabled.` | Wait a minute and retry. Otherwise the key, or the service account, was deleted or disabled: create a new key. |
| Credential needs a new key | Google refuses the key (deleted, disabled, or the account removed). There is no sign-in again: create a new key and connect it as a new credential. |
| `FAILED_PRECONDITION: Key creation is not allowed on this service account.` | An organization policy blocks keys. See the section above. |
| `403 ... Permission denied` or `PERMISSION_DENIED` on a call | The service account lacks the role, or the API is not enabled in the project (the error names it). Grant the role or enable the API. |
| Vertex: a 403, or Claude is reported as not enabled or not found | `roles/aiplatform.user` (Agent Platform User) is missing, the Vertex AI API is off, or the Claude model is not enabled in Model Garden for the project. Also check the location. |
| Vertex: a 404 for a location | The model isn't offered in that location, or the location is `us` or `eu`. Use a regional location. |
| `gcloud` asks to log in, or the wrong project | `project` is empty or wrong in the integration. Set it, or `gcloud config set project ID`. |
| The MCP server answers that the quota project could not be identified | The command lacks `--billing-project=PROJECT` (or `--project=PROJECT`), with `=` between flag and value. |
| The MCP server is refused, or its test fails | The Cloud CLI Execution API is off, or the service account lacks `roles/mcp.toolUser`. |
| The MCP test passes but made no signed call | `project` is empty. Set it, so the test checks access. |
| A call is refused by Lid | One of the refused operations above. Use a key for the account that should do it. |

MCP sources: [Cloud CLI MCP server](https://docs.cloud.google.com/sdk/reference/mcp), [MCP access control](https://docs.cloud.google.com/mcp/access-control).
Error wording is Google's and may differ; rows without a quotation describe a symptom.
