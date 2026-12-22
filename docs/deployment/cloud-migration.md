# Cloud migration guide (cloud-ready profile)

**Nothing in this repository has been deployed to a cloud.** `tofu validate`, `plan` and `apply` were not executed (OpenTofu was not available). Applying the templates creates billable resources and needs your explicit action.

| Local component | Cloud mapping (AWS example) |
|---|---|
| uvicorn control plane on loopback | one EC2 t3.small in a private subnet, reached through SSM or an SSH tunnel |
| SQLite | RDS PostgreSQL or PostgreSQL on the instance (PostgreSQL not yet validated) |
| var/secrets, var/pki | AWS Secrets Manager / SSM Parameter Store; CA key in KMS-backed storage |
| sim IdP | Keycloak or a managed OIDC provider (Cognito), with `SF_OIDC_*` set |
| evidence store | S3 bucket with versioning and object lock (compliance mode) |

## Scoped IAM

Two roles:

- **Operator role:** `ec2:*` limited to resources tagged `Project=sentinelforge`; no IAM write.
- **Instance role:** read its own secrets; write to the evidence bucket prefix only.

## Steps

1. Copy `infrastructure/opentofu/aws/` and set `region` and `admin_cidr` (a /32; 0.0.0.0/0 is rejected by a validation rule).
2. Run `tofu init`, then `tofu validate`, then `tofu plan -out plan.bin`, and review the plan.
3. Run `tofu apply plan.bin`.
4. Use the cloud-init in `infrastructure/cloud-init/controlplane.yaml` as user data. It binds to 127.0.0.1.
5. Check health through the tunnel: `curl 127.0.0.1:8080/health`.
6. Tear down with `tofu destroy`, then confirm no resources tagged `Project=sentinelforge` remain.

## Cost warning

An instance, storage and data transfer are billable. Set an AWS Budget alert before applying.

## Remaining before LIVE_CLOUD claims are possible

- Validate the templates.
- Validate PostgreSQL.
- Implement S3 evidence storage.
- Configure OIDC.
- Run `make evidence` against the hosted instance and record the run as LIVE_CLOUD.
