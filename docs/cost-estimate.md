# C4 cost estimate: ap-south-1 (Mumbai)

**Status: estimate for approval. Nothing has been created.**
Prices come from the official AWS Price List API (`pricing.us-east-1.amazonaws.com`, on-demand,
ap-south-1) and were fetched on 2026-11-29. Figures are in USD before tax unless stated.

## What `terraform/envs/aws` (plus `envs/aws-bootstrap`) would create, and what it costs

| Resource | Price (AWS Price List) | Per month (730 h) |
|---|---|---|
| EC2 `t4g.small` (2 vCPU ARM, 2 GB), Linux, on-demand | $0.0112 / hour | **$8.18** |
| Public IPv4 address (in use) | $0.005 / hour | **$3.65** |
| EBS gp3 root volume, 20 GB | $0.0912 / GB-month | **$1.82** |
| KMS customer-managed key (1) | $1.00 / key-month; requests free to 20,000/month | **$1.00** |
| S3: photos, logs and Terraform state (well under 1 GB) | $0.025 / GB-month; requests $0.005 / 1,000 PUT | ~$0.10 |
| VPC flow logs into CloudWatch Logs (estimated 0.2 GB) | $0.67 / GB ingested (vended), $0.03 / GB-month stored | ~$0.14 |
| CloudTrail: first copy of management events | free | $0 |
| SSM Parameter Store (standard) and Session Manager | free | $0 |
| AWS Budgets (no actions) | free | $0 |
| IAM, OIDC provider, VPC, subnet, IGW, security groups, account Block Public Access | free | $0 |
| Data transfer out (demo traffic, under the 100 GB/month always-free allowance) | $0.1093 / GB beyond free | $0 |
| **Total** | | **≈ $14.89 / month ≈ $0.49 / day** |

**Optional, during the audit window only:**

| Resource | Notes | Estimate |
|---|---|---|
| AWS Config, S3 resource types only, ~5 managed rules | $0.003 per configuration item, $0.001 per rule evaluation | ~$0.90 for 2 weeks |
| GuardDuty | 30-day free trial per account and region; afterwards $4.40 per million CloudTrail events | $0 within the trial |
| Prowler | open source, runs from the developer's machine; only makes read API calls | $0 |

Not used, by design: NAT gateway, load balancer, RDS, Secrets Manager, Route 53 and ACM.
TLS comes from Caddy with Let's Encrypt on a free DNS name.

## Totals for the planned run

The plan is to deploy, audit with Prowler and AWS Config, write the report, then
`terraform destroy`. AWS bills in USD and adds tax by billing country. FX was about
1.40–1.54 AUD per USD across late 2026; take a live rate before deciding.

| Window | USD before tax | With 10 % GST (AU) | With 18 % GST (IN) | AUD range (with tax) |
|---|---|---|---|---|
| 14 days (recommended) | $6.86 | $7.54 | $8.09 | **≈ AUD 10.6 – 12.5** |
| 21 days | $10.29 | $11.31 | $12.14 | ≈ AUD 15.8 – 18.7 |
| 30 days | $14.69 | $16.16 | $17.34 | ≈ AUD 22.6 – 26.7 |

Add ~$1 if AWS Config runs during the window. **The cap is AUD 30 for the whole project.** A
14-day window uses less than half of it. A full month is near the cap, which is why the plan
ends with `destroy`.

## Recurring charges to watch

1. **The public IPv4 address**: $3.65/month. It is charged whether or not traffic arrives,
   and also while unattached if it is an Elastic IP. Stopping the instance releases an
   auto-assigned address, so no IPv4 charge applies while stopped.
2. **EBS** keeps billing while the instance is stopped ($1.82/month). Only `destroy` ends it.
3. **The KMS key** bills for the whole month in which it exists. After `destroy` it is
   scheduled for deletion (7-day window) and billed until deleted.
4. **CloudWatch Logs storage** for flow logs (400-day retention) is tiny, but it persists
   until `destroy`.

## Cheaper alternatives (and why they are not the default)

| Option | Saves | Trade-off |
|---|---|---|
| `t4g.micro` (1 GB RAM) | $4.09/month | PostGIS + API + Caddy is tight in 1 GB, and GeoServer is impossible. Possible with swap, for a short demo. |
| Stop the instance outside demo sessions | ~$0.39/day while stopped | The public IP changes on each start, so DNS must be updated. |
| AWS-managed keys instead of the CMK | $1.00/month | Loses key rotation, key policy control and the encryption-boundary demonstration. |
| No VPC flow logs | ~$0.14/month | Loses network evidence for the audit. |
| Free Tier credits (accounts created on or after 2025-07-15) | up to the whole bill | New accounts get $100 in credits plus up to $100 more for completing activities. Free-plan accounts expire after 6 months or when the credits run out. Check eligibility in the Billing console. |

## Guard rails during the run

- The `audit` module budget alerts at 50 %, 100 % and the forecast. **Set `budget_limit_usd = 15`**,
  which gives alerts at $7.50 and $15, inside AUD 30 at the worst FX rate and tax.
- Region `ap-south-1` only, `allowed_account_ids` pinned, no NAT or load balancer.
- One run, a fixed window, then `terraform destroy` for the stack. The bootstrap (free) can
  stay or be destroyed too.
- Verify on the bill: Cost Explorer daily view, plus `aws ce get-cost-and-usage` grouped by service.

## Still to build before deploying (free; C4a)

The infrastructure is ready. The **application deployment** onto the instance is not:

- cloud-init: install Docker and pull the app image (public image on GHCR, built by the
  geovault CI);
- secrets read from SSM at boot, with no `.env` committed;
- Caddy for HTTPS on a free DNS name;
- importing the open-data snapshot (29,402 places).

Photos stay on the encrypted EBS volume for this window; an S3 photo backend is an app change
for later. GeoServer is not deployed (memory).
