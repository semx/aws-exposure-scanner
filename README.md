# aws-exposure-scanner

[![CI](https://github.com/semx/aws-exposure-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/semx/aws-exposure-scanner/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A small, **read-only** command-line scanner that surfaces the most common AWS
security exposures across an account and reports them as a human table, JSON, or
**SARIF 2.1.0** for the GitHub code-scanning / Security tab.

It checks the three services that produce the majority of real-world incidents:

| Service | Checks |
| --- | --- |
| **Security Groups** | Ingress open to `0.0.0.0/0` / `::/0`, escalated for admin/database ports (SSH, RDP, MySQL, Postgres, Redis, Mongo, …), wide port ranges, and "all ports" rules. |
| **S3** | Public ACL grants, missing/partial Block Public Access, wildcard-principal bucket policies, missing default encryption, disabled versioning. |
| **IAM** | Console users without MFA, access keys older than N days, admin-equivalent users, customer-managed policies granting `Action:* Resource:*`. |

The scanner only calls `Describe*`/`Get*`/`List*` APIs — it never mutates
anything.

## Install

```bash
pipx install git+https://github.com/semx/aws-exposure-scanner
# or, from a clone:
pip install -e ".[dev]"
```

## Usage

```bash
# Scan the default profile/region, human table:
aws-exposure-scanner scan

# A specific profile and multiple regions, only Security Groups:
aws-exposure-scanner scan --profile prod -r us-east-1 -r eu-west-1 --only security-groups

# Machine-readable output:
aws-exposure-scanner scan -o json  --out-file findings.json
aws-exposure-scanner scan -o sarif --out-file results.sarif

# Only report HIGH+ and fail CI on anything CRITICAL:
aws-exposure-scanner scan --min-severity HIGH --fail-on CRITICAL
```

`axs` is a shorter alias for the same command.

### Example output

```
                          AWS exposure findings
┏━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━┳━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━┓
┃ Severity ┃ Service ┃ Region    ┃ Resource    ┃ Rule              ┃ Finding       ┃
┡━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━╇━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━┩
│ CRITICAL │ ec2     │ us-east-1 │ sg-0a1b2c3d │ SG_OPEN_ALL_PORTS │ …all ports…   │
│ HIGH     │ iam     │ global    │ deploy-bot  │ IAM_ADMIN_USER    │ …admin access │
│ MEDIUM   │ s3      │ us-east-1 │ app-uploads │ S3_NO_PUBLIC_A…   │ …no PAB…      │
└──────────┴─────────┴───────────┴─────────────┴───────────────────┴───────────────┘

Summary: 1 CRITICAL, 1 HIGH, 1 MEDIUM
```

## GitHub Actions integration

Upload the SARIF so findings show up in the repo's **Security → Code scanning**
tab:

```yaml
- run: aws-exposure-scanner scan -o sarif --out-file results.sarif --fail-on NONE
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Completed; no finding at/above `--fail-on`. |
| `1` | Completed; at least one finding at/above `--fail-on` (default `HIGH`). |
| `2` | Usage or AWS error (bad flag, missing credentials, API error). |

## IAM permissions required

Read-only. The AWS managed policy `SecurityAudit` (or `ReadOnlyAccess`) is
sufficient. The specific calls are `ec2:DescribeSecurityGroups`, `s3:ListAllMyBuckets`,
`s3:GetBucket*`, `s3:GetPublicAccessBlock`, and `iam:List*`/`iam:Get*`.

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check src tests
mypy src
pytest        # tests run fully offline against moto — no real AWS account needed
```

## License

MIT
