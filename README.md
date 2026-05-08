# broker-rollback-script

Python helper that mirrors the **same Snyk API endpoints** used by the `snyk-broker-config` CLI:

- `workflows bulk-migration list` → `GET rest/tenants/{tenantId}/brokers/installs/{installId}/deployments/{deploymentId}/connections/{connectionId}/bulk_migration?version=...`
- `workflows connections migrate` → `POST rest/tenants/{tenantId}/brokers/connections/{connectionId}/orgs/{orgId}/integration?version=...`

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export SNYK_TOKEN="..."  # required
```

Optional environment variables:

- `SNYK_API` (default: `https://api.snyk.io`)
- `SNYK_API_VERSION` (default: `2024-10-15`)

## 1) Export org IDs to CSV (same data as bulk-migration list)

```bash
python broker_rollback.py export-orgs \
  --tenant-id "$TENANT_ID" \
  --install-id "$INSTALL_ID" \
  --deployment-id "$DEPLOYMENT_ID" \
  --connection-id "$CONNECTION_ID" \
  --out-csv orgs.csv
```

Output CSV columns: `org_id`, `org_name`.
Output CSV columns: `org_id`, `org_name`, `org_slug`.

## 2) Migrate orgs from CSV (same endpoint as workflows connections migrate)

```bash
python broker_rollback.py migrate-from-csv \
  --tenant-id "$TENANT_ID" \
  --connection-id "$CONNECTION_ID" \
  --connection-type "$CONNECTION_TYPE" \
  --in-csv orgs.csv \
  --out-csv results.csv
```

Dry run:

```bash
python broker_rollback.py migrate-from-csv \
  --tenant-id "$TENANT_ID" \
  --connection-id "$CONNECTION_ID" \
  --connection-type "$CONNECTION_TYPE" \
  --in-csv orgs.csv \
  --dry-run
```

## 3) Rollback orgs (disconnect Universal Broker + clone classic broker template)

This does:

- Disconnect Universal Broker integration(s) for each org using the same REST `DELETE` call as `workflows connections disconnect`
- Clone a **classic broker** integration template into each org using the Snyk v1 clone API documented at [Integrations (v1)](https://docs.snyk.io/snyk-api/reference/integrations-v1#post-org-orgid-integrations-integrationid-clone)

```bash
python broker_rollback.py rollback \
  --tenant-id "$TENANT_ID" \
  --connection-id "$CONNECTION_ID" \
  --in-csv orgs.csv \
  --template-org-id "$CLASSIC_TEMPLATE_ORG_ID" \
  --template-integration-id "$CLASSIC_TEMPLATE_INTEGRATION_ID" \
  --out-csv rollback-results.csv
```

