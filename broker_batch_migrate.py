#!/usr/bin/env python3

from __future__ import annotations

import argparse
import csv
import os
import sys
import time
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Tuple

import requests


DEFAULT_API_HOST = "https://api.snyk.io"
DEFAULT_API_VERSION = "2024-10-15"


class SnykApiError(RuntimeError):
    pass


def _require_env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise SnykApiError(f"Missing required environment variable: {name}")
    return value


def _auth_headers() -> Dict[str, str]:
    token = _require_env("SNYK_TOKEN")
    return {"Authorization": f"token {token}"}


def _rest_headers() -> Dict[str, str]:
    # Matches snyk-broker-config commonHeaders for REST endpoints.
    return {"Content-Type": "application/vnd.api+json"}


@dataclass(frozen=True)
class ApiConfig:
    api_host: str
    api_version: str


def _rest_url(cfg: ApiConfig, api_path: str) -> str:
    api_host = cfg.api_host.rstrip("/")
    api_path = api_path.lstrip("/")
    return f"{api_host}/{api_path}?version={cfg.api_version}"


def _request_json(
    session: requests.Session,
    method: str,
    url: str,
    *,
    headers: Dict[str, str],
    json_body: Optional[Dict[str, Any]] = None,
    timeout_s: int = 60,
) -> Dict[str, Any]:
    resp = session.request(method, url, headers=headers, json=json_body, timeout=timeout_s)
    content_type = (resp.headers.get("content-type") or "").lower()

    try:
        data = resp.json() if "json" in content_type or resp.text.strip().startswith("{") else {}
    except Exception:
        data = {}

    if resp.status_code >= 300:
        detail = None
        if isinstance(data, dict):
            if "errors" in data and isinstance(data["errors"], list) and data["errors"]:
                detail = data["errors"][0].get("detail") or data["errors"][0].get("title")
            detail = detail or data.get("message")
        raise SnykApiError(f"HTTP {resp.status_code} calling {url}{': ' + detail if detail else ''}")

    if not isinstance(data, dict):
        raise SnykApiError(f"Unexpected non-object JSON from {url}")
    return data


def get_bulk_migration_orgs(
    session: requests.Session,
    cfg: ApiConfig,
    *,
    tenant_id: str,
    install_id: str,
    deployment_id: str,
    connection_id: str,
) -> List[Dict[str, Any]]:
    # Mirrors src/api/connections.ts getBulkMigrationOrgs()
    api_path = (
        f"rest/tenants/{tenant_id}/brokers/installs/{install_id}/deployments/"
        f"{deployment_id}/connections/{connection_id}/bulk_migration"
    )
    url = _rest_url(cfg, api_path)
    headers = {**_rest_headers(), **_auth_headers()}
    payload = _request_json(session, "GET", url, headers=headers)
    data = payload.get("data", [])
    if not isinstance(data, list):
        raise SnykApiError("Unexpected response shape: 'data' is not a list")
    return [x for x in data if isinstance(x, dict)]


def get_org(
    session: requests.Session,
    cfg: ApiConfig,
    *,
    org_id: str,
) -> Dict[str, Any]:
    # Docs: https://docs.snyk.io/snyk-api/reference/orgs#get-orgs-org_id
    api_path = f"rest/orgs/{org_id}"
    url = _rest_url(cfg, api_path)
    headers = {**_rest_headers(), **_auth_headers()}
    return _request_json(session, "GET", url, headers=headers)


def _extract_org_details_from_get_org(payload: Dict[str, Any]) -> Tuple[str, str]:
    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    attrs = data.get("attributes") if isinstance(data.get("attributes"), dict) else {}
    org_name = str(attrs.get("name") or "").strip()
    org_slug = str(attrs.get("slug") or "").strip()
    return org_name, org_slug


def create_integration_for_connection(
    session: requests.Session,
    cfg: ApiConfig,
    *,
    tenant_id: str,
    connection_id: str,
    org_id: str,
    connection_type: str,
    integration_id: Optional[str] = None,
) -> Dict[str, Any]:
    # Mirrors src/api/integrations.ts createIntegrationForConnection()
    api_path = f"rest/tenants/{tenant_id}/brokers/connections/{connection_id}/orgs/{org_id}/integration"
    url = _rest_url(cfg, api_path)
    headers = {**_rest_headers(), **_auth_headers()}
    body: Dict[str, Any] = {"data": {"type": connection_type}}
    if integration_id:
        body["data"]["integration_id"] = integration_id
    return _request_json(session, "POST", url, headers=headers, json_body=body)


def get_integrations_for_connection(
    session: requests.Session,
    cfg: ApiConfig,
    *,
    tenant_id: str,
    connection_id: str,
) -> List[Dict[str, Any]]:
    # Mirrors src/api/integrations.ts getIntegrationsForConnection()
    api_path = f"rest/tenants/{tenant_id}/brokers/connections/{connection_id}/integrations"
    url = _rest_url(cfg, api_path)
    headers = {**_rest_headers(), **_auth_headers()}
    payload = _request_json(session, "GET", url, headers=headers)
    data = payload.get("data", [])
    if not isinstance(data, list):
        raise SnykApiError("Unexpected response shape: 'data' is not a list")
    return [x for x in data if isinstance(x, dict)]


def delete_integration_for_connection(
    session: requests.Session,
    cfg: ApiConfig,
    *,
    tenant_id: str,
    connection_id: str,
    org_id: str,
    integration_id: str,
    timeout_s: int = 60,
) -> None:
    # Mirrors src/api/integrations.ts deleteIntegrationsForConnection()
    api_path = f"rest/tenants/{tenant_id}/brokers/connections/{connection_id}/orgs/{org_id}/integrations/{integration_id}"
    url = _rest_url(cfg, api_path)
    headers = {**_rest_headers(), **_auth_headers()}
    resp = session.request("DELETE", url, headers=headers, timeout=timeout_s)
    if resp.status_code >= 300:
        raise SnykApiError(f"HTTP {resp.status_code} calling {url}")


def _v1_headers() -> Dict[str, str]:
    # Snyk v1 APIs are JSON (not JSON:API).
    return {"Content-Type": "application/json; charset=utf-8"}


def clone_integration_template_to_org(
    session: requests.Session,
    cfg: ApiConfig,
    *,
    template_org_id: str,
    template_integration_id: str,
    destination_org_public_id: str,
    timeout_s: int = 60,
) -> Dict[str, Any]:
    # Docs: https://docs.snyk.io/snyk-api/reference/integrations-v1#post-org-orgid-integrations-integrationid-clone
    api_host = cfg.api_host.rstrip("/")
    url = f"{api_host}/v1/org/{template_org_id}/integrations/{template_integration_id}/clone"
    headers = {**_v1_headers(), **_auth_headers()}
    body = {"destinationOrgPublicId": destination_org_public_id}
    return _request_json(session, "POST", url, headers=headers, json_body=body, timeout_s=timeout_s)


def _extract_org_row(org_resource: Dict[str, Any]) -> Tuple[str, str, str]:
    org_id = str(org_resource.get("id") or "").strip()
    attrs = org_resource.get("attributes") if isinstance(org_resource.get("attributes"), dict) else {}
    org_name = str((attrs or {}).get("name") or "").strip()
    org_slug = str((attrs or {}).get("slug") or "").strip()
    return org_id, org_name, org_slug


def write_orgs_csv(orgs: Iterable[Tuple[str, str, str]], out_path: str) -> int:
    rows: List[Tuple[str, str, str]] = []
    for o in orgs:
        org_id, org_name, org_slug = o
        if org_id:
            rows.append((org_id, org_name, org_slug))

    with open(out_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["org_id", "org_name", "org_slug"])
        w.writeheader()
        for org_id, org_name, org_slug in rows:
            w.writerow({"org_id": org_id, "org_name": org_name, "org_slug": org_slug})
    return len(rows)


def read_org_ids_csv(path: str) -> List[str]:
    with open(path, "r", newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames:
            raise SnykApiError(f"CSV has no header row: {path}")
        if "org_id" not in reader.fieldnames:
            raise SnykApiError(f"CSV must contain an 'org_id' column: {path}")
        org_ids: List[str] = []
        for row in reader:
            org_id = (row.get("org_id") or "").strip()
            if org_id:
                org_ids.append(org_id)
    # De-dupe preserving order
    seen = set()
    out: List[str] = []
    for x in org_ids:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def cmd_export_orgs(args: argparse.Namespace) -> int:
    cfg = ApiConfig(api_host=args.api_host, api_version=args.api_version)
    with requests.Session() as s:
        orgs = get_bulk_migration_orgs(
            s,
            cfg,
            tenant_id=args.tenant_id,
            install_id=args.install_id,
            deployment_id=args.deployment_id,
            connection_id=args.connection_id,
        )

        rows: List[Tuple[str, str, str]] = []
        cache: Dict[str, Tuple[str, str]] = {}
        for o in orgs:
            org_id, _, _ = _extract_org_row(o)
            if not org_id:
                continue
            if org_id not in cache:
                payload = get_org(s, cfg, org_id=org_id)
                cache[org_id] = _extract_org_details_from_get_org(payload)
            org_name, org_slug = cache[org_id]
            rows.append((org_id, org_name, org_slug))

    count = write_orgs_csv(rows, args.out_csv)
    print(f"Wrote {count} org IDs to {args.out_csv}")
    return 0


def cmd_migrate_orgs(args: argparse.Namespace) -> int:
    cfg = ApiConfig(api_host=args.api_host, api_version=args.api_version)
    org_ids = read_org_ids_csv(args.in_csv)

    if not org_ids:
        print("No org IDs found in CSV; nothing to do.")
        return 0

    results: List[Dict[str, str]] = []
    failures = 0

    with requests.Session() as s:
        for idx, org_id in enumerate(org_ids, start=1):
            if args.dry_run:
                print(f"[{idx}/{len(org_ids)}] DRY RUN would migrate org {org_id}")
                results.append({"org_id": org_id, "status": "dry_run", "error": ""})
                continue

            try:
                create_integration_for_connection(
                    s,
                    cfg,
                    tenant_id=args.tenant_id,
                    connection_id=args.connection_id,
                    org_id=org_id,
                    connection_type=args.connection_type,
                    integration_id=args.integration_id,
                )
                print(f"[{idx}/{len(org_ids)}] migrated org {org_id}")
                results.append({"org_id": org_id, "status": "ok", "error": ""})
            except Exception as e:
                failures += 1
                print(f"[{idx}/{len(org_ids)}] FAILED org {org_id}: {e}", file=sys.stderr)
                results.append({"org_id": org_id, "status": "failed", "error": str(e)})

            if args.sleep_ms > 0 and idx != len(org_ids):
                time.sleep(args.sleep_ms / 1000.0)

    if args.out_csv:
        with open(args.out_csv, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=["org_id", "status", "error"])
            w.writeheader()
            for row in results:
                w.writerow(row)
        print(f"Wrote results CSV to {args.out_csv}")

    return 1 if failures else 0


def cmd_rollback(args: argparse.Namespace) -> int:
    cfg = ApiConfig(api_host=args.api_host, api_version=args.api_version)
    org_ids = read_org_ids_csv(args.in_csv)

    if not org_ids:
        print("No org IDs found in CSV; nothing to do.")
        return 0

    results: List[Dict[str, str]] = []
    failures = 0

    with requests.Session() as s:
        integrations = get_integrations_for_connection(
            s,
            cfg,
            tenant_id=args.tenant_id,
            connection_id=args.connection_id,
        )

        # Shape from CLI: { id, org_id, integration_type, ... }
        org_to_integration_ids: Dict[str, List[str]] = {}
        for item in integrations:
            org_id = str(item.get("org_id") or "").strip()
            integration_id = str(item.get("id") or "").strip()
            if org_id and integration_id:
                org_to_integration_ids.setdefault(org_id, []).append(integration_id)

        for idx, org_id in enumerate(org_ids, start=1):
            integration_ids = org_to_integration_ids.get(org_id, [])
            if not integration_ids:
                msg = "no_universal_integration_found_for_org"
                print(f"[{idx}/{len(org_ids)}] {msg}: {org_id}")
                results.append({"org_id": org_id, "status": msg, "error": ""})
                continue

            if args.dry_run:
                print(
                    f"[{idx}/{len(org_ids)}] DRY RUN would disconnect {len(integration_ids)} integration(s) "
                    f"and clone template integration into org {org_id}"
                )
                results.append({"org_id": org_id, "status": "dry_run", "error": ""})
                continue

            try:
                for integration_id in integration_ids:
                    delete_integration_for_connection(
                        s,
                        cfg,
                        tenant_id=args.tenant_id,
                        connection_id=args.connection_id,
                        org_id=org_id,
                        integration_id=integration_id,
                    )
                clone_integration_template_to_org(
                    s,
                    cfg,
                    template_org_id=args.template_org_id,
                    template_integration_id=args.template_integration_id,
                    destination_org_public_id=org_id,
                )
                print(f"[{idx}/{len(org_ids)}] rolled back org {org_id}")
                results.append({"org_id": org_id, "status": "ok", "error": ""})
            except Exception as e:
                failures += 1
                print(f"[{idx}/{len(org_ids)}] FAILED org {org_id}: {e}", file=sys.stderr)
                results.append({"org_id": org_id, "status": "failed", "error": str(e)})

            if args.sleep_ms > 0 and idx != len(org_ids):
                time.sleep(args.sleep_ms / 1000.0)

    if args.out_csv:
        with open(args.out_csv, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=["org_id", "status", "error"])
            w.writeheader()
            for row in results:
                w.writerow(row)
        print(f"Wrote results CSV to {args.out_csv}")

    return 1 if failures else 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="broker_rollback.py",
        description=(
            "Helper for Universal Broker bulk-migration listing and per-org connection migration, "
            "matching the APIs used by snyk-broker-config."
        ),
    )
    p.add_argument("--api-host", default=os.environ.get("SNYK_API", DEFAULT_API_HOST))
    p.add_argument("--api-version", default=os.environ.get("SNYK_API_VERSION", DEFAULT_API_VERSION))

    sub = p.add_subparsers(dest="command", required=True)

    exp = sub.add_parser("export-orgs", help="Export eligible org IDs to a CSV file.")
    exp.add_argument("--tenant-id", required=True)
    exp.add_argument("--install-id", required=True)
    exp.add_argument("--deployment-id", required=True)
    exp.add_argument("--connection-id", required=True)
    exp.add_argument("--out-csv", required=True)
    exp.set_defaults(func=cmd_export_orgs)

    mig = sub.add_parser("migrate-from-csv", help="Migrate orgs listed in a CSV via the connection migrate API.")
    mig.add_argument("--tenant-id", required=True)
    mig.add_argument("--connection-id", required=True)
    mig.add_argument(
        "--connection-type",
        required=True,
        help="Broker connection type (matches snyk-broker-config selectedConnection.type).",
    )
    mig.add_argument("--in-csv", required=True)
    mig.add_argument(
        "--integration-id",
        required=False,
        default=None,
        help="Optional integration_id to include in the migrate request body.",
    )
    mig.add_argument("--out-csv", required=False, default=None, help="Optional results CSV path.")
    mig.add_argument("--dry-run", action="store_true")
    mig.add_argument("--sleep-ms", type=int, default=0, help="Optional delay between API calls.")
    mig.set_defaults(func=cmd_migrate_orgs)

    rb = sub.add_parser(
        "rollback",
        help=(
            "Rollback orgs from Universal Broker by disconnecting their universal integration(s) "
            "and cloning a classic broker integration template into each org."
        ),
    )
    rb.add_argument("--tenant-id", required=True)
    rb.add_argument("--connection-id", required=True)
    rb.add_argument("--in-csv", required=True, help="CSV containing org IDs in column 'org_id'.")
    rb.add_argument(
        "--template-org-id",
        required=True,
        help="Classic broker template org ID (source org for the v1 clone API).",
    )
    rb.add_argument(
        "--template-integration-id",
        required=True,
        help="Classic broker template integration ID (source integration for the v1 clone API).",
    )
    rb.add_argument("--out-csv", required=False, default=None, help="Optional results CSV path.")
    rb.add_argument("--dry-run", action="store_true")
    rb.add_argument("--sleep-ms", type=int, default=0, help="Optional delay between orgs.")
    rb.set_defaults(func=cmd_rollback)

    return p


def main(argv: List[str]) -> int:
    try:
        parser = build_parser()
        args = parser.parse_args(argv)
        return int(args.func(args))
    except SnykApiError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

