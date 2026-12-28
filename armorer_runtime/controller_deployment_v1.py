"""Attempt-scoped deployment lease. A provider ambiguity never authorizes publication or adoption."""
from __future__ import annotations

from contextlib import contextmanager
import re

from .common import Failure, require

ENVIRONMENT = "release-publish"
PAYLOAD_KEYS = ("armorer_run_id", "armorer_run_attempt", "armorer_source_commit")


def _route(endpoint):
    """Admit only the two fixed controller deployment write routes; no arbitrary origin or path."""
    return type(endpoint) is str and re.fullmatch(
        r"repos/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}"
        r"/deployments(?:/[1-9][0-9]*/statuses)?", endpoint) is not None


def _id(value):
    """Accept positive numeric provider IDs without booleans, floats or string coercion."""
    return type(value) is int and 0 < value <= 2**63 - 1


def deployment_payload(run_id, run_attempt, source_commit):
    """Bind the exact attempt identity; the workflow's own run context supplies these, never a record."""
    require(_id(run_id) and _id(run_attempt), "invalid controller run identity")
    require(type(source_commit) is str and re.fullmatch(r"[0-9a-f]{40}", source_commit) is not None,
            "invalid controller source commit")
    return {"armorer_run_id": run_id, "armorer_run_attempt": run_attempt,
            "armorer_source_commit": source_commit}


def binds_attempt(payload, run_id, run_attempt, source_commit):
    """Mirror the native adapter's exact binding; a foreign run, attempt or commit never matches."""
    return (_id(run_id) and _id(run_attempt) and type(source_commit) is str
            and re.fullmatch(r"[0-9a-f]{40}", source_commit) is not None
            and type(payload) is dict and set(payload) == set(PAYLOAD_KEYS)
            and _id(payload["armorer_run_id"]) and payload["armorer_run_id"] == run_id
            and _id(payload["armorer_run_attempt"]) and payload["armorer_run_attempt"] == run_attempt
            and type(payload["armorer_source_commit"]) is str
            and payload["armorer_source_commit"] == source_commit)


def create_deployment_body(run_id, run_attempt, source_commit, checks, *, environment=ENVIRONMENT):
    """Do not auto-merge or bypass the independently reviewed required checks."""
    require(environment == ENVIRONMENT, "unsupported controller environment")
    require(type(checks) is list and 0 < len(checks) <= 100 and all(
        type(name) is str and 0 < len(name) <= 255 and name.strip() == name and name.isprintable()
        for name in checks) and len(set(checks)) == len(checks), "invalid required deployment checks")
    return {"ref": source_commit, "task": "deploy", "auto_merge": False, "required_contexts": checks,
            "environment": environment, "description": "Armorer release controller attempt binding",
            "transient_environment": False, "production_environment": False,
            "payload": deployment_payload(run_id, run_attempt, source_commit)}


def active_status_body():
    """Mark the deployment active (non-terminal) so the adapter observes it holding the environment."""
    return {"state": "in_progress", "auto_inactive": False, "description": "Armorer release controller active"}


def deployment_route(repository):
    route = f"repos/{repository}/deployments"
    require(_route(route), "unsupported controller deployment route")
    return route


def status_route(repository, deployment_id):
    require(_id(deployment_id), "invalid controller deployment id")
    route = f"repos/{repository}/deployments/{deployment_id}/statuses"
    require(_route(route), "unsupported controller deployment route")
    return route


def _bot(row):
    creator = row.get("creator")
    return type(creator) is dict and creator.get("login") == "github-actions[bot]" and creator.get("type") == "Bot"


def _unique(rows, limit):
    require(type(rows) is list and len(rows) < limit and
            all(type(row) is dict and _id(row.get("id")) for row in rows), "truncated or invalid deployment observations")
    ids = {row["id"] for row in rows}
    require(len(ids) == len(rows), "duplicate deployment observations")
    return ids


@contextmanager
def bind_deployment(read, post, repository, run_id, attempt, commit, checks):
    """Refuse even terminal prior bindings. Never retry an ambiguous POST or clean up a foreign ID."""
    route = deployment_route(repository)
    body = create_deployment_body(run_id, attempt, commit, checks)

    def owned(row):
        return (row.get("environment") == ENVIRONMENT and row.get("sha") == commit and _bot(row)
                and binds_attempt(row.get("payload"), run_id, attempt, commit))

    def observe(expected=None):
        rows = read(route + "?environment=release-publish&per_page=100&page=1")
        # Leave room for our own row without crossing the unambiguous one-page limit.
        ids = _unique(rows, 99 if expected is None else 100)
        active = None
        for row in rows:
            ident = row["id"]
            require(row.get("environment") == ENVIRONMENT, "unexpected deployment environment")
            statuses = read(status_route(repository, ident) + "?per_page=100&page=1")
            _unique(statuses, 100)
            require(statuses, "missing deployment status")
            latest = max(statuses, key=lambda status: status["id"])
            if ident == expected:
                require(owned(row) and latest.get("state") == "in_progress" and _bot(latest),
                        "active deployment changed")
                active = ident
            else:
                payload = row.get("payload")
                require(type(payload) is dict and payload.get("armorer_run_id") != run_id and
                        latest.get("state") in ("inactive", "error", "failure", "success"),
                        "competing or duplicate deployment")
        require(active == expected, "owned deployment not observed")
        return ids

    previous = observe()
    created = post(route, body)
    require(type(created) is dict and _id(created.get("id")) and created["id"] not in previous and owned(created),
            "unexpected deployment creation response")
    ident = created["id"]

    def mark(status):
        result = post(status_route(repository, ident), status)
        require(type(result) is dict and _id(result.get("id")) and _bot(result) and
                result.get("deployment_url") == f"https://api.github.com/{route}/{ident}" and
                result.get("state") == status["state"], "deployment status not confirmed")

    try:
        mark(active_status_body())
        observe(ident)
        yield ident, lambda: observe(ident)
    finally:
        mark({"state": "inactive", "auto_inactive": False})