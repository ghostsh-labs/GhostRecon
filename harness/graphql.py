"""GraphQL testing helpers.

Introspect a GraphQL endpoint, enumerate its queries/mutations, and flag
sensitive-looking fields worth authz-testing (with the authz differ) or abusing.
Introspection being enabled is itself a (low) finding on many programs.

One POST per call, scope-guarded. Authz testing of individual fields is left to
the authz differ / agent so the human stays in the loop on impact.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from .client import GuardedClient

INTROSPECTION = {"query": (
    "{__schema{queryType{name} mutationType{name} "
    "types{name kind fields{name args{name} type{name kind ofType{name}}}}}}")}

_SENSITIVE = ("user", "account", "admin", "token", "secret", "key", "password",
              "payment", "card", "invoice", "order", "email", "ssn", "private",
              "internal", "credential", "session", "api", "delete", "update",
              "create", "set", "grant", "impersonate", "role")


@dataclass
class GraphQLSchema:
    enabled: bool = False
    query_type: str | None = None
    mutation_type: str | None = None
    queries: list = field(default_factory=list)      # (name, [args])
    mutations: list = field(default_factory=list)
    sensitive: list = field(default_factory=list)    # names worth testing


def _root_fields(types, type_name):
    for t in types:
        if t.get("name") == type_name:
            return [(f["name"], [a["name"] for a in (f.get("args") or [])])
                    for f in (t.get("fields") or [])]
    return []


def introspect(client: GuardedClient, url: str) -> GraphQLSchema:
    s = GraphQLSchema()
    try:
        r = client.request("POST", url, approved=True, identity="graphql",
                           headers={"Content-Type": "application/json"},
                           content=json.dumps(INTROSPECTION).encode())
    except Exception:
        return s
    try:
        schema = r.json()["data"]["__schema"]
    except Exception:
        return s
    s.enabled = True
    types = schema.get("types", []) or []
    s.query_type = (schema.get("queryType") or {}).get("name")
    s.mutation_type = (schema.get("mutationType") or {}).get("name")
    s.queries = _root_fields(types, s.query_type) if s.query_type else []
    s.mutations = _root_fields(types, s.mutation_type) if s.mutation_type else []
    for name, _ in s.queries + s.mutations:
        if any(k in name.lower() for k in _SENSITIVE):
            s.sensitive.append(name)
    return s
