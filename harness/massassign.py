"""Mass-assignment / parameter-tampering probe.

Add fields the client never sends - role, isAdmin, verified, balance - to a
write request and see if the server honors them. Classic API privilege-
escalation / business-logic bug.

This sends state-changing requests, so it requires approve_writes=True and must
be run ONLY against YOUR OWN account/objects on an authorized target. Each hit
is a LEAD: "server reflected/accepted the field" - verify the actual privilege
change by hand before trusting it.
"""
from __future__ import annotations

import json
from dataclasses import dataclass

from .client import GuardedClient

# field -> a suspicious value that, if honored, implies privilege/logic abuse
PRIV_FIELDS = {
    "role": "admin", "roles": ["admin"], "isAdmin": True, "is_admin": True,
    "admin": True, "isStaff": True, "is_staff": True, "superuser": True,
    "verified": True, "is_verified": True, "email_verified": True,
    "active": True, "status": "active", "approved": True, "is_approved": True,
    "owner": True, "is_owner": True, "permissions": ["*"], "scope": "admin",
    "price": 0, "amount": 0, "balance": 999999, "credit": 999999, "discount": 100,
    "account_type": "premium", "plan": "enterprise",
}


@dataclass
class MassAssignHit:
    field: str
    value: object
    status: int
    reflected: bool
    note: str


def probe_mass_assignment(client: GuardedClient, method: str, url: str,
                          base_body: dict, approved: bool = False,
                          headers: dict | None = None) -> list[MassAssignHit]:
    headers = {"Content-Type": "application/json", **(headers or {})}
    # baseline
    base = client.request(method, url, approved=approved, headers=headers,
                          content=json.dumps(base_body).encode(), identity="massassign")
    base_status = base.status_code
    hits = []
    for field, value in PRIV_FIELDS.items():
        if field in base_body:
            continue
        body = {**base_body, field: value}
        r = client.request(method, url, approved=approved, headers=headers,
                           content=json.dumps(body).encode(), identity="massassign")
        reflected = _reflects(r.text, field, value)
        # a lead if the field is echoed back, or the tampered request newly succeeds
        if reflected:
            hits.append(MassAssignHit(field, value, r.status_code, True,
                                      "field echoed in response - server accepted it"))
        elif r.status_code < 400 <= base_status:
            hits.append(MassAssignHit(field, value, r.status_code, False,
                                      f"tampered request succeeded ({r.status_code}) where baseline was {base_status}"))
    return hits


def _reflects(text: str, field: str, value) -> bool:
    if f'"{field}"' not in text:
        return False
    if isinstance(value, bool):
        return f'"{field}":{str(value).lower()}' in text.replace(" ", "")
    if isinstance(value, (int, float)):
        return f'"{field}":{value}' in text.replace(" ", "")
    if isinstance(value, str):
        return value in text
    return True  # list/obj: field present is enough of a lead
