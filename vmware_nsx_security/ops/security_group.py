"""Security group (NSX Group) CRUD operations.

Covers the NSX Policy Groups API:
  GET/PUT/DELETE /policy/api/v1/infra/domains/default/groups/...

Groups can be defined by VM tags, segment membership, IP addresses,
or combinations thereof (AND/OR expressions).
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from vmware_policy import paginated, sanitize

from vmware_nsx_security.connection import NsxApiError
from vmware_nsx_security.ops._paginate import (
    DEFAULT_LIMIT,
    known_total,
    page_envelope,
    paginate,
    validate_page_args,
)
from vmware_nsx_security.ops._search import search_by_name
from vmware_nsx_security.ops._validate import validate_id as _validate_id
from vmware_nsx_security.ops.exclusion import (
    ExclusionIndex,
    excluded_groups,
    exclusion_index,
)

if TYPE_CHECKING:
    from vmware_nsx_security.connection import NsxClient

_log = logging.getLogger("vmware-nsx-security.security_group")

_GROUPS_BASE = "/policy/api/v1/infra/domains/default/groups"

# NSX's membership API: "policy groups for which the given object is a member"
# (SDK GroupAssociations.list, required query parameter ``intent_path``). It
# reports parent groups only — not rules that name the group.
_GROUP_ASSOCIATIONS = "/policy/api/v1/infra/group-associations"

# Rule collections whose rules can name a group in sources, destinations or
# applied-to. Walked, because no NSX endpoint answers "who names this group".
# Each is called with its literal path (not from a loop variable) so the spec
# conformance scanner can check every path this walk reads.
_SECURITY_POLICIES = "/policy/api/v1/infra/domains/default/security-policies"
_GATEWAY_POLICIES = "/policy/api/v1/infra/domains/default/gateway-policies"
# IDPS (intrusion-service) policies are the other rule family NSX can evaluate
# against a group. Both paths are in the vendored path-only spec index (NSX 4.2
# SDK url_templates), so they are checked rather than assumed. Their rule body's
# field names are NOT in that index, which is why ``_idps_references`` searches
# the whole rule for the group path instead of reading ``source_groups`` /
# ``destination_groups`` / ``scope``.
_IDPS_POLICIES = "/policy/api/v1/infra/domains/default/intrusion-service-policies"
_IDPS_GATEWAY_POLICIES = (
    "/policy/api/v1/infra/domains/default/intrusion-service-gateway-policies"
)
# Service insertion and load balancers can name a group too. All reads below
# are in the vendored path-only spec index (NSX 4.2 SDK url_templates):
#   * the SI security exclude list is one object, ``members`` holds group paths;
#   * redirection policies hold rules, whose group-bearing fields vary by release;
#   * policy service profiles and manager service profiles/instances expose
#     group-association endpoints (``ServiceProfileGroups`` /
#     ``ServiceProfileNSGroups`` / ``ServiceInstanceNSGroups``);
#   * LB virtual servers carry an access-list control that points at a group.
# Their field names are not all in that index, so each body is searched whole
# for the group path, as the IDPS walk does: that can only over-report.
_SI_EXCLUDE_LIST = "/policy/api/v1/infra/settings/service-insertion/security/exclude-list"
_SI_SERVICE_REFERENCES = "/policy/api/v1/infra/service-references"
_SI_MANAGER_SERVICES = "/api/v1/serviceinsertion/services"
_REDIRECTION_POLICIES = "/policy/api/v1/infra/domains/default/redirection-policies"
_LB_VIRTUAL_SERVERS = "/policy/api/v1/infra/lb-virtual-servers"
_RULE_GROUP_FIELDS = ("source_groups", "destination_groups", "scope")

#: Reference classes ``find_group_references`` reads.
_REFERENCE_CLASSES_CHECKED = (
    "parent_groups",
    "dfw_policies",
    "gateway_policies",
    "idps_policies",
    "idps_gateway_policies",
    "dfw_exclusion_list",
    "service_insertion",
    "service_insertion_service_profiles",
    "service_insertion_service_instances",
    "load_balancer",
)
#: Classes that may hold a group reference but are NOT read here. Currently
#: empty, but an empty reference list is still never evidence that the group is
#: unused: NSX can add a reference after this scan (TOCTOU), the scan covers
#: only the default domain, and the classes above are found by matching the
#: group's path rather than NSX's referential integrity check.
_REFERENCE_CLASSES_UNVERIFIED: tuple[str, ...] = ()

#: What a clean scan does NOT prove. Carried beside every scope envelope so a
#: success cannot be read as "nothing anywhere references this group".
_REFERENCE_COVERAGE_NOTE = (
    "The reference scan covers the default domain only. An empty reference "
    "list is not proof that the group is unused: a reference can be added "
    "after this scan, and NSX's own 409 remains authoritative."
)

#: Walk whole collections: a reference past a capped page would be missed.
_REFERENCE_WALK_LIMIT = 1_000_000

# How many effective members ``get_group`` returns. A production group can hold
# thousands; the sample keeps one group's detail from filling agent context.
_MEMBER_SAMPLE = 50


# ---------------------------------------------------------------------------
# Group list / get
# ---------------------------------------------------------------------------


def list_groups(
    client: NsxClient,
    name_filter: str | None = None,
    limit: int = DEFAULT_LIMIT,
    offset: int = 0,
) -> dict:
    """List security groups in the default domain.

    Args:
        client: Authenticated NsxClient instance.
        name_filter: Optional substring/glob match on display_name.
        limit: Page size — an integer from 1 to 1000 (default 50). Avoids
            flooding agent context on large estates. ``0`` and negatives are
            rejected, not read as "everything".
        offset: Number of matched groups to skip. 0 or more; pass the previous
            response's ``next_offset`` to walk the collection.

    Returns:
        The family list envelope plus ``next_offset`` — the offset of the next
        page, or ``None`` when this page ends the collection. Stop a paging
        loop on ``next_offset is None``, never on ``truncated``: ``truncated``
        says this page is not the whole collection, which stays true on the
        last page of a paged walk.

        ``items`` holds group summary dicts with
        id, display_name, expression type counts, and member count.
        ``total`` is the real group count on the unfiltered path when the
        scan stayed under the ``get_all`` cap, and ``None`` otherwise —
        ``search_by_name`` returns only its matches, so a filtered listing
        has no trustworthy total to report.

    Note:
        A ``name_filter`` is resolved server-side via the Policy Search API
        so a match ranked past the ``get_all`` safety cap on a large estate
        is still found — a plain client-side filter would silently miss it.
    """
    validate_page_args(limit, offset)
    if name_filter:
        items = search_by_name(client, "Group", _GROUPS_BASE, name_filter)
        total = None
    else:
        items = client.get_all(_GROUPS_BASE)
        total = known_total(items)
    rows = [
        {
            "id": sanitize(g.get("id", "")),
            "display_name": sanitize(g.get("display_name", "")),
            "description": sanitize(g.get("description", "")),
            "expression_count": len(g.get("expression", [])),
            "tags": g.get("tags", []),
            "path": sanitize(g.get("path", "")),
        }
        for g in paginate(items, limit, offset)
    ]
    return page_envelope(rows, limit=limit, offset=offset, total=total)


def get_group(client: NsxClient, group_id: str) -> dict:
    """Get details of a security group including its membership criteria.

    Args:
        client: Authenticated NsxClient instance.
        group_id: Group identifier (e.g. 'web-tier-vms').

    Returns:
        Group detail dict with id, display_name and expression rules.
        ``member_count`` is the group's real size; ``members`` is the family
        envelope around a sample of at most ``_MEMBER_SAMPLE`` of them, so a
        withheld remainder is stated rather than left to be inferred.
    """
    _validate_id(group_id, "group_id")
    g = client.get(f"{_GROUPS_BASE}/{group_id}")

    # A group's members are who the DFW rules naming it reach — unless the
    # group, or the member, is on the DFW exclusion list, in which case the
    # rules reach nobody. Reporting membership without that is reporting
    # protection that does not exist.
    index = exclusion_index(client)

    # Try to get effective members. A failed fetch must NOT masquerade as
    # an empty group: member_count becomes None and members_error explains
    # why, so callers can tell "0 members" apart from "could not check".
    members: list[dict] = []
    member_count: int | None = 0
    members_error: str | None = None
    try:
        member_data = client.get(
            f"{_GROUPS_BASE}/{group_id}/members/virtual-machines"
        )
        fetched = member_data.get("results", []) or []
        # Size the group BEFORE sampling it. Counting the sample reported 50
        # for a 500-member group — not a missing total but a wrong one, and a
        # plausible-looking one, so nothing about the answer invited a second
        # look. The wire's ListResult carries the collection's real size, and
        # the page just fetched already holds it (the ``total_sink`` idea in
        # vmware_nsx/connection.py, without the round trip ``get_count``
        # would add). Builds that omit the field leave the fetched page
        # length as the honest stand-in — still measured before the slice.
        wire_count = member_data.get("result_count")
        member_count = wire_count if isinstance(wire_count, int) else len(fetched)
        members = [
            {
                # RealizedVirtualMachine (the type this endpoint returns) has no
                # ``external_id`` — that field belongs to the Manager API's
                # VirtualMachine. Reading it alone produced an empty id for every
                # member on NSX 9.x; ``id`` is the documented identity here.
                "id": sanitize(m.get("external_id") or m.get("id", "")),
                "display_name": sanitize(m.get("display_name", "")),
                "type": "VirtualMachine",
                "dfw_excluded": index.covers(m.get("display_name"), m.get("id")),
            }
            for m in fetched[:_MEMBER_SAMPLE]
        ]
    except Exception as exc:
        _log.warning("Could not fetch members for group %s: %s", group_id, exc)
        member_count = None
        members_error = sanitize(str(exc))

    result: dict[str, Any] = {
        "id": sanitize(g.get("id", "")),
        "display_name": sanitize(g.get("display_name", "")),
        "description": sanitize(g.get("description", "")),
        "expression": g.get("expression", []),
        "tags": g.get("tags", []),
        "path": sanitize(g.get("path", "")),
        "member_count": member_count,
        "members": paginated(members, limit=_MEMBER_SAMPLE, total=member_count),
        "dfw_excluded": _group_excluded(g, index),
        "_revision": g.get("_revision"),
    }
    if members_error is not None:
        result["members_error"] = members_error
    return result


# ---------------------------------------------------------------------------
# Group create / delete
# ---------------------------------------------------------------------------


def create_group(
    client: NsxClient,
    group_id: str,
    display_name: str,
    description: str = "",
    tag_scope: str | None = None,
    tag_value: str | None = None,
    ip_addresses: list[str] | None = None,
    segment_paths: list[str] | None = None,
) -> dict:
    """Create a security group with optional membership criteria.

    Membership criteria are applied in order:
    1. If ``tag_scope`` and/or ``tag_value`` provided — VM tag condition
       (Policy Condition with pipe-delimited ``value`` of "scope|tag").
    2. If ``ip_addresses`` provided — IPAddressExpression.
    3. If ``segment_paths`` provided — PathExpression for segments.

    Multiple criteria are joined with OR ``ConjunctionOperator`` entries:
    NSX only permits AND between Conditions of the same member type, so
    heterogeneous expression types (Condition vs IPAddressExpression vs
    PathExpression) must be ORed.

    Args:
        client: Authenticated NsxClient instance.
        group_id: Unique group identifier (alphanumeric + hyphens).
        display_name: Human-readable group name.
        description: Optional description.
        tag_scope: NSX tag scope for VM membership (e.g. 'env').
        tag_value: NSX tag value for VM membership (e.g. 'production').
        ip_addresses: List of IP addresses/CIDRs for IP-based membership.
        segment_paths: List of NSX segment policy paths for segment membership.

    Returns:
        Created group dict as returned by the API.
    """
    _validate_id(group_id, "group_id")

    expressions: list[dict[str, Any]] = []

    if tag_scope or tag_value:
        # Policy Condition tag matching uses a single pipe-delimited
        # "scope|tag" value string; empty scope → "|tag".
        tag_expr: dict[str, Any] = {
            "resource_type": "Condition",
            "member_type": "VirtualMachine",
            "key": "Tag",
            "operator": "EQUALS",
            "value": f"{sanitize(tag_scope) if tag_scope else ''}|{sanitize(tag_value or '')}",
        }
        if tag_scope:
            tag_expr["scope_operator"] = "EQUALS"
        expressions.append(tag_expr)

    # NSX only allows AND between same-member-type Conditions. The
    # criteria below are different expression types, so join with OR.
    if ip_addresses:
        if expressions:
            expressions.append({"resource_type": "ConjunctionOperator", "conjunction_operator": "OR"})
        expressions.append({
            "resource_type": "IPAddressExpression",
            "ip_addresses": ip_addresses,
        })

    if segment_paths:
        if expressions:
            expressions.append({"resource_type": "ConjunctionOperator", "conjunction_operator": "OR"})
        expressions.append({
            "resource_type": "PathExpression",
            "paths": segment_paths,
        })

    body: dict[str, Any] = {
        "display_name": sanitize(display_name),
        "expression": expressions,
    }
    if description:
        body["description"] = sanitize(description)

    result = client.put(f"{_GROUPS_BASE}/{group_id}", body)
    _log.info("Created security group: %s", group_id)
    return result


def reference_scan_scope() -> dict[str, Any]:
    """Which reference classes the group-delete guard reads, and which it does not.

    ``checked`` is what :func:`find_group_references` walked. ``unverified``
    names classes that may hold a reference but are not read here — currently
    none — so an empty reference list still means "none found in the checked
    classes", never "the group is unused". ``coverage_note`` states that
    explicitly for callers that only read the lists: the scan is limited to the
    default domain, and NSX's own 409 remains authoritative.

    Returns fresh lists on every call: a caller mutating its copy must not
    change what the next caller is told.
    """
    return {
        "checked": list(_REFERENCE_CLASSES_CHECKED),
        "unverified": list(_REFERENCE_CLASSES_UNVERIFIED),
        "coverage_note": _REFERENCE_COVERAGE_NOTE,
    }


def group_references(associations: list[dict]) -> list[str]:
    """``TargetType:name`` for each entity a group-associations call returned."""
    return [
        f"{sanitize(a.get('target_type', 'Unknown'))}:"
        f"{sanitize(a.get('target_display_name') or a.get('path', 'unknown'))}"
        for a in associations
    ]


def _read_reference_collection(
    client: NsxClient, path: str, *, params: dict[str, Any] | None = None
) -> list[dict]:
    rows = client.get_all(path, params=params, limit=_REFERENCE_WALK_LIMIT)
    # get_all returns a plain list at the cap, even when a cursor remains.
    if len(rows) >= _REFERENCE_WALK_LIMIT:
        raise NsxApiError("Reference scan reached its limit; results may be incomplete")
    return rows


def _read_reference_object(
    client: NsxClient, path: str, *, params: dict[str, Any] | None = None
) -> dict:
    """Read one reference-bearing object (not a collection) for the scan."""
    payload = client.get(path, params=params)
    if not isinstance(payload, dict):
        raise NsxApiError(
            "Reference scan expected one object from the NSX API; nothing was deleted"
        )
    return payload


def _reference_object_id(row: dict, kind: str) -> str:
    """The id a reference walk needs to reach the next collection level."""
    value = row.get("id") if isinstance(row, dict) else None
    if not value:
        raise NsxApiError(
            f"Reference scan could not identify a {kind} returned by NSX; "
            "nothing was deleted"
        )
    return str(value)


def _reference_display(row: dict, fallback: str) -> str:
    return sanitize(str(row.get("display_name") or row.get("id") or fallback), 120)


def _dfw_exclusion_references(
    client: NsxClient, group_paths: frozenset[str]
) -> list[str]:
    """Groups named by the DFW exclusion list.

    Read through :func:`excluded_groups`, the same reader
    :func:`exclusion_index` builds ``group_paths`` from — without the per-group
    VM-member resolution, which a group reference scan does not need. Its
    ``system_owned=true`` first attempt is what exposes the management VMs
    nobody wrote into the list by hand.
    """
    listed = excluded_groups(client)
    if listed.error:
        raise NsxApiError(
            f"Reference scan could not read the DFW exclusion list: {listed.error}; "
            "nothing was deleted"
        )
    if _names_group(listed.paths, group_paths):
        return ["DfwExclusionList:security-exclude-list"]
    # ``excluded_groups`` falls back to the plain GET when a manager refuses
    # ``system_owned=true``. That answer omits NSX's own exclusions, so an
    # empty list under it is not "no exclusion references" — refuse rather
    # than report a check that could not see part of the list.
    if listed.scope != "system_and_user":
        raise NsxApiError(
            "Reference scan could not read the system-owned DFW exclusion "
            f"list (scope={listed.scope}); nothing was deleted"
        )
    return []


def _service_insertion_references(
    client: NsxClient, group_paths: frozenset[str]
) -> list[str]:
    """Groups named by service-insertion profiles and instances.

    Reads the two APIs NSX exposes:
      * Policy: ``/infra/service-references/<ref>/service-profiles/<profile>/
        group-associations`` (``ServiceProfileGroups``);
      * Manager: ``/api/v1/serviceinsertion/services/<svc>/service-profiles/
        <profile>/nsgroups`` (``ServiceProfileNSGroups``) and
        ``.../service-instances/<instance>/group-associations``
        (``ServiceInstanceNSGroups``).

    The association bodies are searched whole for the group path because the
    vendored path-only index does not carry their field names (the manager
    schema even spells the field ``nsroups`` while its sample uses
    ``nsgroups``). A guessed field name could miss a reference; a whole-body
    match can only over-report.
    """
    refs: list[str] = []
    for reference in _read_reference_collection(client, _SI_SERVICE_REFERENCES):
        ref_id = _reference_object_id(reference, "service reference")
        profiles = _read_reference_collection(
            client, f"{_SI_SERVICE_REFERENCES}/{ref_id}/service-profiles"
        )
        for profile in profiles:
            profile_id = _reference_object_id(profile, "service profile")
            associations = _read_reference_object(
                client,
                f"{_SI_SERVICE_REFERENCES}/{ref_id}/service-profiles/"
                f"{profile_id}/group-associations",
            )
            if _names_group(associations, group_paths):
                refs.append(
                    "ServiceInsertion:service-profile:"
                    + _reference_display(profile, profile_id)
                )
    for service in _read_reference_collection(client, _SI_MANAGER_SERVICES):
        service_id = _reference_object_id(service, "service-insertion service")
        for profile in _read_reference_collection(
            client, f"{_SI_MANAGER_SERVICES}/{service_id}/service-profiles"
        ):
            profile_id = _reference_object_id(profile, "service profile")
            nsgroups = _read_reference_object(
                client,
                f"{_SI_MANAGER_SERVICES}/{service_id}/service-profiles/"
                f"{profile_id}/nsgroups",
            )
            if _names_group(nsgroups, group_paths):
                refs.append(
                    "ServiceInsertion:service-profile:"
                    + _reference_display(profile, profile_id)
                )
        for instance in _read_reference_collection(
            client, f"{_SI_MANAGER_SERVICES}/{service_id}/service-instances"
        ):
            instance_id = _reference_object_id(instance, "service instance")
            associations = _read_reference_object(
                client,
                f"{_SI_MANAGER_SERVICES}/{service_id}/service-instances/"
                f"{instance_id}/group-associations",
            )
            if _names_group(associations, group_paths):
                refs.append(
                    "ServiceInsertion:service-instance:"
                    + _reference_display(instance, instance_id)
                )
    return refs


def find_group_references(client: NsxClient, group_id: str) -> list[str]:
    """Every entity this skill can see that references the group.

    * parent groups, from ``GET /infra/group-associations?intent_path=<group>``;
    * the DFW exclusion list, whose ``members`` are group paths;
    * DFW and gateway-firewall policies whose applied-to names the group, and
      their rules whose sources, destinations or applied-to name it;
    * IDPS (intrusion-service) policies and rules whose body names the group;
    * the service-insertion security exclude list, redirection policies (and
      their rules), and policy service profiles plus manager service
      profiles/instances through their group-association endpoints;
    * load-balancer virtual servers, whose access list can point at a group
      (NSX 9.x stores the policy path, 4.2 stores the group identifier).

    NSX can also store a group as an API-prefixed path
    (``/policy/api/v1/infra/domains/default/groups/<id>``), which the
    service-profile association example uses, so both forms are matched.

    The IDPS, redirection, service-insertion association and LB bodies are
    searched whole for the group path, because the vendored path-only spec
    index confirms their collection endpoints but not all their field names.
    Searching whole is only able to over-report, which refuses a delete — never
    to hide a reference behind a guessed field name. Any read failure
    propagates: the caller must not read "could not look" as "no references".
    """
    group_path = f"/infra/domains/default/groups/{group_id}"
    group_paths = frozenset((group_path, f"/policy/api/v1{group_path}"))
    parents = _read_reference_collection(
        client, _GROUP_ASSOCIATIONS, params={"intent_path": group_path}
    )
    refs = group_references(parents)
    refs += _dfw_exclusion_references(client, group_paths)
    for policy in _read_reference_collection(client, _SECURITY_POLICIES):
        rules = _read_reference_collection(
            client, f"{_SECURITY_POLICIES}/{policy.get('id')}/rules"
        )
        refs += _policy_references("SecurityPolicy", policy, rules, group_paths)
    for policy in _read_reference_collection(client, _GATEWAY_POLICIES):
        rules = _read_reference_collection(
            client, f"{_GATEWAY_POLICIES}/{policy.get('id')}/rules"
        )
        refs += _policy_references("GatewayPolicy", policy, rules, group_paths)
    for policy in _read_reference_collection(client, _IDPS_POLICIES):
        rules = _read_reference_collection(
            client, f"{_IDPS_POLICIES}/{policy.get('id')}/rules"
        )
        refs += _idps_references("IDPSPolicy", policy, rules, group_paths)
    for policy in _read_reference_collection(client, _IDPS_GATEWAY_POLICIES):
        rules = _read_reference_collection(
            client, f"{_IDPS_GATEWAY_POLICIES}/{policy.get('id')}/rules"
        )
        refs += _idps_references("IDPSGatewayPolicy", policy, rules, group_paths)

    exclude_list = _read_reference_object(
        client, _SI_EXCLUDE_LIST, params={"system_owned": "true"}
    )
    if _names_group(exclude_list, group_paths):
        refs.append("ServiceInsertion:security-exclude-list")
    for policy in _read_reference_collection(client, _REDIRECTION_POLICIES):
        rules = _read_reference_collection(
            client, f"{_REDIRECTION_POLICIES}/{policy.get('id')}/rules"
        )
        refs += _body_references("RedirectionPolicy", policy, rules, group_paths)
    refs += _service_insertion_references(client, group_paths)
    for server in _read_reference_collection(client, _LB_VIRTUAL_SERVERS):
        name = sanitize(str(server.get("display_name") or server.get("id", "unknown")))
        # NSX 9.x stores the group's policy path in ``group_path``; 4.2's
        # ``group_id`` stores the group identifier, which is not a path. Match
        # the id only inside the access-list control, so a virtual server that
        # merely uses the same name is not read as a reference.
        if _names_group(server, group_paths) or _names_group_id(
            server.get("access_list_control"), group_id
        ):
            refs.append(f"LoadBalancer:{name}")
    return refs


def _policy_references(
    kind: str, policy: dict, rules: list[dict], group_paths: frozenset[str]
) -> list[str]:
    """Where one policy names the group: its applied-to, and each rule that does."""
    name = sanitize(str(policy.get("display_name") or policy.get("id", "unknown")))
    refs = (
        [f"{kind}:{name} (applied-to)"]
        if _names_group(policy.get("scope"), group_paths)
        else []
    )
    for rule in rules:
        if any(_names_group(rule.get(f), group_paths) for f in _RULE_GROUP_FIELDS):
            rule_name = sanitize(str(rule.get("display_name") or rule.get("id", "unknown")))
            refs.append(f"{kind}:{name}/{rule_name}")
    return refs


def _body_references(
    kind: str, policy: dict, rules: list[dict], group_paths: frozenset[str]
) -> list[str]:
    """Where a policy or one of its rules names the group anywhere in its body."""
    name = sanitize(str(policy.get("display_name") or policy.get("id", "unknown")))
    refs = [f"{kind}:{name}"] if _names_group(policy, group_paths) else []
    for rule in rules:
        if _names_group(rule, group_paths):
            rule_name = sanitize(str(rule.get("display_name") or rule.get("id", "unknown")))
            refs.append(f"{kind}:{name}/{rule_name}")
    return refs


def _idps_references(
    kind: str, policy: dict, rules: list[dict], group_paths: frozenset[str]
) -> list[str]:
    """Where one IDPS policy names the group.

    The rule body's field names are not in the vendored path-only spec index,
    so a rule matches when the group path is a value anywhere inside it. That
    can only over-report (refuse a delete NSX might have allowed); a guessed
    field name could miss a real reference instead.
    """
    name = sanitize(str(policy.get("display_name") or policy.get("id", "unknown")))
    refs = (
        [f"{kind}:{name} (applied-to)"]
        if _names_group(policy.get("scope"), group_paths)
        else []
    )
    for rule in rules:
        if _names_group(rule, group_paths):
            rule_name = sanitize(str(rule.get("display_name") or rule.get("id", "unknown")))
            refs.append(f"{kind}:{name}/{rule_name}")
    return refs


def _names_group(value: Any, group_paths: frozenset[str]) -> bool:
    """True when ``value`` is, or contains, one of the group's exact paths."""
    if isinstance(value, str):
        return value in group_paths
    if isinstance(value, dict):
        return any(_names_group(v, group_paths) for v in value.values())
    if isinstance(value, (list, tuple)):
        return any(_names_group(v, group_paths) for v in value)
    return False


def _names_group_id(value: Any, group_id: str) -> bool:
    """True when an access-list control names the group by its identifier."""
    if isinstance(value, str):
        return value == group_id
    if isinstance(value, dict):
        return any(_names_group_id(v, group_id) for v in value.values())
    if isinstance(value, (list, tuple)):
        return any(_names_group_id(v, group_id) for v in value)
    return False


def group_refusal_message(group_id: str, refs: list[str]) -> str:
    """Teaching text for a group delete refused because something references it."""
    # The reference list comes from NSX and is unbounded: six references at
    # ~40 characters each pushed this message to 574, so ``sanitize``'s
    # 300-char cap deleted the closing "and retry" *and* the whole list the
    # remedy pointed at ("each SecurityPolicy below"). Bound the list, and
    # put every interpolation after the remedy so overflow costs context
    # rather than the instruction.
    shown = ", ".join(refs[:3])
    more = f" (+{len(refs) - 3} more)" if len(refs) > 3 else ""
    return (
        f"Cannot delete this security group: {len(refs)} entity/entities "
        "still reference it. Remove the group from each listed policy, rule, "
        "exclusion list/service-insertion or LB object (DFW rule: "
        "update_dfw_rule or delete_dfw_rule), then retry. "
        f"Group: '{group_id}'. Referenced by: {shown}{more}"
    )


def delete_group(client: NsxClient, group_id: str) -> dict[str, Any]:
    """Delete a security group after checking what references it.

    Reads parent groups through NSX's ``/infra/group-associations``, the DFW
    exclusion list, and walks DFW, gateway-firewall, IDPS and redirection
    policies, the service-insertion security exclude list, service-profile /
    service-instance group associations and load-balancer virtual servers for
    the group's path (see :func:`find_group_references`). Before 2026-09-19
    this read ``.../groups/<id>/group-associations``, a path NSX does not have,
    so the check could never succeed on a real NSX.

    Fails safe: if any reference read errors, deletion is aborted rather than
    proceeding blind. The response carries ``reference_scan`` naming the
    ``checked`` and ``unverified`` classes plus a ``coverage_note``: an empty
    reference list is still not proof the group is unused, because the scan
    covers the default domain only, NSX may add a reference after the scan,
    and its own 409 remains authoritative.

    Args:
        client: Authenticated NsxClient instance.
        group_id: ID of the group to delete.

    Returns:
        Dict with 'status', 'message' and 'reference_scan' keys on success.

    Raises:
        ValueError: If the group is referenced by any entity, or if the
            reference check could not be completed.
    """
    _validate_id(group_id, "group_id")

    try:
        refs = find_group_references(client, group_id)
    except Exception as exc:
        raise ValueError(
            f"Cannot delete group '{group_id}': the reference check "
            "failed, so it may still be in use. Verify NSX connectivity (run "
            f"'vmware-nsx-security doctor') and retry. Detail: {exc}"
        ) from exc

    if refs:
        raise ValueError(group_refusal_message(group_id, refs))

    client.delete(f"{_GROUPS_BASE}/{group_id}")
    _log.info("Deleted security group: %s", group_id)
    return {
        "status": "deleted",
        "message": f"Security group '{group_id}' deleted.",
        "reference_scan": reference_scan_scope(),
    }


def _group_excluded(group: dict, index: ExclusionIndex) -> bool | None:
    """Whether this group itself sits on the DFW exclusion list.

    ``None`` when the list could not be read. A group that is not on the list
    can still hold members excluded through another group, which is why the
    members carry their own flag rather than inheriting this one.
    """
    if index.error and not index.group_paths:
        return None
    return group.get("path") in index.group_paths
