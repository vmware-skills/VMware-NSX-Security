"""delete_group's reference scan: what it reads, what it refuses, what it can't see.

BACKLOG "VMware-NSX-Security — 删除守卫盲区" (2026-09): the guard walked only
DFW policies. The 2026-09-19 fix added parent groups (NSX
``/infra/group-associations``) and gateway-firewall policies. IDPS
(intrusion-service) policies were still not read, so a reference there let the
guard pass and NSX answer 409 — or the group vanished leaving a dangling
reference.

The IDPS rule body's field names are not in the path-only spec index this repo
checks against, so the walk matches the group path anywhere in the rule rather
than assuming ``source_groups`` / ``destination_groups`` / ``scope``. An
unreadable class aborts the delete, and a clean scan says which classes it did
NOT read: "nothing found" is never reported as "nothing references it".
"""

from __future__ import annotations

import pytest

from vmware_nsx_security.connection import NsxApiError, NsxClient

_GROUPS = "/policy/api/v1/infra/domains/default/groups"
_GROUP_PATH = "/infra/domains/default/groups/web-vms"
_ASSOC = "/policy/api/v1/infra/group-associations"
_IDPS = "/policy/api/v1/infra/domains/default/intrusion-service-policies"
_IDPS_GW = "/policy/api/v1/infra/domains/default/intrusion-service-gateway-policies"
_SI_EXCLUDE = "/policy/api/v1/infra/settings/service-insertion/security/exclude-list"
_DFW_EXCLUDE = "/policy/api/v1/infra/settings/firewall/security/exclude-list"
_REDIRECTION = "/policy/api/v1/infra/domains/default/redirection-policies"
_LB_VS = "/policy/api/v1/infra/lb-virtual-servers"
_POLICY_SERVICE_REFS = "/policy/api/v1/infra/service-references"
_MP_SERVICES = "/api/v1/serviceinsertion/services"


class FakeNsx:
    """The reads a group delete makes: get/get_all by exact path, and DELETE."""

    def __init__(
        self,
        collections: dict[str, list[dict]] | None = None,
        objects: dict[str, dict] | None = None,
    ) -> None:
        self.collections = dict(collections or {})
        self.objects = dict(objects or {})
        self.fail: dict[str, Exception] = {}
        self.fail_once: dict[str, Exception] = {}
        self.deleted: list[str] = []
        self.gets: list[tuple[str, dict | None]] = []

    def get(self, path: str, params: dict | None = None, **__: object) -> dict:
        self.gets.append((path, params))
        if path in self.fail:
            raise self.fail[path]
        if path in self.fail_once:
            raise self.fail_once.pop(path)
        return dict(self.objects.get(path, {}))

    def get_all(self, path: str, params: dict | None = None, **kwargs: object) -> list[dict]:
        if params:
            path += "?" + "&".join(f"{key}={value}" for key, value in sorted(params.items()))
        if path in self.fail:
            raise self.fail[path]
        rows = list(self.collections.get(path, []))
        limit = kwargs.get("limit")
        return rows[:limit] if isinstance(limit, int) else rows

    def delete(self, path: str) -> None:
        self.deleted.append(path)


def _err(path: str, status: int = 500) -> NsxApiError:
    return NsxApiError(f"GET {path} returned HTTP {status}.", status_code=status, method="GET", path=path)


def _delete_group(client: FakeNsx) -> dict:
    from vmware_nsx_security.ops.security_group import delete_group

    return delete_group(client, "web-vms")


def _refusal(client: FakeNsx) -> str:
    with pytest.raises(ValueError) as exc:
        _delete_group(client)
    assert client.deleted == [], "a refused delete made a DELETE"
    return str(exc.value)


# ---------------------------------------------------------------------------
# IDPS policy rules are a reference class the guard now reads
# ---------------------------------------------------------------------------


def test_a_dfw_style_idps_rule_reference_refuses_the_delete() -> None:
    client = FakeNsx({
        _IDPS: [{"id": "ids-pol", "display_name": "IDS policy"}],
        f"{_IDPS}/ids-pol/rules": [
            {"id": "ids-rule", "display_name": "detect web", "source_groups": [_GROUP_PATH]}
        ],
    })
    assert "IDPSPolicy:IDS policy/detect web" in _refusal(client)


def test_an_idps_gateway_rule_reference_refuses_the_delete() -> None:
    client = FakeNsx({
        _IDPS_GW: [{"id": "ids-gw", "display_name": "IDS edge"}],
        f"{_IDPS_GW}/ids-gw/rules": [
            {"id": "r", "display_name": "inline", "destination_groups": [_GROUP_PATH]}
        ],
    })
    assert "IDPSGatewayPolicy:IDS edge/inline" in _refusal(client)


def test_the_group_path_is_found_under_a_field_name_this_repo_did_not_assume() -> None:
    """An IDPS rule body is searched whole — its schema is not in the vendored index."""
    client = FakeNsx({
        _IDPS: [{"id": "ids-pol", "display_name": "IDS policy"}],
        f"{_IDPS}/ids-pol/rules": [
            {"id": "r", "display_name": "opaque", "partner_scope": [{"path": _GROUP_PATH}]}
        ],
    })
    assert "IDPSPolicy:IDS policy/opaque" in _refusal(client)


# ---------------------------------------------------------------------------
# An unreadable class is "could not look", never "no references"
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "fail_path",
    [_IDPS, f"{_IDPS}/ids-pol/rules", _IDPS_GW],
    ids=["idps-policies", "idps-rules", "idps-gateway-policies"],
)
def test_an_unreadable_idps_walk_aborts_the_delete(fail_path: str) -> None:
    client = FakeNsx({
        _IDPS: [{"id": "ids-pol", "display_name": "IDS policy"}],
        f"{_IDPS}/ids-pol/rules": [],
        _IDPS_GW: [{"id": "ids-gw", "display_name": "IDS edge"}],
        f"{_IDPS_GW}/ids-gw/rules": [],
    })
    client.fail[fail_path] = _err(fail_path)
    message = _refusal(client)
    assert "reference check failed" in message.lower() or "reference check" in message.lower()
    assert "verify" in message.lower() or "doctor" in message.lower()


# ---------------------------------------------------------------------------
# The DFW exclusion list also names groups
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("member", [_GROUP_PATH, f"{_GROUPS}/web-vms"],
                         ids=["bare-path", "api-prefixed"])
def test_a_dfw_exclusion_list_member_refuses_the_delete(member: str) -> None:
    """PolicyExcludeList.members holds security-group paths (exclusion.py, H1)."""
    client = FakeNsx(objects={_DFW_EXCLUDE: {"members": [member]}})
    assert "DfwExclusionList" in _refusal(client)


def test_the_dfw_exclusion_list_is_read_with_system_owned_members() -> None:
    """The system-owned variant is the one that hides management VMs (H1)."""
    client = FakeNsx(objects={_DFW_EXCLUDE: {"members": []}})
    assert _delete_group(client)["status"] == "deleted"
    assert (_DFW_EXCLUDE, {"system_owned": "true"}) in client.gets


def test_a_refused_system_owned_read_aborts_the_delete() -> None:
    """A user-only fallback cannot see NSX's own exclusions — refuse, don't guess."""
    client = FakeNsx(objects={_DFW_EXCLUDE: {"members": []}})
    client.fail_once[_DFW_EXCLUDE] = _err(_DFW_EXCLUDE, 400)
    message = _refusal(client)
    assert "system-owned" in message.lower()
    assert "reference check failed" in message.lower()


# ---------------------------------------------------------------------------
# Service insertion (security exclude list + redirection policies)
# ---------------------------------------------------------------------------

_BARE = _GROUP_PATH
_API = f"{_GROUPS}/web-vms"


@pytest.mark.parametrize("member", [_BARE, _API], ids=["bare-path", "api-prefixed"])
def test_a_service_insertion_exclude_list_member_refuses_the_delete(member: str) -> None:
    """NSX documents PolicySIExcludeList.members as security-group policy paths."""
    client = FakeNsx(objects={_SI_EXCLUDE: {"members": [member]}})
    assert "ServiceInsertion" in _refusal(client)


def test_a_redirection_policy_rule_reference_refuses_the_delete() -> None:
    client = FakeNsx({
        _REDIRECTION: [{"id": "rd", "display_name": "redirect web"}],
        f"{_REDIRECTION}/rd/rules": [
            {"id": "r", "display_name": "inline", "source_groups": [_API]}
        ],
    })
    assert "RedirectionPolicy:redirect web/inline" in _refusal(client)


def test_a_redirection_rule_body_is_searched_whole_not_by_field_name() -> None:
    """RedirectionRule field names vary by release; match the path anywhere."""
    client = FakeNsx({
        _REDIRECTION: [{"id": "rd", "display_name": "redirect web"}],
        f"{_REDIRECTION}/rd/rules": [
            {"id": "r", "display_name": "opaque", "service_chain": [{"group_path": _BARE}]}
        ],
    })
    assert "RedirectionPolicy:redirect web/opaque" in _refusal(client)


def test_a_policy_service_profile_group_association_refuses_the_delete() -> None:
    """Policy ServiceProfileGroups.groups[].group_policy_path names a group (H2)."""
    assoc = f"{_POLICY_SERVICE_REFS}/sr1/service-profiles/sp1/group-associations"
    client = FakeNsx(
        collections={
            _POLICY_SERVICE_REFS: [{"id": "sr1", "display_name": "Partner SR"}],
            f"{_POLICY_SERVICE_REFS}/sr1/service-profiles": [
                {"id": "sp1", "display_name": "Partner SP"}
            ],
        },
        objects={assoc: {"groups": [{"group_policy_path": _API}]}},
    )
    assert "ServiceInsertion:service-profile" in _refusal(client)


def test_a_manager_service_profile_nsgroup_reference_refuses_the_delete() -> None:
    """ServiceProfileNSGroups holds NSGroup paths used in SI rules (H2)."""
    nsgroups = f"{_MP_SERVICES}/svc1/service-profiles/p1/nsgroups"
    client = FakeNsx(
        collections={
            _MP_SERVICES: [{"id": "svc1", "display_name": "Endpoint service"}],
            f"{_MP_SERVICES}/svc1/service-profiles": [
                {"id": "p1", "display_name": "Endpoint profile"}
            ],
        },
        objects={nsgroups: {"nsgroups": [{"nsgroup_policy_path": _BARE}]}},
    )
    assert "ServiceInsertion:service-profile" in _refusal(client)


def test_a_manager_service_instance_group_association_refuses_the_delete() -> None:
    """ServiceInstanceNSGroups holds the NSGroups a north-south instance uses (H2)."""
    assoc = f"{_MP_SERVICES}/svc1/service-instances/i1/group-associations"
    client = FakeNsx(
        collections={
            _MP_SERVICES: [{"id": "svc1", "display_name": "Endpoint service"}],
            f"{_MP_SERVICES}/svc1/service-instances": [
                {"id": "i1", "display_name": "Endpoint instance"}
            ],
        },
        # The published schema spells the field "nsroups"; the sample says
        # "nsgroups". Searching the whole body matches either spelling.
        objects={assoc: {"nsroups": [{"nsgroup_policy_path": _API}]}},
    )
    assert "ServiceInsertion:service-instance" in _refusal(client)


# ---------------------------------------------------------------------------
# Load balancers (virtual servers)
# ---------------------------------------------------------------------------


def test_a_load_balancer_virtual_server_access_list_reference_refuses_the_delete() -> None:
    """NSX 9.x LBAccessListControl.group_path points at a policy group."""
    client = FakeNsx({
        _LB_VS: [
            {"id": "vs", "display_name": "web-vs",
             "access_list_control": {"group_path": _BARE}},
        ],
    })
    assert "LoadBalancer:web-vs" in _refusal(client)


def test_a_load_balancer_virtual_server_body_is_searched_whole_not_by_field_name() -> None:
    client = FakeNsx({
        _LB_VS: [{"id": "vs2", "display_name": "api-vs", "metadata": {"refs": [{"path": _API}]}}],
    })
    assert "LoadBalancer:api-vs" in _refusal(client)


def test_a_load_balancer_group_id_in_the_access_list_refuses_the_delete() -> None:
    """NSX 4.2 stores the group identifier there, not a policy path."""
    client = FakeNsx({
        _LB_VS: [{"id": "vs3", "display_name": "db-vs",
                  "access_list_control": {"enabled": True, "group_id": "web-vms"}}],
    })
    assert "LoadBalancer:db-vs" in _refusal(client)


def test_a_load_balancer_that_only_shares_the_group_name_is_not_a_reference() -> None:
    """The identifier match is limited to the access-list control, not the body."""
    client = FakeNsx({_LB_VS: [{"id": "vs4", "display_name": "web-vms"}]})
    assert _delete_group(client)["status"] == "deleted"


# An unreadable class is "could not look", never "no references"

_SI_ASSOC = f"{_POLICY_SERVICE_REFS}/sr1/service-profiles/sp1/group-associations"
_MP_NSGROUPS = f"{_MP_SERVICES}/svc1/service-profiles/p1/nsgroups"
_MP_INSTANCE_ASSOC = f"{_MP_SERVICES}/svc1/service-instances/i1/group-associations"

_REFERENCE_READ_PATHS = [
    _DFW_EXCLUDE,
    _SI_EXCLUDE,
    _REDIRECTION,
    f"{_REDIRECTION}/rd/rules",
    _LB_VS,
    _POLICY_SERVICE_REFS,
    f"{_POLICY_SERVICE_REFS}/sr1/service-profiles",
    _SI_ASSOC,
    _MP_SERVICES,
    f"{_MP_SERVICES}/svc1/service-profiles",
    _MP_NSGROUPS,
    f"{_MP_SERVICES}/svc1/service-instances",
    _MP_INSTANCE_ASSOC,
]


def _all_reference_reads_client() -> FakeNsx:
    """A fake answering every reference read, so one failing path can be isolated."""
    return FakeNsx(
        collections={
            _DFW_EXCLUDE: [],
            _REDIRECTION: [{"id": "rd", "display_name": "redirect"}],
            f"{_REDIRECTION}/rd/rules": [],
            _LB_VS: [{"id": "vs", "display_name": "vs"}],
            _POLICY_SERVICE_REFS: [{"id": "sr1", "display_name": "Partner SR"}],
            f"{_POLICY_SERVICE_REFS}/sr1/service-profiles": [
                {"id": "sp1", "display_name": "Partner SP"}
            ],
            _MP_SERVICES: [{"id": "svc1", "display_name": "Endpoint service"}],
            f"{_MP_SERVICES}/svc1/service-profiles": [
                {"id": "p1", "display_name": "Endpoint profile"}
            ],
            f"{_MP_SERVICES}/svc1/service-instances": [
                {"id": "i1", "display_name": "Endpoint instance"}
            ],
        },
        objects={
            _DFW_EXCLUDE: {"members": []},
            _SI_EXCLUDE: {"members": []},
            _SI_ASSOC: {"groups": []},
            _MP_NSGROUPS: {"nsgroups": []},
            _MP_INSTANCE_ASSOC: {"nsgroups": []},
        },
    )


@pytest.mark.parametrize(
    "fail_path",
    _REFERENCE_READ_PATHS,
    ids=[p.rsplit("/", 2)[-2] + "-" + p.rsplit("/", 1)[-1] for p in _REFERENCE_READ_PATHS],
)
def test_an_unreadable_reference_walk_aborts_the_delete(fail_path: str) -> None:
    client = _all_reference_reads_client()
    client.fail[fail_path] = _err(fail_path)
    message = _refusal(client)
    assert "reference check failed" in message.lower()
    assert "verify" in message.lower() or "doctor" in message.lower()


@pytest.mark.parametrize("status", [403, 404])
@pytest.mark.parametrize(
    "fail_path",
    [_DFW_EXCLUDE, _SI_EXCLUDE, _POLICY_SERVICE_REFS, _SI_ASSOC, _MP_SERVICES, _MP_INSTANCE_ASSOC],
    ids=["dfw-exclude", "si-exclude", "policy-service-refs", "policy-profile-assoc",
         "mp-services", "mp-instance-assoc"],
)
def test_403_or_404_on_a_reference_read_aborts_the_delete(fail_path: str, status: int) -> None:
    """Permission and not-found errors are "could not look", not "no references"."""
    client = _all_reference_reads_client()
    client.fail[fail_path] = _err(fail_path, status)
    message = _refusal(client)
    assert "reference check failed" in message.lower()


# ---------------------------------------------------------------------------
# A clean scan is allowed, and says what it did not read
# ---------------------------------------------------------------------------


def test_unreferenced_group_is_deleted_and_reports_the_scan_scope() -> None:
    from vmware_nsx_security.ops.security_group import reference_scan_scope

    client = FakeNsx()
    result = _delete_group(client)
    assert result["status"] == "deleted"
    assert client.deleted == [f"{_GROUPS}/web-vms"]
    assert result["reference_scan"] == reference_scan_scope()
    assert result["reference_scan"]["checked"]
    assert result["reference_scan"]["unverified"] == []
    assert "default domain" in result["reference_scan"]["coverage_note"]


def test_scan_scope_names_checked_and_unverified_classes_and_is_fresh_each_call() -> None:
    from vmware_nsx_security.ops.security_group import reference_scan_scope

    scope = reference_scan_scope()
    assert set(scope) == {"checked", "unverified", "coverage_note"}
    for kind in ("parent_groups", "dfw_policies", "gateway_policies", "idps_policies",
                 "idps_gateway_policies", "dfw_exclusion_list", "service_insertion",
                 "service_insertion_service_profiles", "service_insertion_service_instances",
                 "load_balancer"):
        assert kind in scope["checked"], (kind, scope)
    assert scope["unverified"] == []
    assert "default domain" in scope["coverage_note"]
    assert "not proof" in scope["coverage_note"].lower()

    scope["checked"].clear()  # a caller must not be able to corrupt the next answer
    assert reference_scan_scope()["checked"]


def test_the_dfw_exclusion_list_is_a_checked_class() -> None:
    """The exclusion list was a documented H1 hole; its class must be visible."""
    from vmware_nsx_security.ops.security_group import reference_scan_scope

    assert "dfw_exclusion_list" in reference_scan_scope()["checked"]


def test_a_clean_preview_still_warns_that_an_empty_reference_list_is_not_proof() -> None:
    from vmware_nsx_security.ops.delete_gate import group_delete_blast_radius, preview

    radius = group_delete_blast_radius(FakeNsx(), "web-vms")
    assert radius["reference_count"] == 0
    assert radius["reference_scan"]["unverified"] == []
    hint = preview(radius)["hint"]
    assert "not proof" in hint.lower()


def test_a_preview_names_any_reference_class_a_future_build_does_not_read() -> None:
    """The envelope keeps ``unverified`` for classes added later; the hint must say so."""
    from vmware_nsx_security.ops.delete_gate import preview

    radius = {"blockers": [], "unmeasured": [],
              "reference_scan": {"checked": [], "unverified": ["some_future_class"]}}
    hint = preview(radius)["hint"]
    assert "some_future_class" in hint and "not proof" in hint.lower()


@pytest.mark.parametrize("limit", [2, 3])
def test_cursor_scan_refuses_incomplete_or_late_rule_reference(monkeypatch, limit):
    from vmware_nsx_security.ops import security_group
    from vmware_nsx_security.ops.delete_gate import group_delete_blast_radius

    rules = f"{_IDPS}/ids-pol/rules"

    class PagedClient(FakeNsx):
        get_all = NsxClient.get_all

        def get(self, path, params=None):
            if path == _IDPS:
                return {"results": [{"id": "ids-pol"}]}
            if path == rules:
                if (params or {}).get("cursor") == "next":
                    return {"results": [{"id": "late", "scope": [_GROUP_PATH]}]}
                rows = [{"id": "early"}, {"id": "other"}] if limit == 2 else [{"id": "early"}]
                return {"results": rows, "cursor": "next"}
            return {"results": []}

    # The policy collection itself must finish so this test can exercise rules.
    monkeypatch.setattr(security_group, "_REFERENCE_WALK_LIMIT", limit)
    client = PagedClient()
    message = _refusal(client)
    if limit == 2:
        assert "scan reached its limit" in message
        assert group_delete_blast_radius(client, "web-vms")["unmeasured"]
    else:
        assert "IDPSPolicy:ids-pol/late" in message
