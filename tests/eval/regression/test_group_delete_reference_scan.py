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
_REDIRECTION = "/policy/api/v1/infra/domains/default/redirection-policies"
_LB_VS = "/policy/api/v1/infra/lb-virtual-servers"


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
        self.deleted: list[str] = []

    def get(self, path: str, *_: object, **__: object) -> dict:
        if path in self.fail:
            raise self.fail[path]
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


def _err(path: str) -> NsxApiError:
    return NsxApiError(f"GET {path} returned HTTP 500.", status_code=500, method="GET", path=path)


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


@pytest.mark.parametrize(
    "fail_path",
    [_SI_EXCLUDE, _REDIRECTION, f"{_REDIRECTION}/rd/rules", _LB_VS],
    ids=["si-exclude-list", "redirection-policies", "redirection-rules", "lb-virtual-servers"],
)
def test_an_unreadable_service_insertion_or_load_balancer_walk_aborts_the_delete(
    fail_path: str,
) -> None:
    client = FakeNsx(
        collections={
            _REDIRECTION: [{"id": "rd", "display_name": "redirect"}],
            f"{_REDIRECTION}/rd/rules": [],
            _LB_VS: [{"id": "vs", "display_name": "vs"}],
        },
        objects={_SI_EXCLUDE: {"members": []}},
    )
    client.fail[fail_path] = _err(fail_path)
    message = _refusal(client)
    assert "reference check failed" in message.lower()
    assert "verify" in message.lower() or "doctor" in message.lower()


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


def test_scan_scope_names_checked_and_unverified_classes_and_is_fresh_each_call() -> None:
    from vmware_nsx_security.ops.security_group import reference_scan_scope

    scope = reference_scan_scope()
    assert set(scope) == {"checked", "unverified"}
    for kind in ("parent_groups", "dfw_policies", "gateway_policies", "idps_policies",
                 "idps_gateway_policies", "service_insertion", "load_balancer"):
        assert kind in scope["checked"], (kind, scope)
    assert scope["unverified"] == []

    scope["checked"].clear()  # a caller must not be able to corrupt the next answer
    assert reference_scan_scope()["checked"]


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
