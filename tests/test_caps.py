"""Capability-profile detection (`device.capabilities`) and `_b` feature gating
(stripped Layer-2 IOU images must not offer routing/DHCP/routed ports)."""
import os

os.environ.setdefault("DSA_MOCK", "1")  # keep device.py from importing netmiko

import pytest

from app import device
from app.main import _b

L2_VER = "Cisco IOS Software, Linux Software (I86BI_LINUXL2-IPBASEK9-M), Version 15.2, TRAINING"
L3_VER = "Cisco IOS Software, Linux Software (I86BI_LINUXL3-ADVENTERPRISEK9-M), Version 15.7"
HW_VER = "Cisco IOS Software, Version 17.06.03\ncisco C9300-24T (X86) processor\n"


# ---- capabilities() rules ----------------------------------------------------
def test_caps_iou_l2_image_disables_routing_dhcp_routed_ports():
    caps = device.capabilities(L2_VER)
    assert caps["family"] == "switch" and caps["featureset"] == "l2-ipbase"
    assert caps["routing"] is False and caps["dhcp_server"] is False and caps["routed_ports"] is False
    assert caps["switching"] is True


def test_caps_iou_l3_image_full_router():
    caps = device.capabilities(L3_VER)
    assert caps["family"] == "router" and caps["featureset"] == "l3"
    assert all(caps[k] is True for k in ("routing", "dhcp_server", "routed_ports", "switching"))


def test_caps_hardware_switch_full():
    caps = device.capabilities(HW_VER)
    assert caps["family"] == "switch" and caps["featureset"] == "full"
    assert all(caps[k] is True for k in ("routing", "dhcp_server", "routed_ports", "switching"))


def test_caps_unknown_text_permissive():
    caps = device.capabilities("DoShowAuto simulated appliance firmware 1.0")
    assert caps["family"] == "unknown" and caps["featureset"] == "unknown"
    assert all(caps[k] is True for k in ("routing", "dhcp_server", "routed_ports", "switching"))
    assert device.capabilities("")["featureset"] == "unknown"


# ---- _b gating ----------------------------------------------------------------
L2 = {"family": "switch", "featureset": "l2-ipbase", "routing": False,
      "dhcp_server": False, "routed_ports": False, "switching": False}


def test_b_routes_blocked_when_no_routing():
    for p in ({"kind": "static_route", "network": "10.1.1.0", "mask": "24", "next_hop": "10.0.0.1"},
              {"kind": "dynamic_route", "protocol": "ospf", "process_id": 1, "networks": "10.0.0.0/24"},
              {"kind": "static_route", "action": "remove", "network": "10.1.1.0",
               "mask": "24", "next_hop": "10.0.0.1"}):
        with pytest.raises(ValueError, match="does not support IP routing.*l2-ipbase"):
            _b(p, dict(L2, switching=True))


def test_b_dhcp_blocked_when_no_dhcp_server():
    with pytest.raises(ValueError, match="does not provide a DHCP server.*l2-ipbase"):
        _b({"kind": "dhcp", "name": "LAN", "network": "10.50.0.0", "mask": "24"}, dict(L2, switching=True))


def test_b_routed_port_blocked_but_plain_toggle_allowed():
    caps = dict(L2, switching=True)
    with pytest.raises(ValueError, match="does not support IP addresses on physical ports.*l2-ipbase"):
        _b({"kind": "interface", "interface": "Gi0/1", "ip": "10.0.0.1", "mask": "24"}, caps)
    assert _b({"kind": "interface", "interface": "Gi0/1", "enabled": False}, caps) == \
        ["interface Gi0/1", "shutdown"]


def test_b_switching_kinds_blocked():
    for p in ({"kind": "vlan", "vlan_id": 10},
              {"kind": "vlan", "action": "remove", "vlan_id": 10},
              {"kind": "etherchannel", "group": 1, "protocol": "lacp", "interfaces": ["Gi0/1", "Gi0/2"]},
              {"kind": "portsec", "interfaces": ["Gi0/1"]}):
        with pytest.raises(ValueError, match="does not support switching features.*l2-ipbase"):
            _b(p, L2)


def test_b_permissive_when_caps_missing_or_empty():
    p = {"kind": "static_route", "network": "10.1.1.0", "mask": "24", "next_hop": "10.0.0.1"}
    assert _b(p) == _b(p, None) == _b(p, {}) == ["ip route 10.1.1.0 255.255.255.0 10.0.0.1"]


def test_b_never_gates_on_missing_or_true_flags():
    assert _b({"kind": "dhcp", "name": "LAN", "network": "10.0.0.0", "mask": "24"}, {"family": "switch"})[0] == \
        "ip dhcp pool LAN"


# ---- probe() surfaces caps ----------------------------------------------------
def test_probe_includes_caps_matching_show_version():
    facts = device.probe({"device_type": "cisco_ios", "host": "10.0.0.1", "username": "a",
                          "password": "b", "secret": "b"})
    assert facts["caps"] == device.capabilities(device.MOCK_OUT["show version"])
    assert facts["caps"]["featureset"] == "full"
    for k in ("hostname", "platform", "version", "mgmt_if"):
        assert k in facts
