"""Stripped Layer-2 IOU hardening: per-command inventory isolation, broad IOS error
detection, management-interface shutdown guard, defensive parsers (SRS 4.1/5.2)."""
import ast
import contextlib
import os

os.environ.setdefault("DSA_MOCK", "1")  # keep device.py from importing netmiko

from app import device, main, parse  # noqa: E402
from app.main import _safe_parse, mgmt_shutdown_blocked  # noqa: E402


# ---- has_error / error_line --------------------------------------------------
def test_has_error_matches_ios_patterns():
    for out in ("% Invalid input detected at '^' marker.",
                "% Incomplete command.",
                "  % Ambiguous command:  sh",
                "% Unrecognized command",
                "Wrong parameter value",
                "Incomplete command",
                "Invalid input detected",
                "show foo\n        ^",
                "first ok line\n% Wrong parameter"):
        assert device.has_error(out), out


def test_has_error_clean_output_false():
    for out in ("", None,
                "GigabitEthernet0/1 10.0.1.1 YES manual up up",
                "Building configuration...\n[OK]",
                "core-switch-01(config-if)#shutdown"):
        assert not device.has_error(out), out


def test_error_line_returns_first_offender():
    out = "line one\n% Invalid input detected at '^' marker.\nline three"
    assert device.error_line(out) == "% Invalid input detected at '^' marker."
    assert device.error_line("bad cmd\n   ^\n% Incomplete command.") == "^"
    assert device.error_line("all clean") == ""
    assert device.error_line(None) == ""


# ---- mgmt_shutdown_blocked ---------------------------------------------------
CFG = """hostname sw1
!
interface GigabitEthernet0/1
 description uplink
 ip address 10.0.0.1 255.255.255.0
!
interface GigabitEthernet0/2
 ip address 192.168.10.1 255.255.255.0
!
"""


def test_mgmt_block_when_mgmt_iface_shut():
    assert mgmt_shutdown_blocked(["interface GigabitEthernet0/1", "shutdown"], CFG, "10.0.0.1") == "GigabitEthernet0/1"


def test_mgmt_allows_other_iface_shutdown():
    assert mgmt_shutdown_blocked(["interface GigabitEthernet0/2", "shutdown"], CFG, "10.0.0.1") == ""


def test_mgmt_allows_no_shutdown():
    assert mgmt_shutdown_blocked(["interface GigabitEthernet0/1", "no shutdown"], CFG, "10.0.0.1") == ""


def test_mgmt_no_matching_ip():
    assert mgmt_shutdown_blocked(["interface GigabitEthernet0/1", "shutdown"], CFG, "172.16.0.1") == ""
    assert mgmt_shutdown_blocked(["interface GigabitEthernet0/1", "shutdown"], "", "10.0.0.1") == ""


# ---- inventory_raw per-command isolation ------------------------------------
class _Ctx:
    def __init__(self, c):
        self.c = c

    def __enter__(self):
        return self.c

    def __exit__(self, *a):
        return False


class _Flaky:
    def send_command(self, c, **_):
        if c == "show port-security":
            raise RuntimeError("% Command rejected: unsupported on this image")
        if c == "show running-config":
            return "hostname sw1"
        return f"ok:{c}"


def test_inventory_raw_isolates_one_failing_command(monkeypatch):
    monkeypatch.setattr(device, "session", lambda creds: _Ctx(_Flaky()))
    raw = device.inventory_raw({})
    assert raw["cfg"] == "hostname sw1"
    assert raw["ps"] == ""
    for k in ("brief", "vlan", "dhcp", "ec"):
        assert raw[k].startswith("ok:"), k


def test_inventory_raw_dead_session_returns_blank_dict(monkeypatch):
    monkeypatch.setattr(device, "session", lambda creds: (_ for _ in ()).throw(RuntimeError("no ssh")))
    raw = device.inventory_raw({})
    assert set(raw) == {"cfg", "brief", "vlan", "dhcp", "ec", "ps"}
    assert all(v == "" for v in raw.values())


# ---- parse robustness --------------------------------------------------------
def test_interfaces_skips_bad_portsec_max():
    cfg = """interface GigabitEthernet0/9
 switchport port-security
 switchport port-security maximum bogus
!
"""
    ifs = parse.interfaces(cfg)
    assert len(ifs) == 1 and ifs[0]["portsec"]["max"] == 1 and ifs[0]["portsec"]["enabled"] is True


def test_dhcp_pool_bad_network_keeps_pool():
    cfg = """ip dhcp pool BAD
 network not-an-ip 255.255.255.0
 default-router 10.0.0.1
!
"""
    pools = parse.dhcp_pools(cfg)
    assert len(pools) == 1 and pools[0]["name"] == "BAD" and pools[0]["gateway"] == "10.0.0.1"
    assert "prefix" not in pools[0]  # derived fields left empty, pool kept


# ---- inventory parse wrapping ------------------------------------------------
def test_safe_parse_returns_empty_on_failure():
    def boom(x):
        raise ValueError("bad output")
    assert _safe_parse(boom, "x", empty=[]) == []
    assert _safe_parse(boom, "x", empty={"static": [], "dynamic": []}) == {"static": [], "dynamic": []}
    assert _safe_parse(str.upper, "hi", empty=[]) == "HI"  # passthrough when healthy


def test_every_inventory_parser_is_wrapped():
    """inventory() must route each parser through _safe_parse so one bad output can't 500 the kind."""
    tree = ast.parse(open(main.__file__, encoding="utf-8").read())
    inv = next(f for c in tree.body if isinstance(c, ast.ClassDef) and c.name == "Api"
               for f in c.body if isinstance(f, ast.FunctionDef) and f.name == "inventory")
    calls = {n.attr for n in ast.walk(inv) if isinstance(n, ast.Attribute)}
    for parser in ("interfaces", "vlans", "dhcp_pools", "routes", "etherchannels", "portsec_counts"):
        assert parser in calls, f"{parser} not wrapped in inventory()"
