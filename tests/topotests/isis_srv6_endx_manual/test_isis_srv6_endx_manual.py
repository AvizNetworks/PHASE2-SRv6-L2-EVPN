#!/usr/bin/env python
# SPDX-License-Identifier: ISC
# Copyright (c) 2026 Aviz Networks
#
# IS-IS SRv6 End.X SID assignment: manual (explicit) and automatic.
#
#   +----------+ eth0           eth0 +----------+
#   |    r1    |---------------------|    r2    |
#   | ..0001   |   2001:db8:10::/64  | ..0002   |
#   +----------+     (LAN circuit)   +----------+
#   locator MAIN fcbb:bbbb:1::/48    locator MAIN fcbb:bbbb:2::/48
#   (usid-f3216)                     (usid-f3216)
#   locator NOFMT fcbb:cccc:1::/48   locator NOFMT fcbb:cccc:2::/48  (no format)
#
# Covered scenarios (per-interface, per-neighbour End.X, SID format mandatory
# for manual SIDs):
#   1  adjacency + automatic End.X baseline (table, SID table, LSP, kernel)
#   2  manual End.X replaces the automatic one (no leftover)
#   3  manual End.X on both nodes, each seen in the peer's LSP
#   4  removing the manual config returns to automatic, manual SID released
#   5  invalid values rejected (outside locator / End SID / multicast / ::)
#   6  the same SID cannot be given to two neighbours
#   7  link flap keeps the configured SID, config survives
#   8  removing the config while the adjacency is down does not leak the SID
#   9  changing the manual value live (old released, new installed, no leftover)
#  10  IS-IS locator removed and re-added: config kept, SID released/restored
#  11  locator without SID format: zebra refuses a manual End.X -> 'failed'
#
# Control-plane assertions (show output, SID table, LSP) always run.  The
# kernel seg6local End.X route assertions run only when the kernel accepts
# such a route (probed once; override with ENDX_KERNEL=0/1).
#
# Not covered here (lab-verified instead): whole-FRR restart with a saved
# config, and packet forwarding through the End.X SID.

import os
import re
import sys
import subprocess

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger
from lib.common_config import (
    required_linux_kernel_version,
    shutdown_bringup_interface_in_kernel,
)

pytestmark = [pytest.mark.isisd]

SYSID = {"r1": "0000.0000.0001", "r2": "0000.0000.0002"}
PEER = {"r1": "r2", "r2": "r1"}
NUM = {"r1": 1, "r2": 2}
AREA_ISIS = "1"
IFNAME = "eth0"

MANUAL = {"r1": "fcbb:bbbb:1:fe10::", "r2": "fcbb:bbbb:2:fe10::"}
MANUAL2 = {"r1": "fcbb:bbbb:1:fe11::", "r2": "fcbb:bbbb:2:fe11::"}
END_SID = {"r1": "fcbb:bbbb:1::", "r2": "fcbb:bbbb:2::"}
NOFMT_SID = {"r1": "fcbb:cccc:1:fe10::", "r2": "fcbb:cccc:2:fe10::"}


def _auto_re(r):
    # dynamic uSID LIB range starts at 0xe000 for f3216
    return re.compile(r"^fcbb:bbbb:%d:e[0-9a-f]{3}::$" % NUM[r])


def _sr6_kernel_supported():
    env = os.environ.get("ENDX_KERNEL")
    if env is not None:
        return env not in ("0", "", "no", "false")
    dev = "endxprobe%d" % os.getpid()
    try:
        if subprocess.run(["ip", "link", "add", dev, "type", "dummy"],
                          capture_output=True).returncode != 0:
            return False
        rc = subprocess.run(
            ["ip", "-6", "route", "add", "fcbb:eeee::/64", "encap", "seg6local",
             "action", "End.X", "nh6", "fe80::1", "dev", dev],
            capture_output=True).returncode
        subprocess.run(["ip", "link", "del", dev], capture_output=True)
        return rc == 0
    except OSError:
        return False


KERNEL_OK = _sr6_kernel_supported()


def build_topo(tgen):
    for r in ("r1", "r2"):
        tgen.add_router(r)
    tgen.add_link(tgen.gears["r1"], tgen.gears["r2"], IFNAME, IFNAME)


def setup_module(mod):
    if required_linux_kernel_version("5.14") is not True:
        pytest.skip("Kernel requirements are not met")
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for rname, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "%s/frr.conf" % rname))
    tgen.start_router()

    def _up():
        for r in ("r1", "r2"):
            if not _adj_up(r):
                return "%s: adjacency not up" % r
        return None

    _, res = topotest.run_and_expect(_up, None, count=60, wait=1)
    assert res is None, "IS-IS adjacency did not come up: %s" % res


def teardown_module(mod):
    get_topogen().stop_topology()


# ---------------------------------------------------------------- helpers ---


def _tgen():
    return get_topogen()


def _vty(r, cmd):
    return _tgen().gears[r].vtysh_cmd(cmd)


def _cfg(r, *lines):
    """Apply config lines; returns the vtysh output (errors appear in it)."""
    return _vty(r, "configure terminal\n" + "\n".join(lines) + "\nend")


def _set_manual(r, sid):
    return _cfg(r, "interface %s" % IFNAME,
                " isis srv6 end-x neighbor %s sid explicit %s" % (SYSID[PEER[r]], sid))


def _clear_manual(r):
    return _cfg(r, "interface %s" % IFNAME,
                " no isis srv6 end-x neighbor %s" % SYSID[PEER[r]])


def _expect(fn, desc, count=30, wait=1):
    """Retry an assertion-style callable until it stops raising."""

    def check():
        try:
            fn()
        except AssertionError as exc:
            return str(exc) or "assertion failed"
        return None

    _, res = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert res is None, "%s: %s" % (desc, res)


def _adj_up(r):
    out = _vty(r, "show isis neighbor")
    return re.search(r"\bUp\b", out) is not None


def _link(r, up):
    shutdown_bringup_interface_in_kernel(_tgen(), r, IFNAME, up)


def _ensure_link_up():
    """Bring the link up and wait for both adjacencies (idempotent)."""
    _link("r1", True)
    _expect(lambda: (_assert_adj_up("r1"), _assert_adj_up("r2")),
            "adjacency up", count=60)


def _assert_adj_up(r):
    assert _adj_up(r), "%s: adjacency not up" % r


def _assert_adj_down(r):
    assert not _adj_up(r), "%s: adjacency still up" % r


def _endx_rows(r):
    rows = []
    for line in _vty(r, "show isis segment-routing srv6 end-x").splitlines():
        t = line.split()
        if len(t) >= 6 and re.match(r"^[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}$", t[2]):
            rows.append(dict(area=t[0], ifname=t[1], nbr=t[2], sid=t[3],
                             mode=t[4], state=t[5]))
    return rows


def _row(r):
    rows = [x for x in _endx_rows(r) if x["nbr"] == SYSID[PEER[r]]]
    assert len(rows) <= 1, "%s: duplicate end-x rows: %s" % (r, rows)
    return rows[0] if rows else None


def _ua_sids(r):
    """{sid: 'explicit'|'dynamic'} for IS-IS owned End.X SIDs in the SID table."""
    res = {}
    for line in _vty(r, "show segment-routing srv6 sid").splitlines():
        t = line.split()
        if len(t) < 3 or "isis" not in line:
            continue
        if t[1] not in ("uA", "End.X"):
            continue
        res[t[0]] = "explicit" if "explicit" in t else "dynamic"
    return res


def _kernel_endx(r):
    res = set()
    for line in _tgen().gears[r].run("ip -6 route show").splitlines():
        if "seg6local" in line and "End.X" in line:
            res.add(line.split()[0].split("/")[0])
    return res


def _lsp_endx(viewer, origin):
    """End.X SIDs of `origin`'s locator block seen in `viewer`'s LSDB."""
    out = _vty(viewer, "show isis database detail")
    sids = re.findall(r"SRv6 (?:Lan )?End\.X SID: ([0-9a-f:]+),", out)
    prefix = "fcbb:bbbb:%d:" % NUM[origin]
    return sorted(s for s in sids if s.startswith(prefix))


def _assert_peer_none(r):
    assert _lsp_endx(PEER[r], r) == [], "%s End.X still in %s LSDB" % (r, PEER[r])


def _assert_installed(r, mode, sid=None):
    """End.X of r toward its peer is allocated and consistent everywhere."""
    row = _row(r)
    assert row is not None, "%s: no end-x row" % r
    assert row["mode"] == mode, "%s: mode %s != %s" % (r, row["mode"], mode)
    assert row["state"] == "allocated", "%s: state %s" % (r, row["state"])
    assert row["ifname"] == IFNAME and row["area"] == AREA_ISIS
    if mode == "manual":
        assert row["sid"] == sid, "%s: sid %s != %s" % (r, row["sid"], sid)
    else:
        assert _auto_re(r).match(row["sid"]), "%s: unexpected auto sid %s" % (r, row["sid"])
    sid = row["sid"]
    ua = _ua_sids(r)
    assert list(ua) == [sid], "%s: SID table uA entries %s, want only %s" % (r, ua, sid)
    assert ua[sid] == ("explicit" if mode == "manual" else "dynamic"), \
        "%s: allocation type %s" % (r, ua[sid])
    if KERNEL_OK:
        assert _kernel_endx(r) == {sid}, "%s: kernel End.X %s, want {%s}" % (r, _kernel_endx(r), sid)
    assert _lsp_endx(PEER[r], r) == [sid], \
        "%s LSDB: End.X of %s is %s, want [%s]" % (PEER[r], r, _lsp_endx(PEER[r], r), sid)
    return sid


def _assert_none(r, keep_reserved=False):
    """No End.X advertised / installed for r (optionally SID still reserved)."""
    if KERNEL_OK:
        assert _kernel_endx(r) == set(), "%s: kernel End.X still present" % r
    # Own LSDB: with the adjacency down the peer never sees the update and keeps
    # the old LSP until it ages out, so the peer's view is not meaningful here.
    assert _lsp_endx(r, r) == [], "%s: End.X still in own LSDB" % r
    if not keep_reserved:
        assert _ua_sids(r) == {}, "%s: SID table still has %s" % (r, _ua_sids(r))


# ------------------------------------------------------------------ tests ---


def test_01_auto_endx_baseline():
    """Automatic End.X is allocated for the adjacency and advertised."""
    for r in ("r1", "r2"):
        _expect(lambda r=r: _assert_installed(r, "auto"), "%s auto End.X" % r)


def test_02_manual_replaces_auto():
    """A manual End.X replaces the automatic one; nothing is left behind."""
    out = _set_manual("r1", MANUAL["r1"])
    assert "failed" not in out.lower(), out
    _expect(lambda: _assert_installed("r1", "manual", MANUAL["r1"]), "r1 manual End.X")
    # r2 untouched
    _assert_installed("r2", "auto")
    cfg = _vty("r1", "show running-config isisd")
    assert ("isis srv6 end-x neighbor %s sid explicit %s" % (SYSID["r2"], MANUAL["r1"])) in cfg


def test_03_manual_on_both_nodes():
    """Manual End.X on r2 too; each node's SID is visible in the peer's LSP."""
    _set_manual("r2", MANUAL["r2"])
    _expect(lambda: _assert_installed("r2", "manual", MANUAL["r2"]), "r2 manual End.X")
    _assert_installed("r1", "manual", MANUAL["r1"])
    _clear_manual("r2")
    _expect(lambda: _assert_installed("r2", "auto"), "r2 back to auto")


def test_04_back_to_auto_releases_manual_sid():
    """Removing the manual config returns to auto and releases the SID."""
    _clear_manual("r1")
    _expect(lambda: _assert_installed("r1", "auto"), "r1 back to auto")
    assert MANUAL["r1"] not in _ua_sids("r1")
    cfg = _vty("r1", "show running-config isisd")
    assert "end-x" not in cfg, cfg


def test_05_invalid_values_rejected():
    """Invalid SIDs are refused at configuration time; state is unchanged."""
    cases = [
        ("fcbb:dddd:1:fe10::", "outside locator"),
        (END_SID["r1"], "End SID of this node"),
        ("ff02::1", "not a valid unicast SID"),
        ("::", "not a valid unicast SID"),
    ]
    for sid, expect in cases:
        out = _set_manual("r1", sid)
        assert "Configuration failed" in out and expect in out, \
            "sid %s: expected '%s' in:\n%s" % (sid, expect, out)
    cfg = _vty("r1", "show running-config isisd")
    assert "end-x" not in cfg, cfg
    _assert_installed("r1", "auto")


def test_06_duplicate_sid_for_two_neighbours_rejected():
    """The same SID cannot be configured for a second neighbour."""
    _set_manual("r1", MANUAL["r1"])
    _expect(lambda: _assert_installed("r1", "manual", MANUAL["r1"]), "r1 manual")
    out = _cfg("r1", "interface %s" % IFNAME,
               " isis srv6 end-x neighbor 0000.0000.0099 sid explicit %s" % MANUAL["r1"])
    assert "Configuration failed" in out and "already the End.X SID" in out, out
    assert "0000.0000.0099" not in _vty("r1", "show isis segment-routing srv6 end-x")
    _assert_installed("r1", "manual", MANUAL["r1"])


def test_07_link_flap_keeps_sid():
    """Adjacency flap: End.X removed while down, same SID restored on recovery."""
    try:
        _link("r1", False)
        _expect(lambda: _assert_adj_down("r1"), "r1 adjacency down")
        _expect(lambda: _assert_none("r1", keep_reserved=True),
                "r1 End.X removed on link down")
        # configuration and reservation survive
        cfg = _vty("r1", "show running-config isisd")
        assert MANUAL["r1"] in cfg
        assert _ua_sids("r1") == {MANUAL["r1"]: "explicit"}
    finally:
        _ensure_link_up()
    _expect(lambda: _assert_installed("r1", "manual", MANUAL["r1"]),
            "r1 manual End.X restored after link up", count=60)


def test_08_remove_config_while_down_does_not_leak():
    """Removing the config with the adjacency down must release the SID."""
    try:
        _link("r1", False)
        _expect(lambda: _assert_adj_down("r1"), "link down")
        _clear_manual("r1")
        _expect(lambda: _assert_none("r1"), "SID released while adjacency down")
        assert _endx_rows("r1") == []
    finally:
        _ensure_link_up()
    _expect(lambda: _assert_installed("r1", "auto"), "auto End.X after link up", count=60)
    # the released value is immediately reusable (would be 'failed' if leaked)
    _set_manual("r1", MANUAL["r1"])
    _expect(lambda: _assert_installed("r1", "manual", MANUAL["r1"]),
            "released SID reused")


def test_09_change_value_live():
    """Changing the manual SID: old one released, new one installed."""
    _ensure_link_up()
    _set_manual("r1", MANUAL2["r1"])
    _expect(lambda: _assert_installed("r1", "manual", MANUAL2["r1"]), "fe11 installed")
    assert MANUAL["r1"] not in _ua_sids("r1")
    cfg = _vty("r1", "show running-config isisd")
    assert cfg.count("isis srv6 end-x") == 1, cfg
    _set_manual("r1", MANUAL["r1"])
    _expect(lambda: _assert_installed("r1", "manual", MANUAL["r1"]), "back to fe10")


def test_10_locator_removed_and_readded():
    """IS-IS locator removed: End.X released, config kept; restored on re-add."""
    _cfg("r1", "router isis %s" % AREA_ISIS, " segment-routing srv6", "  no locator MAIN")
    _expect(lambda: _assert_none("r1"), "End.X released with the locator")
    _expect(lambda: _assert_peer_none("r1"), "peer drops r1 End.X (adjacency up)")
    row = _row("r1")
    assert row is not None and row["state"] == "pending" and row["sid"] == MANUAL["r1"], row
    cfg = _vty("r1", "show running-config isisd")
    assert MANUAL["r1"] in cfg
    _cfg("r1", "router isis %s" % AREA_ISIS, " segment-routing srv6", "  locator MAIN")
    _expect(lambda: _assert_installed("r1", "manual", MANUAL["r1"]),
            "manual End.X restored after locator re-add", count=60)


def test_11_locator_without_format_fails():
    """zebra refuses a manual End.X on a locator without SID format."""
    _clear_manual("r1")
    _expect(lambda: _assert_installed("r1", "auto"), "auto before switching locator")
    try:
        _cfg("r1", "router isis %s" % AREA_ISIS, " segment-routing srv6",
             "  no locator MAIN", "  locator NOFMT")
        out = _set_manual("r1", NOFMT_SID["r1"])
        assert "Configuration failed" not in out, out

        def failed():
            row = _row("r1")
            assert row is not None and row["state"] == "failed", row

        _expect(failed, "manual End.X marked failed on format-less locator")
        # nothing advertised and no automatic fallback (LSP regeneration is
        # delayed by lsp-gen-interval, so retry)
        _expect(lambda: _assert_none("r1"), "no End.X while manual SID failed",
                count=20)
    finally:
        _clear_manual("r1")
        _cfg("r1", "router isis %s" % AREA_ISIS, " segment-routing srv6",
             "  no locator NOFMT", "  locator MAIN")
    _expect(lambda: _assert_installed("r1", "auto"), "auto restored on MAIN", count=60)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
