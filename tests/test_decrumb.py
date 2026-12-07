"""Regression tests for decrumb decoders. Vectors are from vendor docs /
published analysis and the earlier verified NetScaler/F5/A10 derivations."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import decrumb as d  # noqa: E402


# --- NetScaler ---------------------------------------------------------------
def test_netscaler_vector():
    # synthetic vector: NSC_MC_WT_BQQ_IUUQ un-shifts to LB_VS_APP_HTTP
    r = d.decode_cookie("NSC_MC_WT_BQQ_IUUQ",
                        "ffffffff091c003900003660",
                        bytes.fromhex("03081e11"), 0x3630)
    assert r["vendor"] == "netscaler"
    assert (r["ip"], r["port"]) == ("10.20.30.40", 80)
    assert r["backend_name"] == "LB_VS_APP_HTTP"
    assert r["rfc1918"] is True


def test_netscaler_name_caesar():
    assert d.caesar_down("MC_WT_BQQ_IUUQ") == "LB_VS_APP_HTTP"


# --- F5 BIG-IP ---------------------------------------------------------------
def test_f5_ipv4_decimal():
    assert d.decode_f5("1677787402.20480.0000") == {
        "ip": "10.1.1.100", "port": 80, "format": "f5-ipv4-decimal"}


def test_f5_ipv4_decimal_8080():
    assert d.decode_f5("1677787402.36895.0000")["port"] == 8080


def test_f5_rd_hex():
    assert d.decode_f5("rd5o00000000000000000000ffffc0a80064o80") == {
        "ip": "192.168.0.100", "port": 80, "format": "f5-ipv4-rd-hex"}


def test_f5_bare_hex():
    assert d.decode_f5("c0a80064o443") == {
        "ip": "192.168.0.100", "port": 443, "format": "f5-ipv4-hex"}


# --- A10 Thunder/AX (verified against MovingPackets worked example) ----------
def test_a10_ip_and_port():
    r = d.decode_a10("ABMIGEAKNNGD")
    assert (r["ip"], r["port"]) == ("10.100.200.1", 25565)


def test_a10_ip_and_port_80():
    assert d.decode_a10("ABMIGEAKFAAA") == {
        "ip": "10.100.200.1", "port": 80, "format": "a10-sto-id"}


def test_a10_ip_only():
    r = d.decode_a10("ABMIGEAK")
    assert r["ip"] == "10.100.200.1" and r["port"] is None


def test_a10_rejects_non_alphabet():
    try:
        d.decode_a10("ZZZZZZZZ")  # Z is outside A-P
        assert False, "should reject"
    except ValueError:
        pass


# --- HAProxy -----------------------------------------------------------------
def test_haproxy_insert():
    assert d.decode_haproxy("web01") == {"label": "web01", "format": "haproxy-insert"}


def test_haproxy_prefix():
    r = d.decode_haproxy("web01~a1b2c3d4e5f60718")
    assert r["label"] == "web01" and r["format"] == "haproxy-prefix"


# --- Tomcat jvmRoute ---------------------------------------------------------
def test_jvmroute():
    r = d.decode_jvmroute("A1B2C3D4E5F6A1B2C3D4E5F6.node2")
    assert r["label"] == "node2" and r["format"] == "tomcat-jvmroute"


# --- Radware Alteon ----------------------------------------------------------
def test_alteon_hex_ip():
    # attested form: C0804F0E -> 192.128.79.14
    assert d.decode_alteon("C0804F0E") == {
        "ip": "192.128.79.14", "port": None, "format": "alteon-hex-ip"}


def test_alteon_insert_layout():
    # synthetic 28-char insert: VIP=192.168.1.10, CIP=10.0.0.5, RPORT=0x01bb(443)
    val = "C0A8010A" + "0A000005" + "01BB" + "DEADBEEF"
    r = d.decode_alteon(val)
    assert r["ip"] == "192.168.1.10" and r["port"] == 443
    assert r["extra"]["client_ip"] == "10.0.0.5"


# --- detection ---------------------------------------------------------------
def test_detect_vendor():
    assert d.detect_vendor("NSC_x", "deadbeef") == "netscaler"
    assert d.detect_vendor("BIGipServerp", "1.2.0000") == "f5"
    assert d.detect_vendor("sto-id", "ABMIGEAK") == "a10"
    assert d.detect_vendor("JSESSIONID", "ABC123.node2") == "jvmroute"
    assert d.detect_vendor("SRV", "web01~a1b2c3d4e5f60718") == "haproxy"
    assert d.detect_vendor("sessionid", "whatever") is None


def test_netscaler_reserved_cookies_not_decoded():
    # NSC_AAAC / NSC_TMAS etc. are Gateway/AAA/system cookies, NOT LB persistence.
    # They must not auto-decode to a bogus backend IP.
    assert d.detect_vendor("NSC_AAAC", "deadbeefdeadbeefdeadbeef") is None
    assert d.detect_vendor("NSC_TMAS", "abcdef") is None
    # a genuine persistence-cookie name still resolves to netscaler
    assert d.detect_vendor("NSC_MC_WT_FUJT_IUUQ", "ffffffff") == "netscaler"


# --- security: terminal-escape neutralisation --------------------------------
def test_safe_escapes_control_bytes():
    out = d.safe("NSC_\x1b[31m\x07PWN")
    assert "\x1b" not in out and "\x07" not in out
    assert out == "NSC_\\x1b[31m\\x07PWN"


# --- fingerprint map ---------------------------------------------------------
def test_fingerprint_opaque_names():
    pairs = d.all_cookie_pairs(["Set-Cookie: AWSALB=xxxx; Path=/",
                                "Set-Cookie: incap_ses_123_456=yyyy"])
    names = {n for n, _ in pairs}
    assert "AWSALB" in names and "incap_ses_123_456" in names
    hits = {}
    for n, _ in pairs:
        for rx, tech, dec in d.FINGERPRINTS:
            if rx.search(n):
                hits[n] = tech
                break
    assert "AWS" in hits["AWSALB"]
    assert "Imperva" in hits["incap_ses_123_456"] or "Incapsula" in hits["incap_ses_123_456"]
