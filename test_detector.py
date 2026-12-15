"""Run:  python -m pytest tests/ -v   (or: python -m unittest discover)

live_checks=False keeps these tests fast and deterministic (no network).
The live RDAP / urlscan checks are exercised manually, not in CI.
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from detector import analyze_url, extract_urls, find_brand_impersonation  # noqa: E402


def test_extracts_link_from_full_sms():
    sms = ("Dear customer, your SBI KYC is pending, visit "
           "http://sbi.kyc-update.verify-user.xyz/login urgently.")
    assert extract_urls(sms) == ["http://sbi.kyc-update.verify-user.xyz/login"]


def test_safe_official_link_is_safe():
    r = analyze_url("https://www.sbi.co.in", live_checks=False)
    assert r["risk_score"] <= 25 and r["verdict"] == "Safe to Open"
    assert r["parsed_components"]["main_domain"] == "sbi.co.in"


def test_shortened_link_is_suspicious():
    r = analyze_url("https://bit.ly/verify-kyc-urgent", live_checks=False)
    assert 26 <= r["risk_score"] <= 60


def test_fake_kyc_link_is_danger():
    r = analyze_url("http://sbi.kyc-update.verify-user.xyz/login?urgent=1", live_checks=False)
    assert r["risk_score"] >= 61 and r["verdict"] == "Danger: Likely Scam"


def test_ip_link_is_danger():
    r = analyze_url("http://192.168.1.10/login", live_checks=False)
    assert r["risk_score"] >= 61


# --- Brand impersonation: the kotak.co.dev fix (30 Nov 2026) --------------
def test_kotak_co_dev_is_danger_not_safe():
    """kotak.co.dev uses Kotak's name but is owned by co.dev, not kotak.com."""
    r = analyze_url("https://kotak.co.dev", live_checks=False)
    assert r["risk_score"] >= 61 and r["verdict"] == "Danger: Likely Scam"
    assert r["parsed_components"]["main_domain"] == "co.dev"
    names = [c["rule_name"] for c in r["checks"] if not c["passed"]]
    assert any("Impersonation" in n for n in names)


def test_real_kotak_com_is_safe():
    r = analyze_url("https://kotak.com", live_checks=False)
    assert r["risk_score"] <= 25 and r["verdict"] == "Safe to Open"


def test_hdfc_impersonation_is_danger():
    r = analyze_url("https://hdfc-kyc.verify-now.top/login", live_checks=False)
    assert r["risk_score"] >= 61


def test_official_subdomain_is_safe():
    # A subdomain of the official site is fine.
    assert find_brand_impersonation("onlinesbi.sbi.co.in", "sbi.co.in") is None
    assert find_brand_impersonation("kotak.co.dev", "co.dev") is not None
