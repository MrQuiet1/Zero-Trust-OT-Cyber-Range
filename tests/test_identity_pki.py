"""Machine identity (real X.509 hierarchy) and phishing-resistant FIDO2 authentication."""
import base64

from cyberrange.identity import Directory
from cyberrange.pki import PKI, batch_digest
from cyberrange.policy import PAM_ORIGIN, PAM_RP_ID


def test_certificate_chain_validation():
    pki = PKI()
    gw = pki.issue("egw-test-01", pki.ot_ca, 365)
    assert pki.verify_chain(gw.cert, pki.ot_ca)[0]
    rogue = pki.self_signed("egw-test-01")
    ok, why = pki.verify_chain(rogue.cert, pki.ot_ca)
    assert not ok and "issuer" in why
    pki.revoke(gw)
    ok, why = pki.verify_chain(gw.cert, pki.ot_ca)
    assert not ok and "revoked" in why


def test_signed_batch_verifies_and_tampering_is_detected():
    pki = PKI()
    gw = pki.issue("egw-test-02", pki.ot_ca, 365)
    batch = {"gateway_id": gw.cn, "seq": 1, "records": [{"value": 3.2}]}
    sig = gw.sign(batch_digest(batch))
    assert PKI.verify_signature(gw.cert, batch_digest(batch), sig)
    batch["records"][0]["value"] = 4.1
    assert not PKI.verify_signature(gw.cert, batch_digest(batch), sig)


def test_fido2_assertion_is_origin_bound():
    d = Directory()
    user = d.users["controls.engineer01"]
    ch = d.issue_challenge(user.username, PAM_RP_ID, PAM_ORIGIN)
    ok, why = d.verify_assertion(user.username, ch, user.key.get_assertion(PAM_RP_ID, d.client_data(ch, PAM_ORIGIN)))
    assert ok, why
    # adversary-in-the-middle: the browser reports the phishing origin, the key signs over it
    ch = d.issue_challenge(user.username, PAM_RP_ID, PAM_ORIGIN)
    phish = d.client_data(ch, "https://pam-automation.login-check.example")
    ok, why = d.verify_assertion(user.username, ch, user.key.get_assertion(PAM_RP_ID, phish))
    assert not ok and "origin mismatch" in why
    # a challenge can be used only once
    ok, why = d.verify_assertion(user.username, ch, user.key.get_assertion(PAM_RP_ID, phish))
    assert not ok and "replayed" in why


def test_password_only_login_is_never_accepted():
    ok, why = Directory().password_login("controls.engineer01", "correct horse battery staple")
    assert not ok and "FIDO2" in why
