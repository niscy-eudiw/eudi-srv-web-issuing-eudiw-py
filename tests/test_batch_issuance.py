###############################################################################
# Copyright (c) 2026 European Commission
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
###############################################################################
"""Batch credential requests: key attestations verified once, status entries
reserved in one call, credentials in the order of the holder keys; plus the
caches of parsed keys and trust validator answers."""

import base64
import datetime
import time
from unittest.mock import MagicMock, patch

import pytest
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.services import auth_server, credential_issuance as ci, dynamic_formatter, formatters, revocation_status, trust
from app.services.auth_server import StatusCheckError
from app.services.revocation_status import StatusEntryBatch, StatusReservationError
from config_helpers import patch_configuration
from proof_helpers import c_nonce, p256_jwk, proof_config, proof_jwt

CONFIG_ID = "eu.europa.ec.eudi.pid_mdoc"


def _response(status=200, body=None):
    response = MagicMock(status_code=status)
    response.json.return_value = body if body is not None else {}
    response.text = ""
    return response


@pytest.fixture
def metadata():
    configs = {
        CONFIG_ID: {
            "issuer_config": {"validity": 30},
            "credential_metadata": {
                "credential_reuse_policy": {"options": [{"details": ["once_only"], "batch_size": 10}]}
            },
        }
    }
    with patch.dict(
        "app.services.credential_issuance.oidc_metadata", {"credential_configurations_supported": configs}, clear=True
    ):
        yield configs


@pytest.fixture
def sessions():
    manager = MagicMock()
    manager.add_key_storage_status.return_value = 0
    manager.get_session.return_value = MagicMock(frontend_id="fe1")
    with patch.object(ci, "session_manager", manager):
        yield manager


@pytest.fixture
def issue():
    with patch.object(ci, "issue_credentials_for_session", return_value={"credentials": []}) as mock:
        yield mock


def _ka_claims(jwks, idx):
    with patch_configuration(proof_config()):
        nonce = c_nonce()
    return {
        "attested_keys": jwks,
        "nonce": nonce,
        "key_storage_status": {"exp": int(time.time()) + 3600, "status": {"status_list": {"idx": idx, "uri": "u"}}},
    }


def _distinct_proofs(keys):
    """One JWT proof per key, each with its own key attestation ``ka<i>``."""
    return [
        proof_jwt(k, include_jwk=False, header_extra={"key_attestation": f"ka{i}"})[0] for i, (k, _) in enumerate(keys)
    ]


def _issued_keys(issue):
    return [proof["attestation"] for proof in issue.call_args.args[1]["proofs"]]


class TestKeyAttestationsOfARequest:
    def test_repeated_attestation_is_verified_once_and_its_keys_issued_once(self, metadata, sessions, issue):
        keys = [p256_jwk() for _ in range(3)]
        claims = _ka_claims([j for _, j in keys], 1)
        with patch_configuration({"status_validator": {"enabled": False}, **proof_config()}), patch.object(
            ci, "decode_verify_attestation", return_value=claims
        ) as verify:
            proofs = [proof_jwt(k, include_jwk=False, header_extra={"key_attestation": "ka.jwt"})[0] for k, _ in keys]
            result = ci.generate_credentials({"credential_configuration_id": CONFIG_ID, "proofs": {"jwt": proofs}}, "s1")

        assert "error" not in result
        verify.assert_called_once_with("ka.jwt")
        sessions.add_key_storage_status.assert_called_once()
        assert _issued_keys(issue) == [ci._holder_key(j) for _, j in keys]

    def test_distinct_attestations_share_one_status_call_and_keep_proof_order(self, metadata, sessions, issue):
        keys = [p256_jwk() for _ in range(3)]
        claims = {f"ka{i}": _ka_claims([j], i) for i, (_, j) in enumerate(keys)}
        config = {"status_validator": {"enabled": True, "url": "https://status.test/status"}, **proof_config()}
        with patch_configuration(config), patch.object(
            ci, "decode_verify_attestation", side_effect=lambda ka, check_status=True: claims[ka]
        ) as verify, patch.object(ci, "check_status_list_revocations", return_value=[False] * 3) as batch, patch.object(
            ci, "check_status_list_revocation"
        ) as single:
            proofs = _distinct_proofs(keys)
            result = ci.generate_credentials({"credential_configuration_id": CONFIG_ID, "proofs": {"jwt": proofs}}, "s1")

        assert "error" not in result
        assert [c.kwargs for c in verify.call_args_list] == [{"check_status": False}] * 3
        batch.assert_called_once_with("https://status.test/status", [{"idx": i, "uri": "u"} for i in range(3)])
        single.assert_not_called()
        assert _issued_keys(issue) == [ci._holder_key(j) for _, j in keys]

    @pytest.mark.parametrize(
        ("verdicts", "message"),
        [([False, True], "Key Attestation is revoked"), (StatusCheckError("down"), "could not be verified")],
    )
    def test_one_revoked_or_unverifiable_attestation_fails_the_request(self, metadata, sessions, issue, verdicts, message):
        keys = [p256_jwk() for _ in range(2)]
        claims = {f"ka{i}": _ka_claims([j], i) for i, (_, j) in enumerate(keys)}
        config = {"status_validator": {"enabled": True, "url": "https://status.test/status"}, **proof_config()}
        batch = {"side_effect": verdicts} if isinstance(verdicts, Exception) else {"return_value": verdicts}
        with patch_configuration(config), patch.object(
            ci, "decode_verify_attestation", side_effect=lambda ka, check_status=True: claims[ka]
        ), patch.object(ci, "check_status_list_revocations", **batch):
            proofs = _distinct_proofs(keys)
            result = ci.generate_credentials({"credential_configuration_id": CONFIG_ID, "proofs": {"jwt": proofs}}, "s1")

        assert result["error"] == "invalid_proof" and message in result["error_description"]
        assert not issue.called

    def test_attestations_in_lists_both_proof_types(self):
        token, _ = proof_jwt(include_jwk=False, nonce=None, header_extra={"key_attestation": "ka-header"})
        request = {"proofs": {"jwt": [token, "not-a-jwt"], "attestation": ["ka-proof", "ka-proof"]}}
        assert ci._attestations_in(request) == {"ka-header", "ka-proof"}
        assert ci._attestations_in({"proof": {"proof_type": "attestation", "attestation": "ka"}}) == set()


class TestBatchStatusCheck:
    URL = "https://status.test/status"
    ENTRIES = [{"idx": 1, "uri": "a"}, {"idx": 2, "uri": "b"}]

    def test_results_matched_by_index(self):
        body = {"results": [{"index": 1, "valid": False}, {"index": 0, "valid": True}]}
        with patch.object(auth_server.HTTP, "post", return_value=_response(body=body)) as post:
            assert auth_server.check_status_list_revocations(self.URL, self.ENTRIES) == [False, True]
        checks = post.call_args.kwargs["json"]["checks"]
        assert [(c["idx"], c["uri"]) for c in checks] == [(1, "a"), (2, "b")]

    @pytest.mark.parametrize(
        ("response", "message"),
        [
            (_response(body={"results": [{"index": 0, "valid": True}, {"index": 1, "error": "502"}]}), "error for b"),
            (_response(body={"results": [{"index": 0, "valid": True}]}), "no verdict for 1 of 2"),
            (_response(502, body={"error": "bad gateway"}), "HTTP 502"),
            (requests.ConnectionError("refused"), "unreachable"),
        ],
    )
    def test_fails_closed(self, response, message):
        kwargs = {"side_effect": response} if isinstance(response, Exception) else {"return_value": response}
        with patch.object(auth_server.HTTP, "post", **kwargs), pytest.raises(StatusCheckError, match=message):
            auth_server.check_status_list_revocations(self.URL, self.ENTRIES)


@pytest.fixture
def revocation_config():
    with patch_configuration({"revocation": {"enabled": True, "api_key": "k", "take_batch_url": "https://sl.test/take/batch"}}):
        yield


@pytest.mark.usefixtures("revocation_config")
class TestStatusEntryBatch:
    ITEMS = [{"status_list": {"idx": i, "uri": "l"}} for i in range(3)]

    def test_one_reservation_handed_out_in_order(self):
        with patch.object(revocation_status.HTTP, "post", return_value=_response(body={"items": list(self.ITEMS)})) as post:
            batch = StatusEntryBatch(3)
            taken = [batch.take("pid", "FC", "2030-01-01") for _ in range(3)]

        post.assert_called_once()
        assert post.call_args.args[0] == "https://sl.test/take/batch"
        assert post.call_args.kwargs["json"] == {"doctype": "pid", "country": "FC", "expiry_date": "2030-01-01", "count": 3}
        assert post.call_args.kwargs["headers"]["X-Api-Key"] == "k"
        assert taken == self.ITEMS

    def test_other_parameters_reserve_the_rest_separately(self):
        responses = [_response(body={"items": self.ITEMS[:2]}), _response(body={"items": self.ITEMS[2:]})]
        with patch.object(revocation_status.HTTP, "post", side_effect=responses) as post:
            batch = StatusEntryBatch(2)
            batch.take("pid", "FC", "2030-01-01")
            batch.take("pid", "FC", "2030-01-02")
        assert [c.kwargs["json"]["count"] for c in post.call_args_list] == [2, 1]

    @pytest.mark.parametrize(
        ("response", "message"),
        [
            (_response(503), "HTTP 503"),
            (_response(body={"items": [{}]}), "no 3 entries"),
            (_response(body={"error": "x"}), "no 3 entries"),
            (requests.ConnectionError("refused"), "unreachable"),
        ],
    )
    def test_failed_reservation_raises(self, response, message):
        kwargs = {"side_effect": response} if isinstance(response, Exception) else {"return_value": response}
        with patch.object(revocation_status.HTTP, "post", **kwargs), pytest.raises(StatusReservationError, match=message):
            StatusEntryBatch(3).take("pid", "FC", "2030-01-01")

    def test_record_writes_the_entries_handed_out_once(self):
        batch = StatusEntryBatch(2)
        batch.issued("pid", {"status_list": {"idx": 0}})
        batch.issued("pid", {"status_list": {"idx": 1}})
        with patch.object(revocation_status, "record_issued_statuses") as record:
            batch.record("s1")
            batch.record("s1")
        record.assert_called_once_with("s1", [("pid", {"status_list": {"idx": 0}}), ("pid", {"status_list": {"idx": 1}})])


class TestCredentialCreation:
    def test_payload_built_once_and_one_batch_for_all_keys(self):
        session = MagicMock(country="FC")
        payload = ({"ns": {"family_name": "Doe"}}, {"doctype": "pid"})
        request = {"credential_configuration_id": CONFIG_ID, "proofs": [{"attestation": f"key{i}"} for i in range(3)]}
        metadata = {"credential_configurations_supported": {CONFIG_ID: {"format": "mso_mdoc"}}}
        with patch.dict(dynamic_formatter.oidc_metadata, metadata, clear=True), patch.object(
            dynamic_formatter.session_manager, "get_session", return_value=session
        ), patch.object(dynamic_formatter, "formatter", return_value=payload) as build, patch.object(
            dynamic_formatter, "mdocFormatter", side_effect=lambda **kw: f"mdoc-{kw['device_publickey']}"
        ) as sign, patch.object(StatusEntryBatch, "record") as record:
            result = dynamic_formatter.credentialCreation(request, {"family_name": "Doe"}, "FC", "s1")

        assert [c["credential"] for c in result["credentials"]] == ["mdoc-key0", "mdoc-key1", "mdoc-key2"]
        build.assert_called_once()
        batches = {id(c.kwargs["status_entries"]) for c in sign.call_args_list}
        assert len(batches) == 1
        # Each credential gets its own copy of the payload.
        assert len({id(c.kwargs["data"]) for c in sign.call_args_list}) == 3
        record.assert_called_once_with("s1")

    def test_failed_reservation_denies_the_request(self, metadata, sessions):
        token, _ = proof_jwt(nonce=None)
        with patch_configuration({"status_validator": {"enabled": False}, **proof_config()}), patch.object(
            ci, "issue_credentials_for_session", side_effect=StatusReservationError("HTTP 503")
        ), patch.object(ci, "_nonce_required", return_value=False):
            result = ci.generate_credentials({"credential_configuration_id": CONFIG_ID, "proofs": {"jwt": [token]}}, "s1")
        assert result["error"] == "credential_request_denied"


class TestParsedKeys:
    def test_nonce_key_parsed_once(self):
        with patch_configuration(proof_config()), patch.object(
            ci.jwk.JWK, "from_pem", wraps=ci.jwk.JWK.from_pem
        ) as parse:
            for _ in range(3):
                ci.verify_c_nonce(c_nonce())
        assert parse.call_count == 1

    def test_replaced_nonce_key_is_used(self):
        with patch_configuration(proof_config()):
            first = c_nonce()
        replacement = ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        config = proof_config()
        config["keys"] = {**config["keys"], "nonce_key": replacement}
        with patch_configuration(config):
            with pytest.raises(ci.InvalidNonceError):
                ci.verify_c_nonce(first)

    def test_signing_key_parsed_once(self):
        pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        entry = {"private_key": pem, "private_key_password": None}
        with patch.object(formatters, "_country_key_entry", return_value=entry), patch.object(
            formatters.serialization, "load_pem_private_key", wraps=serialization.load_pem_private_key
        ) as parse:
            assert formatters.load_country_signing_key("FC") is formatters.load_country_signing_key("FC")
        assert parse.call_count == 1


def _chain(days=30):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "leaf")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=days))
        .sign(key, hashes.SHA256())
    )
    return [base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()], cert


class TestTrustAnswerCache:
    URL = "https://trust.test/trust"

    def _ask(self, chain, context="KeyAttestation"):
        return trust.call_trust_validator(self.URL, chain, context)

    def test_trusted_answer_reused(self):
        chain, _ = _chain()
        with patch.object(trust.HTTP, "post", return_value=_response(body={"trusted": True})) as post:
            assert self._ask(chain) and self._ask(chain)
            self._ask(chain, "WalletProviderAttestation")
        assert post.call_count == 2

    def test_rejection_not_cached(self):
        chain, _ = _chain()
        with patch.object(trust.HTTP, "post", return_value=_response(body={"trusted": False})) as post:
            assert not self._ask(chain) and not self._ask(chain)
        assert post.call_count == 2

    def test_expiry_and_leaf_cap(self):
        chain, cert = _chain(days=1)
        not_after = cert.not_valid_after_utc.timestamp()
        now = [not_after - 100]
        with patch.object(trust.HTTP, "post", return_value=_response(body={"trusted": True})) as post, patch.object(
            trust.time, "time", lambda: now[0]
        ):
            self._ask(chain)
            now[0] += 99
            self._ask(chain)
            now[0] += 2  # past the leaf's expiry, before the 300 s TTL
            self._ask(chain)
        assert post.call_count == 2

    def test_disabled_with_zero_ttl(self):
        chain, _ = _chain()
        with patch_configuration({"trust_validator": {"cache_ttl": 0}}), patch.object(
            trust.HTTP, "post", return_value=_response(body={"trusted": True})
        ) as post:
            self._ask(chain)
            self._ask(chain)
        assert post.call_count == 2

    def test_unreadable_leaf_not_cached(self):
        with patch.object(trust.HTTP, "post", return_value=_response(body={"trusted": True})) as post:
            self._ask(["bm90IGEgY2VydA=="])
            self._ask(["bm90IGEgY2VydA=="])
        assert post.call_count == 2
