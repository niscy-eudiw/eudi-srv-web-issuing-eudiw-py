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
"""Tests for localized ``display`` entries in the issuer metadata configuration.

OpenID4VCI 1.0 (section 12.2.4, appendix B.2) allows only one display object
per language identifier. Code in this service and in the frontend reads
``display[0]``, so the English entry must stay first.
"""

import json
from pathlib import Path

import pytest

METADATA_DIR = Path(__file__).resolve().parent.parent / "app" / "metadata_config"
CREDENTIALS_DIR = METADATA_DIR / "credentials_supported"
EXPECTED_LOCALES = ["en", "el", "pt-PT"]


def _load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _locales(display):
    return [entry.get("locale") for entry in display]


def _pid_mdoc():
    return _load(CREDENTIALS_DIR / "pid_mdoc.json")["eu.europa.ec.eudi.pid_mdoc"]


def test_issuer_display_is_localized_with_english_first():
    display = _load(METADATA_DIR / "metadata_config.json")["display"]
    assert _locales(display) == EXPECTED_LOCALES
    assert all(entry["name"] for entry in display)


def test_pid_mdoc_credential_display_is_localized_with_english_first():
    display = _pid_mdoc()["credential_metadata"]["display"]
    assert _locales(display) == EXPECTED_LOCALES
    assert all(entry["name"] for entry in display)


def test_pid_mdoc_every_claim_display_is_localized():
    claims = _pid_mdoc()["credential_metadata"]["claims"]
    with_display = [c for c in claims if "display" in c]
    assert with_display
    for claim in with_display:
        assert _locales(claim["display"]) == EXPECTED_LOCALES, claim["path"]
        assert all(entry["name"] for entry in claim["display"]), claim["path"]


@pytest.mark.parametrize("path", sorted(CREDENTIALS_DIR.glob("*.json")), ids=lambda p: p.name)
def test_display_locales_are_unique(path):
    for config_id, config in _load(path).items():
        meta = config.get("credential_metadata", {})
        arrays = [meta.get("display", [])]
        arrays += [c.get("display", []) for c in meta.get("claims", [])]
        for display in arrays:
            locales = _locales(display)
            assert len(locales) == len(set(locales)), (config_id, locales)
