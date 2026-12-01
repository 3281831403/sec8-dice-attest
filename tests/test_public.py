"""Public contract tests for DICE attestation chains."""

from __future__ import annotations

import hashlib

import pytest

from dicechain import (
    advance_chain,
    derive_cdi,
    link_chain,
    open_chain,
    parse_chain,
    parse_layer,
    verify_attestation,
    verify_chain,
)

SECRET = "a1" * 32
FWID0 = "11" * 32
FWID1 = "22" * 32
FWID2 = "33" * 32
NONCE = "aabb"


def _kdf(secret_hex, fwid_hex, label="dice"):
    return hashlib.sha256(
        label.encode("utf-8") + bytes.fromhex(secret_hex) + bytes.fromhex(fwid_hex)
    ).hexdigest()


def make_chain():
    cdi0 = _kdf(SECRET, FWID0)
    cdi1 = _kdf(cdi0, FWID1)
    cdi2 = _kdf(cdi1, FWID2)
    return [
        {"id": "boot-rom", "fwid": FWID0, "parent": None, "cdi": cdi0},
        {"id": "bootloader", "fwid": FWID1, "parent": "boot-rom", "cdi": cdi1},
        {"id": "kernel", "fwid": FWID2, "parent": "bootloader", "cdi": cdi2, "nonce": NONCE},
    ]


def test_layer_records_are_pinned() -> None:
    layer = parse_layer(
        {"id": "boot-rom", "fwid": FWID0, "parent": None, "cdi": FWID0, "nonce": NONCE}
    )
    assert layer["id"] == "boot-rom"
    assert layer["label"] == "dice"
    for bad in (
        {"id": "Boot-ROM", "fwid": FWID0, "parent": None, "cdi": FWID0},
        {"id": "boot_rom", "fwid": FWID0, "parent": None, "cdi": FWID0},
        {"id": "boot-rom", "fwid": "AA" * 32, "parent": None, "cdi": FWID0},
        {"id": "boot-rom", "fwid": "11" * 31, "parent": None, "cdi": FWID0},
        {"id": "boot-rom", "fwid": FWID0, "parent": None, "cdi": FWID0, "extra": 1},
        {"id": "boot-rom", "fwid": FWID0, "parent": None, "cdi": FWID0, "nonce": "a"},
    ):
        with pytest.raises(ValueError):
            parse_layer(bad)


def test_chain_shape_and_linkage() -> None:
    chain = make_chain()
    assert len(parse_chain(chain)) == 3
    assert len(link_chain(chain)) == 3
    duplicate = [chain[0], {**chain[1], "id": "boot-rom"}]
    with pytest.raises(ValueError):
        parse_chain(duplicate)
    broken = make_chain()
    broken[1]["parent"] = "something-else"
    with pytest.raises(ValueError):
        link_chain(broken)
    truncated = make_chain()[1:]
    with pytest.raises(ValueError):
        link_chain(truncated)
    with pytest.raises(ValueError):
        link_chain([])


def test_cdi_derivation_formula() -> None:
    assert derive_cdi(SECRET, FWID0) == _kdf(SECRET, FWID0)
    assert derive_cdi(SECRET, FWID0, "dice-secure") == _kdf(
        SECRET, FWID0, "dice-secure"
    )
    cdi0 = _kdf(SECRET, FWID0)
    assert derive_cdi(cdi0, FWID1) == _kdf(cdi0, FWID1)
    with pytest.raises(ValueError):
        derive_cdi(SECRET, FWID0, "")
    with pytest.raises(ValueError):
        derive_cdi("zz", FWID0)


def test_chain_verification_detects_tampering() -> None:
    chain = make_chain()
    result = verify_chain(chain, SECRET)
    assert result["layers"] == 3
    assert result["leaf_cdi"] == chain[-1]["cdi"]
    root_bad = make_chain()
    root_bad[0]["cdi"] = "00" * 32
    with pytest.raises(ValueError):
        verify_chain(root_bad, SECRET)
    middle_bad = make_chain()
    middle_bad[1]["fwid"] = "44" * 32
    with pytest.raises(ValueError):
        verify_chain(middle_bad, SECRET)
    leaf_bad = make_chain()
    leaf_bad[2]["cdi"] = "00" * 32
    with pytest.raises(ValueError):
        verify_chain(leaf_bad, SECRET)
    with pytest.raises(ValueError):
        verify_chain(make_chain(), "b2" * 32)


def test_attestation_pipeline_is_ordered_and_atomic() -> None:
    chain = make_chain()
    session = open_chain(chain, SECRET, NONCE)
    with pytest.raises(ValueError):
        advance_chain(session, "linked")
    parsed = advance_chain(session, "parsed")
    with pytest.raises(ValueError):
        advance_chain(parsed, "derived")
    linked = advance_chain(parsed, "linked")
    with pytest.raises(ValueError):
        advance_chain(linked, "verified")
    derived = advance_chain(linked, "derived")
    verified = advance_chain(derived, "verified")
    assert verified["verified"] is True
    assert session["stage"] == "received"
    assert session["layers"] is None
    result = verify_attestation(chain, SECRET, NONCE)
    assert result["verified"] is True
    assert result["layers"] == 3
    assert result["ids"] == ["boot-rom", "bootloader", "kernel"]
    assert result["leaf_cdi"] == chain[-1]["cdi"]
    with pytest.raises(ValueError):
        verify_attestation(chain, SECRET, "ccdd")
    with pytest.raises(ValueError):
        verify_attestation(chain, SECRET, NONCE.upper())