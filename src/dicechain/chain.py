"""DICE attestation chains: layer records, CDI derivation, chain linkage,
truncation detection, nonce binding and the attestation stage machine.

An attestation walks ``received -> parsed -> linked -> derived -> verified``
and a failed stage leaves the session at the stage it already reached.
"""

from __future__ import annotations

import copy
import hashlib
import re

STAGES = ("received", "parsed", "linked", "derived", "verified")
DEFAULT_LABEL = "dice"

_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_HEX = re.compile(r"[0-9a-f]+\Z")
_LAYER_ID = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\Z")
LAYER_FIELDS = {"id", "fwid", "parent", "cdi", "nonce", "label"}


def _hex_bytes(value, what, size=None):
    if not isinstance(value, str) or not value or not _HEX.match(value):
        raise ValueError("%s must be lowercase hex" % what)
    if len(value) % 2:
        raise ValueError("%s must contain whole bytes" % what)
    if size is not None and len(value) != size * 2:
        raise ValueError("%s must be %d bytes" % (what, size))
    return bytes.fromhex(value)


def _label(value):
    if not isinstance(value, str) or not value:
        raise ValueError("derivation label must be a non-empty string")
    return value


def parse_layer(layer):
    """Validate one DICE layer record."""
    if not isinstance(layer, dict):
        raise ValueError("layer must be a mapping")
    if set(layer) - LAYER_FIELDS:
        raise ValueError("layer has unknown fields")
    identifier = layer.get("id")
    if not isinstance(identifier, str) or not _LAYER_ID.match(identifier):
        raise ValueError("malformed layer id: %r" % (identifier,))
    fwid = layer.get("fwid")
    if not isinstance(fwid, str) or not _HEX64.match(fwid):
        raise ValueError("layer firmware id must be 32 lowercase hex bytes")
    parent = layer.get("parent")
    if parent is not None:
        if not isinstance(parent, str) or not _LAYER_ID.match(parent):
            raise ValueError("malformed parent id: %r" % (parent,))
    cdi = layer.get("cdi")
    if not isinstance(cdi, str) or not _HEX64.match(cdi):
        raise ValueError("layer CDI must be 32 lowercase hex bytes")
    nonce = layer.get("nonce")
    if nonce is not None:
        _hex_bytes(nonce, "layer nonce")
    label = layer.get("label", DEFAULT_LABEL)
    _label(label)
    return {
        "id": identifier,
        "fwid": fwid,
        "parent": parent,
        "cdi": cdi,
        "nonce": nonce,
        "label": label,
    }


def parse_chain(chain):
    """Validate the shape of a DICE chain."""
    if not isinstance(chain, (list, tuple)) or not chain:
        raise ValueError("a DICE chain needs at least one layer")
    layers = [parse_layer(item) for item in chain]
    identifiers = [layer["id"] for layer in layers]
    if len(set(identifiers)) != len(identifiers):
        raise ValueError("duplicate layer id")
    return layers


def link_chain(chain):
    """Validate parent linkage and refuse truncated chains."""
    layers = parse_chain(chain)
    for index, layer in enumerate(layers):
        if index == 0:
            if layer["parent"] is not None:
                raise ValueError("chain head must have an empty parent")
            continue
        expected = layers[index - 1]["id"]
        if layer["parent"] != expected:
            raise ValueError(
                "layer %s must name parent %s" % (layer["id"], expected)
            )
    return layers


def derive_cdi(secret, fwid, label=DEFAULT_LABEL):
    """Derive the next CDI from the previous secret and a firmware id.

    The label, the previous secret and the current firmware id are hashed in
    that order as raw bytes -- the firmware id is never fed in as hex text.
    """
    secret_bytes = _hex_bytes(secret, "CDI secret")
    fwid_bytes = _hex_bytes(fwid, "firmware id", 32)
    material = _label(label).encode("utf-8") + secret_bytes + fwid_bytes
    return hashlib.sha256(material).hexdigest()


def verify_chain(chain, secret):
    """Recompute every CDI along a DICE chain, root and leaf included."""
    layers = link_chain(chain)
    current = derive_cdi(secret, layers[0]["fwid"], layers[0]["label"])
    if current != layers[0]["cdi"]:
        raise ValueError("CDI of layer %s does not match" % layers[0]["id"])
    for index in range(1, len(layers)):
        layer = layers[index]
        current = derive_cdi(current, layer["fwid"], layer["label"])
        if current != layer["cdi"]:
            raise ValueError("CDI of layer %s does not match" % layer["id"])
    return {"layers": len(layers), "leaf_cdi": current}


def open_chain(chain, secret, nonce):
    """Open an attestation session in the received stage."""
    if not isinstance(chain, (list, tuple)):
        raise ValueError("chain must be a sequence")
    _hex_bytes(secret, "CDI secret")
    _hex_bytes(nonce, "attestation nonce")
    return {
        "stage": "received",
        "chain": copy.deepcopy(list(chain)),
        "secret": secret,
        "nonce": nonce,
        "layers": None,
        "derived": None,
        "verified": False,
    }


def advance_chain(session, stage, payload=None):
    """Return a new attestation session moved exactly one stage forward."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live attestation")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError("attestation stages advance one step at a time")
    state = copy.deepcopy(session)
    if stage == "parsed":
        if payload is not None:
            raise ValueError("parsing takes no payload")
        state["layers"] = parse_chain(state["chain"])
    elif stage == "linked":
        if payload is not None:
            raise ValueError("linking takes no payload")
        state["layers"] = link_chain(state["layers"])
    elif stage == "derived":
        if payload is not None:
            raise ValueError("derivation takes no payload")
        derived = []
        previous = state["secret"]
        for layer in state["layers"]:
            previous = derive_cdi(previous, layer["fwid"], layer["label"])
            derived.append(previous)
        state["derived"] = derived
    else:
        if payload is not None:
            raise ValueError("verification takes no payload")
        if state["derived"] is None:
            raise ValueError("CDIs must be derived first")
        verify_chain(state["layers"], state["secret"])
        leaf = state["layers"][-1]
        if leaf["nonce"] is None:
            raise ValueError("leaf layer carries no nonce")
        if _hex_bytes(leaf["nonce"], "leaf nonce") != _hex_bytes(
            state["nonce"], "attestation nonce"
        ):
            raise ValueError("leaf nonce does not match the challenge")
        state["verified"] = True
    state["stage"] = stage
    return state


def verify_attestation(chain, secret, nonce):
    """Run the whole DICE attestation pipeline in one call."""
    session = open_chain(chain, secret, nonce)
    session = advance_chain(session, "parsed")
    session = advance_chain(session, "linked")
    session = advance_chain(session, "derived")
    session = advance_chain(session, "verified")
    return {
        "verified": True,
        "layers": len(session["layers"]),
        "leaf_cdi": session["derived"][-1],
        "nonce": session["nonce"],
        "ids": [layer["id"] for layer in session["layers"]],
    }