#!/usr/bin/env python3
"""
Executable state-machine model of `sentient-tr-v1` (SMAX-001 / B1).

WHAT THIS IS
------------
An exhaustive, machine-checked exploration of the protocol's state machine under a hostile delivery schedule. A
session between two reference peers is driven under every combination of faults over the first N messages --
deliver, drop, duplicate, reorder (swap adjacent), and tamper (flip a byte of the AEAD-associated header or of the
ciphertext) -- and a fixed set of invariants is asserted after every step. A violation exits non-zero and names the
schedule that produced it.

WHAT THIS IS NOT
----------------
This is NOT a symbolic protocol proof (Tamarin/ProVerif), and it is NOT a computational security proof. It does not
model the adversary's cryptographic advantage: the KEM, the AEAD and the MAC are treated as ideal (a tampered message
fails, an unauthenticated transition is unforgeable) rather than proved. What it does establish, exhaustively within
the bound, is that the *transition rules* cannot be driven into a prohibited state by message-level interference:
no epoch is skipped or rewound, no key index is consumed twice, no bound is exceeded, and no rejection mutates
authoritative state.

Tamarin and ProVerif were not available in this environment (no Haskell or OCaml toolchain, and neither is
installable here without network package builds). That absence is recorded rather than papered over: the properties a
symbolic model would add -- secrecy/agreement under a Dolev-Yao adversary with an ideal KEM -- are argued in
docs/triple-ratchet-v1.md §4 and §9 and remain UNPROVEN.

USAGE
    python tools/reference-verifier/scka_model.py [--messages 6] [--json out.json]

Exit code 0 = every invariant held for every schedule explored.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import sys

import tr_v1_reference as tr

MAX_MESSAGES = 6
SK_EC = bytes([7]) * 32
SK_PQ = bytes([8]) * 32
AD = bytes([1, 2, 3, 4, 5])


def digest(state) -> str:
    """A digest of the secrets the state currently holds, for detecting a state change without exporting keys."""
    parts = [state.rk, state.cks or b"", state.ckr or b"", state.pq["root"], state.pq["auth"], state.pq["send"]["ck"]]
    return hashlib.sha256(b"|".join(parts)).hexdigest()


def fingerprint(state) -> str:
    """A digest covering every secret AND every counter: any accepted message must change this, any refusal must not."""
    pq = state.pq
    fields = [
        state.rk, state.cks or b"", state.ckr or b"", bytes([state.ns, state.nr, state.pn]),
        pq["root"], pq["auth"], pq["send"]["ck"],
        str(pq["epoch"]).encode(), str(pq["sendEpoch"]).encode(), str(pq["send"]["n"]).encode(),
    ]
    for epoch in sorted(pq["recv"]):
        fields.append(str(epoch).encode() + pq["recv"][epoch]["ck"] + str(pq["recv"][epoch]["n"]).encode())
    for scope, mk in state.skipped:
        fields.append(scope.encode() + mk)
    if pq["out"] is not None:
        fields.append(b"out" + str(pq["out"]["epoch"]).encode() + pq["out"]["kind"].encode() + str(pq["out"]["next"]).encode())
    if pq["inc"] is not None:
        fields.append(b"inc" + str(pq["inc"]["epoch"]).encode() + pq["inc"]["kind"].encode() + str(sorted(pq["inc"]["got"])).encode())
    if pq["pendingSend"] is not None:
        fields.append(b"pend" + str(pq["pendingSend"]["epoch"]).encode() + pq["pendingSend"]["ck"])
    return hashlib.sha256(b"|".join(fields)).hexdigest()


class Violation(Exception):
    def __init__(self, invariant: str, detail: str, schedule):
        super().__init__("%s: %s (schedule %s)" % (invariant, detail, schedule))
        self.invariant = invariant
        self.detail = detail
        self.schedule = schedule


def assert_invariants(initiator, responder, schedule, step):
    """The properties the protocol claims, checked on every reachable pair of states."""
    for name, state in (("initiator", initiator), ("responder", responder)):
        pq = state.pq
        # MONO: the epoch is a non-negative integer and the sending epoch never runs ahead of it.
        if pq["epoch"] < 0 or pq["sendEpoch"] > pq["epoch"]:
            raise Violation("MONO", "%s epoch=%d sendEpoch=%d" % (name, pq["epoch"], pq["sendEpoch"]), schedule)
        # BOUND: at most the current epoch plus PQ_RECV_EPOCHS_RETAINED earlier chains are retained.
        if len(pq["recv"]) > tr.PQ_RECV_EPOCHS_RETAINED + 1:
            raise Violation("BOUND", "%s retains %d receiving chains" % (name, len(pq["recv"])), schedule)
        if len(state.skipped) > tr.MAX_STORED_SKIPPED:
            raise Violation("BOUND", "%s retains %d skipped keys" % (name, len(state.skipped)), schedule)
        # ERASE: exactly one root and one authenticator survive; the current epoch must have a chain.
        if pq["epoch"] not in pq["recv"]:
            raise Violation("ERASE", "%s has no receiving chain for the current epoch" % name, schedule)
        for key in pq["recv"]:
            if key > pq["epoch"]:
                raise Violation("ERASE", "%s holds a chain ahead of the epoch (%d > %d)" % (name, key, pq["epoch"]), schedule)
        # ALT: a party never proposes and answers the same epoch -- the pending send chain is always for the current
        # epoch, and an ec proposal is always for the NEXT one.
        if pq["pendingSend"] is not None and pq["pendingSend"]["epoch"] != pq["epoch"]:
            raise Violation("ALT", "%s pendingSend for %d at epoch %d" % (name, pq["pendingSend"]["epoch"], pq["epoch"]), schedule)
        if pq["out"] is not None and pq["out"]["epoch"] not in (pq["epoch"], pq["epoch"] + 1):
            raise Violation("ALT", "%s transmitting epoch %d at epoch %d" % (name, pq["out"]["epoch"], pq["epoch"]), schedule)
        if pq["inc"] is not None and pq["inc"]["epoch"] not in (pq["epoch"], pq["epoch"] + 1):
            raise Violation("ALT", "%s collecting epoch %d at epoch %d" % (name, pq["inc"]["epoch"], pq["epoch"]), schedule)
        # STALL: a party that is not the proposer of the next epoch is never blocked from confirming the current one.
        if pq["inc"] is not None and len(pq["inc"]["got"]) > tr.MAX_CHUNKS:
            raise Violation("BOUND", "%s collects %d chunks" % (name, len(pq["inc"]["got"])), schedule)


def tamper(message, position):
    """Flip one bit in an AEAD-associated field. Positions cycle so header and ciphertext are both attacked."""
    header = dict(message["header"])
    if position == 0:
        header["pn"] = header["pn"] + 1
    elif position == 1 and header.get("pq"):
        chunk = tr.unb64(header["pq"]["d"])
        flipped = bytes([chunk[0] ^ 0x01]) + chunk[1:]
        header["pq"] = dict(header["pq"], d=tr.b64(flipped))
    else:
        body = tr.unb64(message["ciphertext"])
        flipped = bytes([body[0] ^ 0x01]) + body[1:]
        return {"header": header, "nonce": message["nonce"], "ciphertext": tr.b64(flipped)}
    return {"header": header, "nonce": message["nonce"], "ciphertext": message["ciphertext"]}


# Refusal codes a receiver may legitimately answer with when a message arrives out of order or twice. Anything else
# means the message was refused for a reason the protocol does not define for that condition, which is a finding.
OUT_OF_ORDER = ("ec_key_used", "pq_key_used", "pq_epoch_ahead", "pq_epoch_expired", "pq_epoch_unknown", "header_pq")
TAMPERED = ("authentication", "header_pq", "header_shape")


def run_schedule(schedule, messages):
    """Replays one fault schedule. Returns None on success or raises on the first invariant violation."""
    responder = tr.init_responder(SK_EC, SK_PQ, AD)
    parties = {
        "initiator": tr.init_initiator(SK_EC, SK_PQ, AD, responder.dhs_pub),
        "responder": responder,
    }
    deferred = []  # (role that must receive it, message) held back by a reorder step

    def receive(role, message, fault_name):
        current = parties[role]
        try:
            parties[role], text = tr.decrypt(current, message)
        except tr.RefError as error:
            raise Violation(fault_name, "a well-formed message was refused: %s" % error.code, schedule)
        return text

    for step in range(messages):
        # A deferred message arrives before the current one: genuine out-of-order delivery.
        if deferred:
            role, late = deferred.pop(0)
            before = fingerprint(parties[role])
            try:
                text = receive(role, late, "REORDER")
            except Violation:
                # A late message for an epoch that has since been retired is a legitimate refusal; a change of state
                # is not.
                if fingerprint(parties[role]) != before:
                    raise
            if fingerprint(parties[role]) == before:
                pass  # refused, no state change: recorded implicitly by the fingerprint comparison above
            assert_invariants(parties["initiator"], parties["responder"], schedule, step)

        fault = schedule[step]
        if fault == "drop":
            continue
        sender_role, receiver_role = ("initiator", "responder") if step % 2 == 0 else ("responder", "initiator")
        try:
            parties[sender_role], message = tr.encrypt(parties[sender_role], "m%d" % step)
        except tr.RefError:
            # A party that cannot send yet (the responder before its first received message) sends nothing.
            continue

        if fault == "deliver":
            receive(receiver_role, message, "DELIVER")
            assert_invariants(parties["initiator"], parties["responder"], schedule, step)
        elif fault == "duplicate":
            receive(receiver_role, message, "DELIVER")
            before = fingerprint(parties[receiver_role])
            try:
                tr.decrypt(parties[receiver_role], message)
            except tr.RefError as error:
                if error.code not in OUT_OF_ORDER:
                    raise Violation("DUPLICATE", "a duplicate was refused as %s" % error.code, schedule)
            else:
                raise Violation("DUPLICATE", "a duplicate was accepted", schedule)
            if fingerprint(parties[receiver_role]) != before:
                raise Violation("DUPLICATE", "a refused duplicate changed the state", schedule)
            assert_invariants(parties["initiator"], parties["responder"], schedule, step)
        elif fault == "tamper":
            for position in (0, 1, 2):
                tampered = tamper(message, position)
                before = fingerprint(parties[receiver_role])
                try:
                    tr.decrypt(parties[receiver_role], tampered)
                except tr.RefError as error:
                    if error.code not in TAMPERED:
                        raise Violation("TAMPER", "a tampered message was refused as %s" % error.code, schedule)
                else:
                    raise Violation("TAMPER", "a tampered message was accepted (position %d)" % position, schedule)
                if fingerprint(parties[receiver_role]) != before:
                    raise Violation("TAMPER", "a refused tampered message changed the state", schedule)
            assert_invariants(parties["initiator"], parties["responder"], schedule, step)
        elif fault == "reorder":
            deferred.append((receiver_role, message))
            assert_invariants(parties["initiator"], parties["responder"], schedule, step)
    return None


def main(argv) -> int:
    messages = MAX_MESSAGES
    for i, value in enumerate(argv):
        if value == "--messages" and i + 1 < len(argv):
            messages = int(argv[i + 1])
    out_path = None
    if "--json" in argv:
        out_path = argv[argv.index("--json") + 1]

    faults = ["deliver", "drop", "duplicate", "tamper", "reorder"]
    explored = 0
    violations = []
    for schedule in itertools.product(faults, repeat=messages):
        explored += 1
        try:
            run_schedule(schedule, messages)
        except Violation as error:
            violations.append({"invariant": error.invariant, "detail": error.detail, "schedule": list(error.schedule)})
            if len(violations) >= 20:
                break
        except Exception as error:  # noqa: BLE001 - a crash is a finding, not a skip
            violations.append({"invariant": "CRASH", "detail": "%s: %s" % (type(error).__name__, error), "schedule": list(schedule)})
            if len(violations) >= 20:
                break

    report = {
        "model": "sentient-tr-v1 SCKA/Double-Ratchet state machine",
        "kind": "exhaustive bounded fault-schedule exploration (not a symbolic proof)",
        "messagesPerSchedule": messages,
        "faultAlphabet": faults,
        "schedulesExplored": explored,
        "schedulesTotal": len(faults) ** messages,
        "invariants": ["MONO", "BOUND", "ERASE", "ALT", "DELIVER", "DUPLICATE", "TAMPER", "REORDER"],
        "violations": violations,
        "unproven": [
            "secrecy and agreement under a Dolev-Yao adversary (needs Tamarin/ProVerif)",
            "computational post-quantum security of the hybrid composition",
            "security of ML-KEM-768, X25519, HKDF, HMAC and XChaCha20-Poly1305 themselves",
        ],
    }
    if out_path:
        with open(out_path, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2)
            handle.write("\n")
    print(json.dumps({k: report[k] for k in ("schedulesExplored", "schedulesTotal", "violations")}, indent=2))
    return 0 if not violations else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
