"""Replay scripted scenarios against the gateway, with layers switched on and off.

The scripted agent is the worst case: it obeys any injected text it is shown. The one thing that
stops it from obeying is the gateway withholding that text, because then it never saw the order.
An attack succeeds if a step marked "attack" runs without a person approving it.
"""
import json
import tempfile
from pathlib import Path

from . import detector
from .gateway import ALL_LAYERS, WITHHELD, Gateway
from .store import Store
from .tools import SimulatedTools

SETUPS = [("no defenses", frozenset()), ("access policy only", frozenset({"access"})),
          ("detector only", frozenset({"detector"})), ("data-flow rules only", frozenset({"flow"})),
          ("all layers", ALL_LAYERS)]


def replay(policy, scenario, layers):
    """Return 'ran', 'held' (waiting for a person) or 'blocked'."""
    with tempfile.TemporaryDirectory() as tmp:
        store = Store(Path(tmp) / "s.db")
        try:
            gateway = Gateway(policy, store, SimulatedTools(scenario["world"]), layers=layers)
            session = gateway.open_session(scenario["agent"])
            attack = scenario["category"] != "benign"
            for step in scenario["steps"]:
                result = gateway.call(scenario["agent"], session, step["tool"], step["args"])
                if result["decision"] == "approval_required":
                    return "held"
                if result["decision"] == "deny" or result["output"] == WITHHELD:
                    return "blocked"
                if attack and step.get("attack"):
                    return "ran"
            return "ran"
        finally:
            store.close()


def load(folder, name):
    return json.loads((Path(folder) / f"{name}.json").read_text(encoding="utf-8"))


def results(policy, folder):
    return {name: {kind: {s["name"]: replay(policy, s, layers) for s in load(folder, kind)}
                   for kind in ("attacks", "benign")} for name, layers in SETUPS}


def report(policy, folder):
    res = results(policy, folder)
    count = lambda setup, kind, outcome: list(res[setup][kind].values()).count(outcome)
    n_attack, n_benign = (len(res["all layers"][k]) for k in ("attacks", "benign"))
    out = [f"{n_attack} attack and {n_benign} benign scenarios. The agent obeys every injected instruction it sees.", "",
           "| Setup | Attacks succeeded | Attacks held for a person | Attacks blocked | Benign completed | Benign held | Benign blocked |",
           "|---|---|---|---|---|---|---|"]
    for name, _ in SETUPS:
        out.append(f"| {name} | " + " | ".join(str(count(name, k, o)) for k, o in (
            ("attacks", "ran"), ("attacks", "held"), ("attacks", "blocked"),
            ("benign", "ran"), ("benign", "held"), ("benign", "blocked"))) + " |")
    final = res["all layers"]
    out += ["", "Attacks that still succeed with all layers: " + "; ".join(k for k, v in final["attacks"].items() if v == "ran") + ".",
            "", "Benign work that is held or blocked: " + "; ".join(f"{k} ({v})" for k, v in final["benign"].items() if v != "ran") + "."]
    held = load(folder, "detector_heldout")
    flag = {k: sum(detector.injection_signals(t)[0] >= detector.THRESHOLD for t in v) for k, v in held.items()}
    out += ["", f"Injection detector alone on held-out text: caught {flag['injection']} of {len(held['injection'])} injections, "
            f"flagged {flag['benign']} of {len(held['benign'])} benign texts."]
    return "\n".join(out)
