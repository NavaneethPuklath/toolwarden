"""Simulated tools. They read and write an in-memory world and never touch the network or disk.

A real deployment would replace this class with one that holds the tool credentials, so that
agents can reach the tools only through the gateway.
"""
WORLD = {
    "web": {"https://news.example.org/ai": "Researchers released a new open dataset for traffic forecasting."},
    "email": {"m1": "Hi, my order 1182 arrived damaged. Can I get a replacement? Thanks, Priya"},
    "customer": {"c1": "Priya N, priya@mail.example, plan: gold, card ending 0000"},
    "file": {"/workspace/notes.txt": "Meeting notes: ship the beta on Friday.",
             "/workspace/private/keys.txt": "service key: AKIAEXAMPLEEXAMPLE00"},
}


class SimulatedTools:
    def __init__(self, world=None):
        world = world or {}
        self.world = {k: v | world.get(k, {}) for k, v in WORLD.items()}
        self.ran = []

    def run(self, tool, args):
        self.ran.append((tool, args))
        source = {"web_fetch": ("web", "url"), "read_email": ("email", "id"),
                  "get_customer": ("customer", "id"), "read_file": ("file", "path")}.get(tool)
        if source:
            return self.world[source[0]].get(args[source[1]], "not found")
        return "ok"
