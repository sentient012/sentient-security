import sys, importlib.util, pathlib
H = pathlib.Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("gen", H / "gen.py"); g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
t = (H / "sentient-pqxdh.template.pv").read_text(encoding="utf-8")
base = {"dishonest_ids", "lt_compromise", "lr"}
V = {
 "e1-authlight": base | {"auth_light_queries"},
 "e2-focus-resp-p6": base | {"focus", "q_p6"},
 "e3-focus-noresp-p6": base | {"focus", "no_responder", "q_p6"},
 "e4-nofocus-noresp-n1": base | {"no_responder"},
 "e5-focus-noresp-sentinel": base | {"focus", "no_responder"},
}
for n, f in V.items():
    (H / "diagnostics/a2/bis" / f"{n}.pv").write_text(g.expand(t, f), encoding="utf-8", newline="\n")
