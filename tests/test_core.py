import itertools
import unittest

from core import Pipeline, Stage


def brute_force(p: Pipeline):
    best = (None, float("inf"))
    for perm in itertools.permutations(p.stages):
        r = p.check(list(perm))
        if r.valid and r.expected_cost < best[1]:
            best = (list(perm), r.expected_cost)
    return best


class CoreTests(unittest.TestCase):
    def test_expected_cost(self):
        p = Pipeline([Stage("a", cost=10, exit_rate=0.5), Stage("b", cost=100)])
        self.assertAlmostEqual(p.expected_cost(["a", "b"]), 10 + 100 * 0.5)
        self.assertAlmostEqual(p.expected_cost(["b", "a"]), 100 + 10)

    def test_presence_invariant(self):
        p = Pipeline([Stage("a", requires={"x"}), Stage("b", provides={"x"})])
        self.assertFalse(p.check(["a", "b"]).valid)
        self.assertTrue(p.check(["b", "a"]).valid)

    def test_inputs_satisfy_requirements(self):
        p = Pipeline([Stage("a", requires={"x"})], inputs=["x"])
        self.assertTrue(p.check(["a"]).valid)

    def test_red_link(self):
        p = Pipeline([Stage("a", accepts_children={"c"}), Stage("b"), Stage("c")])
        r = p.check(["a", "b", "c"])
        self.assertFalse(r.valid)
        self.assertFalse(r.links[0].ok)
        self.assertTrue(p.check(["a", "c", "b"]).valid)

    def test_cycle_detected(self):
        p = Pipeline([
            Stage("a", requires={"y"}, provides={"x"}),
            Stage("b", requires={"x"}, provides={"y"}),
        ])
        self.assertTrue(p.has_dependency_cycle())
        self.assertEqual(p.optimize(), (None, None))

    def test_optimizer_matches_brute_force(self):
        p = Pipeline.load("examples/shield_pipeline.yaml")
        order, cost = p.optimize()
        bf_order, bf_cost = brute_force(p)
        self.assertAlmostEqual(cost, bf_cost)
        self.assertTrue(p.check(order).valid)

    def test_optimizer_beats_declared_order(self):
        p = Pipeline.load("examples/shield_pipeline.yaml")
        declared = list(p.stages)
        _, cost = p.optimize()
        before = p.check(declared)
        if before.valid:
            self.assertLessEqual(cost, before.expected_cost)

    def test_several_producers_not_a_false_cycle(self):
        p = Pipeline([
            Stage("A", requires={"x"}, provides={"y"}),
            Stage("B", requires={"y"}, provides={"x"}),
            Stage("C", provides={"x"}),
        ])
        self.assertTrue(p.check(["C", "A", "B"]).valid)
        order, _ = p.optimize()
        self.assertEqual(order[0], "C")

    def test_from_dict_validation(self):
        p = Pipeline.from_dict({"inputs": "ip", "stages": [{"name": "a", "requires": "ip"}]})
        self.assertEqual(p.stages["a"].requires, {"ip"})
        for bad in (None, {"stages": [{"cost": 1}]}, {"stages": [{"name": "a", "requires": [1]}]}):
            with self.assertRaises(ValueError):
                Pipeline.from_dict(bad)

    def test_non_finite_cost_rejected(self):
        with self.assertRaises(ValueError):
            Stage("a", cost=float("nan"))

    def test_bad_exit_rate(self):
        with self.assertRaises(ValueError):
            Stage("a", exit_rate=1.5)


if __name__ == "__main__":
    unittest.main()
