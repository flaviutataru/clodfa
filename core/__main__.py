"""Command line: python -m core check|optimize <pipeline.yaml|json> [--order a,b,c]"""

import argparse
import sys

from .pipeline import Pipeline


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="clodfa-core")
    ap.add_argument("command", choices=["check", "optimize"])
    ap.add_argument("pipeline", help="path to a .yaml/.yml/.json pipeline")
    ap.add_argument("--order", help="comma-separated order to check (default: declaration order)")
    args = ap.parse_args(argv)

    try:
        p = Pipeline.load(args.pipeline)
    except FileNotFoundError:
        print(f"error: file not found: {args.pipeline}", file=sys.stderr)
        return 2
    except (ValueError, RuntimeError) as e:
        print(f"error: invalid pipeline: {e}", file=sys.stderr)
        return 2
    except Exception as e:  # malformed YAML/JSON
        print(f"error: could not read {args.pipeline}: {e}", file=sys.stderr)
        return 2
    declared = list(p.stages)
    order = [x.strip() for x in args.order.split(",") if x.strip()] if args.order else declared

    if args.command == "check":
        r = p.check(order)
        for l in r.links:
            print(f"  [{'green' if l.ok else 'RED  '}] {l.parent} -> {l.child}")
        if r.valid:
            print(f"VALID  expected cost: {r.expected_cost:.3f}")
            return 0
        print("INVALID")
        for e in r.errors:
            print(f"  - {e}")
        return 1

    before = p.check(order)
    declared = order
    try:
        best, cost = p.optimize()
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if best is None:
        print("No valid order exists.")
        return 1
    if before.valid:
        print(f"Declared order: {' -> '.join(declared)}  cost {before.expected_cost:.3f}")
    else:
        print(f"Declared order is invalid: {'; '.join(before.errors)}")
    print(f"Best order:     {' -> '.join(best)}  cost {cost:.3f}")
    if before.valid and before.expected_cost:
        saved = 100 * (before.expected_cost - cost) / before.expected_cost
        print(f"Saving: {saved:.1f}% per request")
    return 0


if __name__ == "__main__":
    sys.exit(main())
