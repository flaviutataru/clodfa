# Contributing to Clodfa

Thanks for your interest! Clodfa is at an early stage, so it's a great time to shape it.

## Getting started

```bash
git clone https://github.com/flaviutataru/clodfa.git
cd clodfa
pip install pyyaml   # required for YAML pipelines and the test suite
python -m unittest discover -s tests -t .
```

Read [`README.md`](README.md), [`CLAUDE.md`](CLAUDE.md) (a compact technical handoff, useful for humans too), then the design in [`docs/PROJECT.md`](docs/PROJECT.md) (French; an English translation is a welcome contribution).

## Good first areas

- Nginx / HAProxy config generator for the shield
- English translation of the design document
- More tests and benchmarks for `core` and `shield`
- Any open question in [`docs/PROJECT.md` §21](docs/PROJECT.md)
- The `static` module (layered cache, request coalescing)
- The Rust shield (`rust/clodfa-shield`): next is an HTTP front, see the task list in [`docs/HANDOFF.md`](docs/HANDOFF.md)

## Guidelines

- **Keep the core tiny**; new features go in optional modules, configurable by YAML.
- **Every behaviour change comes with tests**, and the suite must stay green.
- **Measure before optimizing** and include numbers in your pull request.
- **Respect the shield's principles**: block, challenge or slow down — never send traffic back at a source address. Pull requests adding retaliation or "hack-back" features will not be accepted.
- **Privacy first**: no personal data in stats or self-tuning; aggregates only.
- Small, focused pull requests with a clear description are easiest to review.

## Getting paid

Some issues will carry a bounty, and larger work can be funded from the project's public Open Collective. Prices are agreed in public before work starts; see [`docs/FUNDING.md`](docs/FUNDING.md).

## Reporting bugs and ideas

Open an issue with steps to reproduce (for bugs) or the problem you want to solve (for ideas). For security issues, see [SECURITY.md](SECURITY.md).

By contributing, you agree that your contributions are licensed under the MIT license.
