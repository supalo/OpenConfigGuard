# Contributing

Thank you for your interest in OpenConfigGuard.

1. Fork and clone the repository.
2. Use Python 3.11 or later.
3. Create a focused branch.
4. Add regression tests for new rules or fixes.
5. Run `python -m unittest discover -s tests -v`.
6. Open a pull request explaining the problem, solution, tests, and tradeoffs.

Use synthetic credentials and fixtures only. Never commit real secrets or customer configuration. Keep runtime dependencies minimal and ensure diagnostics do not reveal setting values.

By contributing, you agree to license your contributions under the project's MIT License.
