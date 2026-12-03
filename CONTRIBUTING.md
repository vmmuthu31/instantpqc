# Contributing to Instant PQC

Thank you for helping make Post-Quantum Cryptography effortless for every developer!

## How to Contribute

1. **Add Detection Rules**: Edit `packages/core-cli/src/rules.js` and `packages/python/instant_pqc/scanner.py` to add patterns for new libraries or languages.
2. **Add Language Adapters**: Add a drop-in adapter template in `packages/core-cli/src/adapters.js` and a corresponding package under `packages/<lang>/`.
3. **Run All Tests** before opening a PR:
   - `npm test`
   - `PYTHONPATH=packages/python python3 -m unittest discover -s packages/python/tests -v`
   - `cd packages/go && go test ./...`
