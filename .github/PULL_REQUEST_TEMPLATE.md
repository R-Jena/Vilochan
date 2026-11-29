## Summary
Describe what changed and why.

## Area
- [ ] Core Engine (`engine/`)
- [ ] WASM ABI (`engine/abi/`, `docs/ABI_SPEC.md`)
- [ ] Native CLI / Tests (`cli/`, `tests/`)
- [ ] Python Tooling (`tools/`)
- [ ] Static Frontend (`web/`)
- [ ] CI / Deployment (`render.yaml`, `.github/`)

## Hard-Constraint Verification
- [ ] Pure C11 with zero external dependencies (`engine/`)
- [ ] Bounds-checked parsing with zero mocked/hardcoded alerts
- [ ] Compiles cleanly under `-Wall -Wextra -Werror` and ASan/UBSan (`make test`)
- [ ] Zero React, Node.js, npm, `node_modules`, or bundlers
- [ ] `docs/ABI_SPEC.md` updated if packed binary ABI changed

## Checks Run
- [ ] `make test`
- [ ] `make wasm`
- [ ] `make diff`
- [ ] `make integration`
