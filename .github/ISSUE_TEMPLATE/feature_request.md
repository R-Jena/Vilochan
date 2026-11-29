---
name: Feature Request
about: Propose a new protocol dissector, threat detector, CLI capability, or UI improvement.
title: "[feat]: "
labels: ["enhancement"]
---

## Problem Statement
What forensic capability or workflow gap does this address?

## Proposed Design
Describe the protocol spec (RFC), mathematical detector logic, or UI behavior.

## Architecture Compatibility Checklist
- [ ] Pure C11 with zero external libraries (if touching `engine/`)
- [ ] Zero Emscripten and zero JSON serialization inside WASM (flat packed ABI only)
- [ ] Zero React, Node.js, npm, or external network requests (`connect-src 'none'`)
