# Changelog

All notable changes to **Vilochan** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]
### Added
- Repository skeleton and `voxion-bot` commit metadata ledger (`.github/workflows/voxion-bot.yml`).
- Portable `Makefile` with native C11, ASan/UBSan, `libFuzzer`, bare-metal `wasm32`, Python tooling, `dist/` assembly, and `git add`/`rebase`/`commit`/`push` automation.
- CI (`ci.yml`), fuzzing (`fuzz.yml`), release (`release.yml`), Dependabot, and GitHub issue/PR templates.
- Repo standards and documentation baseline (`.clang-format`, `.editorconfig`, `.gitattributes`, `.gitignore`, `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `requirements-dev.txt`).
