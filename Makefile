# Vilochan — Build, Verification & Git Workflow Makefile
# Supports Linux/macOS (CI) and Windows (MinGW make + Python 3 stdlib) with zero external tools.

ifeq ($(origin CC),default)
  CC := gcc
endif
CLANG     ?= clang
PYTHON    ?= python

REMOTE    ?= origin
BRANCH    ?= main
MSG       ?= chore: update vilochan

BUILD_DIR := build
NAT_DIR   := $(BUILD_DIR)/native
FUZZ_DIR  := $(BUILD_DIR)/fuzz
FIX_DIR   := $(BUILD_DIR)/fixtures
DIST_DIR  := dist

CFLAGS_COMMON := -std=c11 -Iengine/include -Wall -Wextra -Werror -Wpedantic
SANITIZE      ?= 1
ifeq ($(SANITIZE),1)
  CFLAGS_SAN  := -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
else
  CFLAGS_SAN  := -O2 -g
endif

WASM_FLAGS := --target=wasm32 -O3 -nostdlib -Iengine/include \
              -Wl,--no-entry -Wl,--export-dynamic -Wl,--strip-all

ENGINE_SRCS := \
	engine/src/pcap_reader.c \
	engine/src/proto_decode.c \
	engine/src/detect_scan.c \
	engine/src/detect_dns.c \
	engine/src/detect_creds.c \
	engine/src/detect_beacon.c \
	engine/src/engine.c

ABI_SRCS := \
	engine/abi/wasm_mem.c \
	engine/abi/wasm_exports.c

CLI_SRC   := cli/main.c
UNIT_SRCS := \
	tests/unit/test_runner.c \
	tests/unit/test_pcap_reader.c \
	tests/unit/test_detectors.c
FUZZ_SRC  := tests/fuzz/fuzz_pcap.c

CLI_BIN   := $(NAT_DIR)/vilochan
TEST_BIN  := $(NAT_DIR)/vilochan_tests
FUZZ_BIN  := $(FUZZ_DIR)/fuzz_pcap
WASM_OUT  := $(DIST_DIR)/vilochan.wasm

.PHONY: all help cli test fuzz wasm fixtures diff integration dist serve clean \
        git-add git-rebase git-commit git-push push sync

all: cli test wasm dist

help:
	@echo Vilochan targets:
	@echo   make cli          - Build native CLI ($(CLI_BIN))
	@echo   make test         - Build and run C11 unit tests (SANITIZE=1 default)
	@echo   make fuzz         - Build libFuzzer target with clang ($(FUZZ_BIN))
	@echo   make wasm         - Build bare-metal $(WASM_OUT) via clang --target=wasm32
	@echo   make fixtures     - Generate RFC-compliant .pcap test fixtures
	@echo   make diff         - Run differential verification against CLI
	@echo   make integration  - Run end-to-end Python integration tests
	@echo   make dist         - Assemble static frontend + wasm into $(DIST_DIR)/
	@echo   make serve        - Serve $(DIST_DIR)/ locally with CSP + WASM MIME
	@echo   make clean        - Remove generated build and dist artifacts
	@echo   make push MSG=... - git add, rebase, commit, and push to $(REMOTE)/$(BRANCH)

cli:
	@$(PYTHON) -c "import os; os.makedirs('$(NAT_DIR)', exist_ok=True)"
	$(CC) $(CFLAGS_COMMON) $(CFLAGS_SAN) $(ENGINE_SRCS) $(CLI_SRC) -o $(CLI_BIN)

test:
	@$(PYTHON) -c "import os; os.makedirs('$(NAT_DIR)', exist_ok=True)"
	$(CC) $(CFLAGS_COMMON) $(CFLAGS_SAN) $(ENGINE_SRCS) $(UNIT_SRCS) -o $(TEST_BIN)
	@$(PYTHON) -c "import subprocess; subprocess.run(['$(TEST_BIN)'], check=True)"

fuzz:
	@$(PYTHON) -c "import os; os.makedirs('$(FUZZ_DIR)', exist_ok=True)"
	$(CLANG) -std=c11 -O1 -g -Iengine/include -Wall -Wextra -Werror \
		-fsanitize=fuzzer,address,undefined $(ENGINE_SRCS) $(FUZZ_SRC) -o $(FUZZ_BIN)

wasm:
	@$(PYTHON) -c "import os; os.makedirs('$(DIST_DIR)', exist_ok=True)"
	$(CLANG) $(WASM_FLAGS) $(ENGINE_SRCS) $(ABI_SRCS) -o $(WASM_OUT)

fixtures:
	$(PYTHON) tools/gen_fixtures.py

diff: cli fixtures
	$(PYTHON) tools/diff_verify.py

integration: cli fixtures
	$(PYTHON) -m unittest tests/integration/test_e2e_cli.py

dist:
	@$(PYTHON) -c "import base64, pathlib, shutil; src=pathlib.Path('web'); dst=pathlib.Path('$(DIST_DIR)'); dst.mkdir(parents=True, exist_ok=True); [shutil.copytree(p, dst/p.name, dirs_exist_ok=True) if p.is_dir() else shutil.copy2(p, dst/p.name) for p in src.iterdir()]; wasm=dst/'vilochan.wasm'; pipe=dst/'js'/'pipe.js'; wasm.is_file() and pipe.is_file() and pipe.write_text('globalThis.__VILOCHAN_WASM_B64__=\"'+base64.b64encode(wasm.read_bytes()).decode('ascii')+'\";\n'+pipe.read_text(encoding='utf-8'), encoding='utf-8')"

serve: dist
	$(PYTHON) tools/dev_server.py

clean:
	@$(PYTHON) -c "import pathlib; [p.unlink() for d in ('$(NAT_DIR)','$(FUZZ_DIR)','$(FIX_DIR)','$(DIST_DIR)') for p in pathlib.Path(d).rglob('*') if p.is_file() and p.name != '.gitkeep']"

# --- Git Automation: add -> rebase -> commit -> push ---

git-add:
	git add -A

git-rebase:
	git pull --rebase --autostash $(REMOTE) $(BRANCH)

git-commit:
	@$(PYTHON) -c "import subprocess, sys; subprocess.run(['git','add','-A'], check=True); staged = subprocess.run(['git','diff','--cached','--quiet']).returncode != 0; sys.exit(0 if not staged else subprocess.run(['git','commit','-m', r'''$(MSG)''']).returncode)"

git-push:
	git push $(REMOTE) $(BRANCH)

sync: push

push:
	@$(PYTHON) -c "import subprocess, sys; run = lambda *c: subprocess.run(c, check=True); run('git','add','-A'); run('git','pull','--rebase','--autostash','$(REMOTE)','$(BRANCH)'); run('git','add','-A'); staged = subprocess.run(['git','diff','--cached','--quiet']).returncode != 0; staged and run('git','commit','-m', r'''$(MSG)'''); run('git','pull','--rebase','$(REMOTE)','$(BRANCH)'); run('git','push','$(REMOTE)','$(BRANCH)')"
