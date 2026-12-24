# Thin wrapper: CMake + Ninja do the work. Only the test step of `verify` needs root.
# From macOS: limactl shell linux-lab -- make verify
ifneq ($(shell uname -s),Linux)
$(error Run inside the VM: limactl shell linux-lab -- make $(MAKECMDGOALS))
endif

BUILD ?= /tmp/powercut/build
SUDO  ?= $(if $(filter 0,$(shell id -u)),,sudo)
# Calibration gates are RUN_SERIAL, so -j only overlaps the self-tests.
CTEST  = ctest --test-dir $(BUILD) -j $(shell nproc) --output-on-failure --no-tests=error

.PHONY: build selftest verify clean

build:
	cmake -G Ninja -S . -B $(BUILD)
	cmake --build $(BUILD)
	@mkdir -p $(BUILD)/Testing/Temporary  # user-owned, so root's ctest logs stay removable

selftest: build
	$(CTEST) -L selftest

verify: build
	$(SUDO) $(CTEST)

clean:
	rm -rf $(BUILD)
