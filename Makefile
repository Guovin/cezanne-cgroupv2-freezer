.PHONY: all test
all:
	mkdir -p dist
	$(MAKE) -B -C cgroupv2_freeze cezanne OUT_DIR="$(CURDIR)/dist" TARGET_COMPILE=aarch64-linux-gnu-
	sh src/build.sh
	python3 package.py
	cd dist && sha256sum *.kpm *.zip *.sh > SHA256SUMS
test: all
	mksh -n dist/cf-auto-rc5.6.sh
	mksh -n module/live.sh
	strings dist/*.kpm | grep -x author=Govin
	unzip -p dist/*.zip module.prop | grep -x author=Govin
	python3 tests/integration.py widget r6
