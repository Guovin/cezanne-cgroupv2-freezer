.PHONY: all test
all:
	mkdir -p dist
	$(MAKE) -B -C cgroupv2_freeze cezanne OUT_DIR="$(CURDIR)/dist" TARGET_COMPILE=aarch64-linux-gnu-
	sh src/build.sh
	python3 package.py
	cd dist && sha256sum *.kpm *.zip *.sh > SHA256SUMS
test: all
	mksh -n dist/cf-auto-v1.0.0-beta.1.sh
	mksh -n module/live.sh
	strings dist/*.kpm | grep -x author=Govin
	unzip -p dist/*.zip module.prop | grep -x author=Govin
	mksh -n apm/service.sh
	strings dist/*.kpm | grep -Fx version=1.0.0-beta.1
	unzip -p dist/*.zip module.prop | grep -Fx version=1.0.0-beta.1
	python3 tests/upgrade.py
	python3 tests/integration.py widget r6 beta wrongver
