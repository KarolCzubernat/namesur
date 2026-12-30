.PHONY: install install-core install-dev update doctor test clean-venvs

install:
	./install.sh --full

install-core:
	./install.sh --core

install-dev:
	./install.sh --dev

update:
	./install.sh --update

doctor:
	.venv/bin/namesur --doctor 2>/dev/null || python3 -m namesur --doctor

test:
	.venv/bin/python -m unittest discover -s tests 2>/dev/null || python3 -m unittest discover -s tests

clean-venvs:
	rm -rf .venv .tools/venvs
	@echo "Usunięto .venv oraz .tools/venvs (cache i raporty zostały zachowane)."
