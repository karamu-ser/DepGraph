.PHONY: default install api ui stop

PYTHON ?= $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)

default:
	@$(PYTHON) scripts/run_all.py

install:
	python3 -m venv .venv
	.venv/bin/python -m pip install --upgrade pip
	.venv/bin/python -m pip install -r requirements.txt

api:
	@$(PYTHON) -m uvicorn api.main:app --reload --host 127.0.0.1 --port 8000

ui:
	@$(PYTHON) -m streamlit run ui/app.py --server.address 127.0.0.1 --server.port 8501

stop:
	@if [ -f .services.pid ]; then \
		while IFS= read -r pid; do kill "$$pid" 2>/dev/null || true; done < .services.pid; \
		rm -f .services.pid; \
		echo "Services DepGraph arrêtés."; \
	else \
		echo "Aucun fichier .services.pid : aucun service lancé par make n'est enregistré."; \
	fi
