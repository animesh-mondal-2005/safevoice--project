.PHONY: run test serve docker-run

run:
	pip install -r requirements.txt
	python -m spacy download en_core_web_sm
	python run_e2e.py

test:
	pytest -v

serve:
	python app.py

docker-run:
	docker build -t safevoice-ai .
	docker run --rm safevoice-ai python run_e2e.py
