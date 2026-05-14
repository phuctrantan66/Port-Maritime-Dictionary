# Port Maritime Dictionary Web App

## Run

Create and activate the project virtual environment from the project root:

```bash
python3 -m venv src/.venv
source src/.venv/bin/activate
python -m pip install -r src/requirements.txt
```

Then start the server:

```bash
src/.venv/bin/python src/server.py --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000`.

If you are already inside `src/`, run:

```bash
.venv/bin/python server.py --host 127.0.0.1 --port 8000
```

## HTTPS

Place your certificate files in `cert/`:

- `cert/cert.pem`
- `cert/key.pem`

Then run the same command. The server will switch to `https://...` automatically.

To require HTTPS and fail when certificates are missing:

```bash
src/.venv/bin/python src/server.py --https-only
```

## Structure

- `src/public/index.html`: frontend UI served by Python
- `src/data/entries.csv`: backend dictionary database
- `src/server.py`: static server and API
- `src/cert/`: TLS certificate folder
- `src/Port Maritime Dictionary V1.5.html`: original source HTML
- `src/.venv/`: local project Python virtual environment, generated locally and not committed
- `src/requirements.txt`: Python dependency list for the virtual environment

The API does not expose a full-data dump endpoint. Search returns paginated summaries, and full definitions are returned one entry at a time.
