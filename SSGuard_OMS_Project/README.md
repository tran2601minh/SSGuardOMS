# SSGuard OMS

## Setup

```bash
python -m venv .venv
```

Activate venv:

```powershell
# windows powershell
.\.venv\Scripts\Activate.ps1
```

```bash
# macos / linux
source .venv/bin/activate
```

Install packages:

```bash
pip install -r requirements.txt
```

## Run

```bash
python scripts/seed_database.py
python app.py
```

Open `http://127.0.0.1:5055`

## Tests & Demo Script

```bash
pytest -v
python scripts/fake_shipper_simulation.py
```
