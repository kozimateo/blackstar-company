# Black Star · Real Company

Look up a business by name, VAT number, LEI, UK company number or website and explore available registry evidence.

![Running Black Star · Real Company interface](docs/interface.webp)

## Run locally

Use Python 3.12. Create and activate a virtual environment in the repository folder.

```sh
python -m pip install -r requirements.txt
python run.py
```

Open [127.0.0.1:8090](http://127.0.0.1:8090/). Stop the server with Ctrl+C before starting another tool on this port. Keep the server on loopback.

## Using Real Company

Enter an identifier or company name and open a match to review its sources. The public lookup adapters are in `ingest/`.

## Data and limitations

The local database starts empty. Live providers differ in coverage and may require keys such as `COMPANIES_HOUSE_KEY` or `GEMI_API_KEY`. Bulk datasets are excluded. Verify matches against the named registry.

## Browser check

Request an absent company profile and verify the API returns 404. To run the included check, install the test dependencies in a clean environment after the steps above and stop the app first.

```sh
python -m pip install playwright
python -m playwright install chromium
python test_browser.py
```

[Black Star suite](https://github.com/kozimateo/blackstar) · [AGPL-3.0](LICENSE)
