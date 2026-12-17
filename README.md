# Black Star · Rental Check

Examine a rental listing for misleading domains, registration details and other signs of a questionable offer.

![Running Black Star · Rental Check interface](docs/interface.webp)

## Run locally

Use Python 3.12. Create and activate a virtual environment in the repository folder.

```sh
python -m pip install -r requirements.txt
python run.py
```

Open [127.0.0.1:8090](http://127.0.0.1:8090/). Stop the server with Ctrl+C before starting another tool on this port. Keep the server on loopback.

## Using Rental Check

Enter a public listing URL and choose the country when known. Compare the findings against the original listing and official records.

## Data and limitations

Access depends on the listing provider. Price comparison needs a compatible local Inside Airbnb dataset. Missing evidence is inconclusive. The tool can store photo fingerprints in SQLite.

## Browser check

Reject an internal URL before loading the listing. To run the included check, install the test dependencies in a clean environment after the steps above and stop the app first.

```sh
python -m pip install playwright
python -m playwright install chromium
python test_browser.py
```

[Black Star suite](https://github.com/kozimateo/blackstar) · [AGPL-3.0](LICENSE)
