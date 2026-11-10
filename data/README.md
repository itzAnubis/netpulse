# Offline OUI data

`oui.csv.gz` is the IEEE OUI registry CSV (MA-L assignments), bundled so MAC
vendor lookups work with no internet connection.

- Source: `https://standards-oui.ieee.org/oui/oui.csv`
- Columns used: `Assignment` (MAC prefix), `Organization Name`
- Loaded once into the `oui_cache` SQLite table by `db.init_db()`.
- `oui_meta.source_fingerprint` tracks the gzip file; replacing the file triggers
  an automatic reload on the next start.
- Only 24-bit MA-L entries are loaded; 28/36-bit sub-allocations are ignored.

To refresh it later, download the CSV and re-create the gzip file:

```powershell
curl.exe -A "Mozilla/5.0" -L -o oui.csv "https://standards-oui.ieee.org/oui/oui.csv"
python -c "import gzip; gzip.open('data/oui.csv.gz','wb',compresslevel=9).write(open('oui.csv','rb').read())"
```

The application never downloads this file itself.
