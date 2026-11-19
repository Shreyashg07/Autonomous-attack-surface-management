# AegisASM Lab Demo

This demo runs a local HTTP server that advertises WordPress, PHP, and nginx, then scans
it through lab mode. No public target is contacted.

## Files

- `demo/lab_server.py` - local demo web server on `127.0.0.1:8765`.
- `demo/lab.config.yaml` - authorized lab configuration with host overrides.
- `demo/run_demo.ps1` - starts the server, runs the scanner, stops the server, and prints
  the summary.
- `examples/sample_report.json` - static example of the generated JSON contract.

## Run

```powershell
.\demo\run_demo.ps1
```

With live NVD/KEV correlation:

```powershell
.\demo\run_demo.ps1 -WithCve
```

The report is written to `output/reports/demo_report.json`. The demo script exits with the
scanner's exit code. `-WithCve` requires network access and `NVD_API_KEY` in `.env` or the
environment for reliable rate limits.
