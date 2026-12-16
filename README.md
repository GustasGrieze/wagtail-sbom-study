# Wagtail SBOM Study

Compares Python dependencies, version constraints, and vulnerability findings across nine Wagtail releases on Debian and Windows. The study also measures changes to the operating system inventories and examines the Wagtail 7.3 to 7.3.1 update.

## Repository contents

| Path | Contents |
| --- | --- |
| [platform-study/study.py](platform-study/study.py) | Dependency graphs, version comparisons, and advisory matching |
| [platform-study/analyze.py](platform-study/analyze.py) | Analysis of saved pip, Syft, and Grype reports |
| [evidence/platform/](evidence/platform/) | [Platform summary](evidence/platform/summary.csv), [pairwise comparisons](evidence/platform/pairwise-comparisons.json), [package matrix](evidence/platform/package-matrix.csv), [finding matrix](evidence/platform/finding-matrix.csv), and [OS differences](evidence/platform/os-differences.json) |
| [evidence/update/](evidence/update/) | [Wagtail 7.3 to 7.3.1 comparison](evidence/update/comparison.csv) for Debian and Windows |
| [config/db-release.json](config/db-release.json) | Grype database snapshot used in the study |

In the results, `L73` means Wagtail 7.3 on Debian and `W73` means Wagtail 7.3 on Windows. `LB` and `WB` are the operating system baselines. Platform CSV files use semicolons.

## Reproduce the nine-release analysis

Extract `wagtail-replication-inputs.zip` into the repository root so that `replication-inputs/` sits next to `platform-study/`. If `replication-inputs/` already came with your checkout, use that copy.

| Input directory | Contents |
| --- | --- |
| `replication-inputs/debian-records/` | Saved records for nine Debian installations and the `LB` OS baseline. |
| `replication-inputs/windows-records/` | Saved records for nine Windows installations and the `WB` OS baseline. Local Windows usernames in recorded paths are anonymized. |
| `replication-inputs/grype-json/` | 18 Python scan reports and 10 Debian OS scan reports (nine installations and the baseline). All reports use the database snapshot recorded in `config/db-release.json`. |

Each installation includes `inspect.json` (installed Python packages and dependency metadata from `pip inspect`), `sbom.json` (the Syft inventory), `os.json` (the OS inventory), `install.json` (package installation metadata), and `libraries.json` (native-library observations). The `environment.json` files record the collection environment and status of each installation.

From the repository root, run the following with Python 3.12:

```sh
python -m pip install -r platform-study/requirements.txt
python platform-study/analyze.py replication-inputs/debian-records replication-inputs/windows-records --reports replication-inputs/grype-json --stage new --output reproduced
```

The script reads the saved reports and writes regenerated tables and dependency graphs to `reproduced/`. Use a new output directory for each run. Compare `summary.csv`, `finding-matrix.csv`, `package-matrix.csv`, `pairwise-comparisons.json`, and `os-differences.json` with the published files in [evidence/platform/](evidence/platform/).

The 7.3 to 7.3.1 update was a separate experiment. Its before-and-after results are in [evidence/update/comparison.csv](evidence/update/comparison.csv).
