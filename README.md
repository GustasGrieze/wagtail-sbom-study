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

## Run the analysis

```sh
python -m pip install -r platform-study/requirements.txt
python platform-study/analyze.py debian-records windows-records --reports grype-json --stage new --output reproduced
```

The command takes saved collector records and Grype reports. Each installation directory, such as `L73/`, contains `inspect.json` from pip, `sbom.json` from Syft, and `os.json` when available. The reports directory contains files such as `L73-python.json` and `LB-os.json`. The output directory contains regenerated tables and graphs.
