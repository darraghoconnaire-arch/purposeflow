"""Tables: rows of data plus the label and history that travel with them."""

from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path

from .errors import UnlabelledTableError
from .labels import Label, load_labels

Row = dict[str, str]


@dataclass
class Table:
    name: str
    rows: list[Row]
    label: Label
    # Lineage: the tables this one was built from. Source tables have none.
    parents: tuple[str, ...] = ()


def load_csv(path: Path, label: Label) -> Table:
    path = Path(path)
    with path.open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    return Table(name=path.stem, rows=rows, label=label)


def load_dataset(folder: Path) -> dict[str, Table]:
    """Load every CSV in <folder>/data and attach its label from <folder>/labels.json.

    Fails closed: if a CSV has no label, we stop with an error rather than
    letting unlabelled data flow anywhere.
    """
    folder = Path(folder)
    labels = load_labels(folder / "labels.json")
    tables: dict[str, Table] = {}
    for csv_path in sorted((folder / "data").glob("*.csv")):
        name = csv_path.stem
        if name not in labels:
            raise UnlabelledTableError(
                f"Table '{name}' has no entry in labels.json. "
                "Unlabelled data is never allowed to flow."
            )
        tables[name] = load_csv(csv_path, labels[name])
    return tables
