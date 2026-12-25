"""Tables of rows behind one interface, with interchangeable backends.

A *table* is a sheet whose first row holds the column names; every cell is read back as a string. The same code
runs on three backends:

=====================  ==========================================  =======================================
backend                for                                         ``production`` by default
=====================  ==========================================  =======================================
:class:`MemoryStorage`  tests                                       False
``ExcelStorage``        development on a local copy (``.xlsx``)     False
``SheetsStorage``       Google Sheets through a service account     True
=====================  ==========================================  =======================================

What the base class guarantees, whatever the backend:

- **Fresh data for writes.** :meth:`Storage.insert` allocates the next id from freshly read rows and appends the
  row under the same lock, so two inserts in one process never get the same id (a cached read would let them).
  :meth:`Storage.update` also locates its row in fresh data.
- **One lock per spreadsheet or file.** Every storage object of the same Google spreadsheet (by its id) or the same
  workbook (by its path) in one process shares one lock, so creating a storage object per user session does not
  weaken it. Two processes, or a person typing in the spreadsheet at the same time, can still race: a spreadsheet
  has no transactions, which is the main reason to move to a database as an application grows.
- **No silent data loss.** Writing a column the table does not have, updating a key that matches no row or more
  than one row, writing a text longer than a cell can hold, and reading a table that is missing or has a malformed
  header all raise :class:`KitError`. An update writes only the cells it changes, so formulas, numbers and dates that
  people keep in other columns of the row stay what they are.
- **Text stays text.** A value that starts with ``=``, ``+``, ``-`` or ``@`` is stored as text, never as a formula
  (Excel: the cell type is forced to string; Sheets: values are written RAW). :func:`escape_formula` protects
  exported CSV files the same way.
- **Production is marked.** ``storage.production`` says whether the backend holds real data;
  :func:`require_test_data` lets tools that write fake data or switch identities refuse to run on it.

**Reads and the Google Sheets quota.** Every read of a table is one request to the backend, and Google allows a
service account 60 read requests a minute per project. A read may therefore reuse a recent copy: ``max_age``
(seconds; default ``cache_seconds`` of the storage, 0 unless set) says how old it may be, and ``fresh=True`` means
``max_age=0``. Writes never use a copy. Checking columns (:meth:`Storage.require_columns`, ``read(require=...)``)
costs no extra request, or reads only the header row.
"""

from __future__ import annotations

import re
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Hashable, Iterable

from internal_tool_kit.i18n import KitError, register

register("storage.missing_table", "Table '{table}' does not exist.", "找不到資料表「{table}」。")
register("storage.bad_header", "Table '{table}' has an empty or repeated column name in its first row.",
         "資料表「{table}」第一列的欄位名稱有空白或重複。")
register("storage.missing_columns", "Table '{table}' lacks the columns: {columns}.",
         "資料表「{table}」缺少欄位：{columns}。")
register("storage.unknown_columns", "Table '{table}' has no columns named: {columns}.",
         "資料表「{table}」沒有這些欄位：{columns}。")
register("storage.not_found", "No row of '{table}' has {column} = {key}.",
         "資料表「{table}」中找不到 {column} = {key} 的資料。")
register("storage.duplicate_key", "{count} rows of '{table}' have {column} = {key}; the key must be unique.",
         "資料表「{table}」中有 {count} 列的 {column} = {key}，鍵值必須唯一。")
register("storage.too_long", "A text for column '{column}' of '{table}' has {length} characters; a cell holds {limit}.",
         "資料表「{table}」欄位「{column}」的內容有 {length} 個字元，超過一格的上限 {limit}。")
register("storage.production_refused", "This tool only runs on test data, and this storage holds production data.",
         "此工具只能用於測試資料，目前連接的是正式資料。")

# the characters OWASP lists for CSV injection; some locales read the full-width forms as formulas too
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n", "＝", "＋", "－", "＠")
_INTEGER = re.compile(r"-?[0-9]+")

_LOCKS: dict[Hashable, threading.RLock] = {}
_LOCKS_GUARD = threading.Lock()


def shared_lock(key: Hashable | None) -> threading.RLock:
    """The process-wide lock for ``key`` (for example ``("sheets", spreadsheet_id)``); a new lock for None."""
    if key is None:
        return threading.RLock()
    with _LOCKS_GUARD:
        return _LOCKS.setdefault(key, threading.RLock())


def cell(value) -> str:
    """The string stored for a value: '' for None, the text of anything else."""
    return "" if value is None else str(value)


def escape_formula(text: str) -> str:
    """Prefix a quote to text that a spreadsheet program would run as a formula when opening a CSV file
    (OWASP: CSV injection). Use it on every exported cell and let the ``csv`` module quote every field
    (``csv.QUOTE_ALL``), so that a separator typed into a cell cannot start another one; the storage backends
    themselves never need it."""
    return "'" + text if text.startswith(FORMULA_PREFIXES) else text


def require_test_data(storage: Storage) -> None:
    """Raise unless ``storage`` holds test data; for tools that write fake data or impersonate users."""
    if storage.production:
        raise KitError("storage.production_refused")


class Storage(ABC):
    """The interface; subclasses implement only the primitives at the bottom.

    ``lock_key`` names what the data lives in (a spreadsheet id, a file path): storage objects with the same key
    share one lock. None gives the object a lock of its own. ``max_cell``: the most characters a cell can hold."""

    max_cell: int | None = None

    def __init__(self, *, production: bool, cache_seconds: float = 0.0, lock_key: Hashable | None = None):
        self.production = production
        self.cache_seconds = cache_seconds
        self._lock = shared_lock(lock_key)
        self._cache: dict[str, tuple[float, list[str], list[tuple[int, list[str]]]]] = {}

    @property
    def lock(self) -> threading.RLock:
        """The storage's lock (re-entrant, shared with every storage object of the same data in this process).
        Hold it around a read-check-write sequence of your own, such as "the username is free, then insert", so
        that no other write of this process comes in between."""
        return self._lock

    # ----------------------------------------------------------------------------------------- reading
    def columns(self, table: str, *, max_age: float | None = None) -> list[str]:
        """The column names of ``table``: from a copy at most ``max_age`` seconds old, else from the header row."""
        hit = self._cached(table, self._max_age(False, max_age))
        if hit is not None:
            return list(hit[0])
        if not self._has_table(table):
            raise KitError("storage.missing_table", table=table)
        return self._clean_header(table, [cell(v) for v in self._read_header(table)])

    def read(self, table: str, *, fresh: bool = False, max_age: float | None = None,
             require: Iterable[str] = ()) -> list[dict[str, str]]:
        """Every row of ``table`` as {column: text}. ``fresh`` (or ``max_age=0``) reads the backend; ``require``
        raises ``storage.missing_columns`` unless the table has those columns (checked on the same read)."""
        header, rows = self._load(table, max_age=self._max_age(fresh, max_age))
        self._check_required(table, header, require)
        return [dict(zip(header, values, strict=True)) for _, values in rows]

    def find(self, table: str, column: str, value, *, fresh: bool = False,
             max_age: float | None = None) -> list[dict[str, str]]:
        header, rows = self._load(table, max_age=self._max_age(fresh, max_age))
        self._check_known(table, [column], header)
        index, value = header.index(column), cell(value)
        return [dict(zip(header, v, strict=True)) for _, v in rows if v[index] == value]

    def require_columns(self, table: str, columns: Iterable[str]) -> None:
        """Raise unless ``table`` exists and has every column in ``columns`` (check before a feature relies on it)."""
        self._check_required(table, self.columns(table), columns)

    # ----------------------------------------------------------------------------------------- writing
    def append(self, table: str, row: dict, *, require: Iterable[str] = ()) -> dict[str, str]:
        """Append ``row`` (missing columns are left empty) and return it as stored. Reads only the header row."""
        with self._lock:
            header = self.columns(table, max_age=0)
            self._check_required(table, header, require)
            return self._append_rows(table, header, [row])[0]

    def insert(self, table: str, row: dict, id_column: str) -> str:
        """Append ``row`` with ``id_column`` set to one more than the largest integer id in the table; returns the
        new id. Reading the ids and appending happen under one lock, on fresh data."""
        return self.append_many(table, [row], id_column=id_column)[0][id_column]

    def append_many(self, table: str, rows: Iterable[dict], *, id_column: str | None = None) -> list[dict[str, str]]:
        """Append several rows in one write (one request on Google Sheets, one save of a workbook) and return them as
        stored. With ``id_column`` they are numbered like :meth:`insert`."""
        with self._lock:
            if id_column is None:
                header, rows = self.columns(table, max_age=0), list(rows)
            else:
                header, present = self._load(table, max_age=0)
                self._check_known(table, [id_column], header)
                index = header.index(id_column)
                ids = [int(v[index].strip()) for _, v in present if _INTEGER.fullmatch(v[index].strip())]
                rows = [{**row, id_column: str(n)} for n, row in enumerate(rows, start=max(ids, default=0) + 1)]
            return self._append_rows(table, header, rows) if rows else []

    def update(self, table: str, key_column: str, key, values: dict) -> dict[str, str]:
        """Change ``values`` in the one row whose ``key_column`` equals ``key``, and no other cell of it; returns the
        row as stored."""
        with self._lock:
            header, rows = self._load(table, max_age=0)
            self._check_known(table, [key_column, *values], header)
            index, key = header.index(key_column), cell(key)
            hits = [(n, v) for n, v in rows if v[index] == key]
            if not hits:
                raise KitError("storage.not_found", table=table, column=key_column, key=key)
            if len(hits) > 1:
                raise KitError("storage.duplicate_key", table=table, column=key_column, key=key, count=len(hits))
            number, old = hits[0]
            new = {c: self._fitting(table, c, v) for c, v in values.items()}
            if new:
                self._write_cells(table, number, {header.index(c): text for c, text in new.items()})
                self._cache.pop(table, None)
            return {**dict(zip(header, old, strict=True)), **new}

    # ----------------------------------------------------------------------------------------- helpers
    def _max_age(self, fresh: bool, max_age: float | None) -> float:
        if fresh:
            return 0.0
        return self.cache_seconds if max_age is None else max_age

    def _cached(self, table: str, max_age: float):
        hit = self._cache.get(table)
        if hit and max_age > 0 and time.monotonic() - hit[0] < max_age:
            return hit[1], hit[2]
        return None

    def _clean_header(self, table: str, raw: list[str]) -> list[str]:
        header = list(raw)
        while header and not header[-1].strip():
            header.pop()
        if not header or any(not c.strip() for c in header) or len(set(header)) != len(header):
            raise KitError("storage.bad_header", table=table)
        return header

    def _load(self, table: str, *, max_age: float) -> tuple[list[str], list[tuple[int, list[str]]]]:
        """(header, [(sheet row number, values padded to the header)]); rows that are entirely empty are skipped.
        Every load is kept, so that a later read with a ``max_age`` can reuse it."""
        with self._lock:
            hit = self._cached(table, max_age)
            if hit is not None:
                return hit
            if not self._has_table(table):
                raise KitError("storage.missing_table", table=table)
            raw = [[cell(v) for v in r] for r in self._read_values(table)]
            header = self._clean_header(table, raw[0] if raw else [])
            rows = []
            for number, values in enumerate(raw[1:], start=2):
                values = (values + [""] * len(header))[:len(header)]
                if any(v.strip() for v in values):
                    rows.append((number, values))
            self._cache[table] = (time.monotonic(), header, rows)
            return header, rows

    def _append_rows(self, table: str, header: list[str], rows: list[dict]) -> list[dict[str, str]]:
        for row in rows:
            self._check_known(table, row, header)
        stored = [{c: self._fitting(table, c, row.get(c)) for c in header} for row in rows]
        self._append_values(table, [list(row.values()) for row in stored])
        self._cache.pop(table, None)
        return stored

    def _fitting(self, table: str, column: str, value) -> str:
        text = cell(value)
        if self.max_cell is not None and len(text) > self.max_cell:
            raise KitError("storage.too_long", table=table, column=column, length=len(text), limit=self.max_cell)
        return text

    @staticmethod
    def _check_required(table: str, header: list[str], columns: Iterable[str]) -> None:
        missing = [c for c in columns if c not in header]
        if missing:
            raise KitError("storage.missing_columns", table=table, columns=", ".join(missing))

    def _check_known(self, table: str, columns: Iterable[str], header: list[str]) -> None:
        unknown = [c for c in columns if c not in header]
        if unknown:
            raise KitError("storage.unknown_columns", table=table, columns=", ".join(unknown))

    # ----------------------------------------------------------------------------------------- primitives
    def _has_table(self, table: str) -> bool:
        return table in self.table_names()

    def _read_header(self, table: str) -> list:
        """The first row of the table; backends that can read one row more cheaply override this."""
        rows = self._read_values(table)
        return list(rows[0]) if rows else []

    @abstractmethod
    def table_names(self) -> list[str]:
        """Names of the tables (sheets)."""

    @abstractmethod
    def _read_values(self, table: str) -> list[list]:
        """All cells of the table, header first, as a list of rows."""

    @abstractmethod
    def _append_values(self, table: str, rows: list[list[str]]) -> None:
        """Add ``rows`` after the last row, in one write."""

    @abstractmethod
    def _write_cells(self, table: str, number: int, cells: dict[int, str]) -> None:
        """Overwrite ``cells`` (column index from 0 -> text) of sheet row ``number`` (1 is the header)."""


class MemoryStorage(Storage):
    """Tables held in memory; ``tables`` maps a table name to its column names (and optionally rows). Each object
    holds its own data, so it has its own lock."""

    def __init__(self, tables: dict[str, list[str]] | None = None, *, production: bool = False,
                 rows: dict[str, list[dict]] | None = None):
        super().__init__(production=production)
        self._tables: dict[str, list[list[str]]] = {name: [list(cols)] for name, cols in (tables or {}).items()}
        for name, items in (rows or {}).items():
            for item in items:
                self.append(name, item)

    def add_table(self, name: str, columns: list[str]) -> None:
        with self._lock:
            if name in self._tables:
                raise ValueError(f"table {name!r} exists")
            self._tables[name] = [list(columns)]

    def table_names(self) -> list[str]:
        return list(self._tables)

    def _read_values(self, table: str) -> list[list]:
        return [list(r) for r in self._tables[table]]

    def _append_values(self, table: str, rows: list[list[str]]) -> None:
        self._tables[table] += [list(r) for r in rows]

    def _write_cells(self, table: str, number: int, cells: dict[int, str]) -> None:
        row = self._tables[table][number - 1]
        for index, text in cells.items():
            row[index] = text


__all__ = ["Storage", "MemoryStorage", "cell", "escape_formula", "require_test_data", "shared_lock",
           "FORMULA_PREFIXES"]
