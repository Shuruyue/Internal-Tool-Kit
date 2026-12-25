"""A local ``.xlsx`` workbook as storage, for development on a copy of the real data (requires openpyxl).

Every string is written as a text cell, so a value such as ``=HYPERLINK(...)`` typed by a user stays text
(openpyxl would otherwise store any string that starts with ``=`` as a formula). The workbook is reloaded when the
file changes on disk, and saved through a temporary file so that an interrupted save cannot corrupt it. If a save
fails (on Windows, whenever the file is open in Excel), the error is raised and the change is forgotten, so that it is
neither read back nor saved with the next one. Storage objects of the same file share one lock in the process (keyed
by the resolved path).
"""

from __future__ import annotations

import os
from contextlib import contextmanager, suppress
from pathlib import Path

from internal_tool_kit.storage import Storage


class ExcelStorage(Storage):
    max_cell = 32_767         # Excel's limit; openpyxl would cut a longer text off without a word

    def __init__(self, path: str | os.PathLike, *, production: bool = False, cache_seconds: float = 0.0):
        # storage objects of the same file share one lock in the process
        super().__init__(production=production, cache_seconds=cache_seconds,
                         lock_key=("excel", os.path.normcase(str(Path(path).resolve()))))
        self.path = Path(path)
        self._book = None
        self._mtime: int | None = None

    @staticmethod
    def create(path: str | os.PathLike, tables: dict[str, list[str]], **kwargs) -> ExcelStorage:
        """Write a new workbook with one sheet per table (header row only) and open it."""
        import openpyxl

        book = openpyxl.Workbook()
        book.remove(book.active)
        for name, columns in tables.items():
            book.create_sheet(name).append(list(columns))
        path = Path(path)
        book.save(path)
        return ExcelStorage(path, **kwargs)

    def _workbook(self):
        import openpyxl

        mtime = self.path.stat().st_mtime_ns
        if self._book is None or mtime != self._mtime:
            self._book = openpyxl.load_workbook(self.path)
            self._mtime = mtime
        return self._book

    @contextmanager
    def _changing(self, table: str):
        """The sheet to change, saved when the block ends. After any error the workbook in memory, which then differs
        from the file, is dropped."""
        tmp = self.path.with_name(self.path.name + ".tmp")
        sheet = self._workbook()[table]
        try:
            yield sheet
            self._book.save(tmp)
            os.replace(tmp, self.path)
            self._mtime = self.path.stat().st_mtime_ns
        except BaseException:
            self._book = None
            with suppress(OSError):
                tmp.unlink()
            raise

    def table_names(self) -> list[str]:
        return list(self._workbook().sheetnames)

    def _read_values(self, table: str) -> list[list]:
        return [list(r) for r in self._workbook()[table].iter_rows(values_only=True)]

    @staticmethod
    def _set_cells(sheet, number: int, cells: dict[int, str]) -> None:
        for index, text in cells.items():
            c = sheet.cell(row=number, column=index + 1)
            c.value = text
            c.data_type = "s"        # text, never a formula

    def _append_values(self, table: str, rows: list[list[str]]) -> None:
        present = self._read_values(table)
        last = max((i for i, r in enumerate(present, start=1) if any(v not in (None, "") for v in r)), default=1)
        with self._changing(table) as sheet:
            for number, values in enumerate(rows, start=last + 1):
                self._set_cells(sheet, number, dict(enumerate(values)))

    def _write_cells(self, table: str, number: int, cells: dict[int, str]) -> None:
        with self._changing(table) as sheet:
            self._set_cells(sheet, number, cells)
