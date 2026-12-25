"""The storage interface, run on every backend."""

import threading

import pytest

from internal_tool_kit.i18n import KitError
from internal_tool_kit.storage import MemoryStorage, escape_formula, require_test_data
from internal_tool_kit.storage.excel import ExcelStorage
from internal_tool_kit.storage.sheets import SheetsStorage

from .fake_gspread import FakeSpreadsheet

TABLES = {"items": ["item_id", "name", "owner_id", "note"], "empty": ["a", "b"]}


@pytest.fixture(params=["memory", "excel", "sheets"])
def store(request, tmp_path):
    if request.param == "memory":
        return MemoryStorage(TABLES)
    if request.param == "excel":
        return ExcelStorage.create(tmp_path / "data.xlsx", TABLES)
    return SheetsStorage(FakeSpreadsheet(TABLES), production=False)


def test_insert_numbers_rows_and_reads_them_back_as_text(store):
    assert store.insert("items", {"name": "pump", "owner_id": 7}, "item_id") == "1"
    assert store.insert("items", {"name": "valve"}, "item_id") == "2"
    rows = store.read("items")
    assert rows == [{"item_id": "1", "name": "pump", "owner_id": "7", "note": ""},
                    {"item_id": "2", "name": "valve", "owner_id": "", "note": ""}]
    assert store.find("items", "owner_id", 7) == rows[:1]


def test_ids_continue_after_the_largest_integer_and_ignore_other_values(store):
    store.append("items", {"item_id": "41", "name": "a"})
    store.append("items", {"item_id": "draft", "name": "b"})
    store.append("items", {"item_id": "9", "name": "c"})
    assert store.insert("items", {"name": "d"}, "item_id") == "42"


def test_update_changes_only_the_given_columns_of_one_row(store):
    store.insert("items", {"name": "pump", "note": "old"}, "item_id")
    store.insert("items", {"name": "valve"}, "item_id")
    assert store.update("items", "item_id", 1, {"note": "new"})["name"] == "pump"
    assert [r["note"] for r in store.read("items", fresh=True)] == ["new", ""]


def test_update_refuses_a_missing_or_repeated_key(store):
    store.append("items", {"item_id": "5", "name": "a"})
    store.append("items", {"item_id": "5", "name": "b"})
    with pytest.raises(KitError) as exc:
        store.update("items", "item_id", "6", {"note": "x"})
    assert exc.value.key == "storage.not_found"
    with pytest.raises(KitError) as exc:
        store.update("items", "item_id", "5", {"note": "x"})
    assert exc.value.key == "storage.duplicate_key"
    assert [r["note"] for r in store.read("items", fresh=True)] == ["", ""]


def test_unknown_tables_and_columns_are_refused_not_dropped(store):
    with pytest.raises(KitError) as exc:
        store.read("nope")
    assert exc.value.key == "storage.missing_table"
    with pytest.raises(KitError) as exc:
        store.append("items", {"name": "a", "colour": "red"})
    assert exc.value.key == "storage.unknown_columns"
    with pytest.raises(KitError) as exc:
        store.update("items", "item_id", "1", {"colour": "red"})
    assert exc.value.key == "storage.unknown_columns"
    assert store.read("items") == []


def test_require_columns_names_what_is_missing(store):
    store.require_columns("items", ["item_id", "note"])
    with pytest.raises(KitError) as exc:
        store.require_columns("items", ["item_id", "created_at", "actor"])
    assert exc.value.key == "storage.missing_columns"
    assert "created_at, actor" in exc.value.text("en")
    assert "created_at, actor" in exc.value.text("zh-TW")


def test_formula_like_text_is_stored_and_read_back_as_text(store):
    for text in ("=1+1", '=HYPERLINK("http://example.com","x")', "+886 2 1234", "-5", "@user"):
        store.append("items", {"item_id": text[:3], "name": text})
    assert [r["name"] for r in store.read("items", fresh=True)] == [
        "=1+1", '=HYPERLINK("http://example.com","x")', "+886 2 1234", "-5", "@user"]


def test_empty_rows_are_skipped_and_updates_hit_the_right_sheet_row(store):
    store.append("items", {"item_id": "1", "name": "a"})
    store.update("items", "item_id", "1", {"item_id": "", "name": ""})   # blank out the row
    store.append("items", {"item_id": "2", "name": "b"})
    store.update("items", "item_id", "2", {"note": "n"})
    assert store.read("items", fresh=True) == [{"item_id": "2", "name": "b", "owner_id": "", "note": "n"}]


def test_concurrent_inserts_get_distinct_ids(store):
    ids, errors = [], []

    def work():
        try:
            for _ in range(5):
                ids.append(store.insert("items", {"name": "x"}, "item_id"))
        except Exception as exc:  # noqa: BLE001  (collected and asserted below)
            errors.append(exc)

    threads = [threading.Thread(target=work) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    assert sorted(ids, key=int) == [str(i) for i in range(1, 21)]


def test_bad_headers_are_refused():
    store = MemoryStorage({"dup": ["a", "a"], "blank": ["a", "", "b"], "none": []})
    for table in ("dup", "blank", "none"):
        with pytest.raises(KitError) as exc:
            store.read(table)
        assert exc.value.key == "storage.bad_header"


def test_reads_may_be_cached_but_writes_always_see_fresh_data():
    sheet = FakeSpreadsheet(TABLES)
    store = SheetsStorage(sheet, production=False, cache_seconds=60)
    store.insert("items", {"name": "a"}, "item_id")
    assert len(store.read("items")) == 1
    # someone adds a row directly in the spreadsheet: a cached read does not see it, an insert does
    sheet.sheets["items"].rows.append(["2", "typed by hand", "", ""])
    assert len(store.read("items")) == 1
    assert store.insert("items", {"name": "b"}, "item_id") == "3"
    assert [r["item_id"] for r in store.read("items")] == ["1", "2", "3"]


def test_sheets_backend_lists_worksheets_only_when_a_table_is_new():
    sheet = FakeSpreadsheet(TABLES)
    store = SheetsStorage(sheet, production=False)
    for _ in range(5):
        store.read("items")
    assert sheet.listings == 1


def test_excel_cells_are_text_on_disk_and_external_edits_are_seen(tmp_path):
    import openpyxl

    path = tmp_path / "data.xlsx"
    store = ExcelStorage.create(path, TABLES)
    store.append("items", {"item_id": "1", "name": "=1+1"})
    cell = openpyxl.load_workbook(path)["items"]["B2"]
    assert (cell.value, cell.data_type) == ("=1+1", "s")
    # edit the file with another program (here openpyxl), then read through the same storage object
    book = openpyxl.load_workbook(path)
    book["items"].append(["2", "added outside", "", ""])
    book.save(path)
    assert [r["name"] for r in store.read("items")] == ["=1+1", "added outside"]
    assert not list(tmp_path.glob("*.tmp"))


def test_production_storage_is_refused_by_test_tools(tmp_path):
    require_test_data(MemoryStorage(TABLES))
    assert SheetsStorage(FakeSpreadsheet(TABLES)).production
    with pytest.raises(KitError) as exc:
        require_test_data(SheetsStorage(FakeSpreadsheet(TABLES)))
    assert exc.value.key == "storage.production_refused"
    with pytest.raises(KitError):
        require_test_data(ExcelStorage.create(tmp_path / "prod.xlsx", TABLES, production=True))


@pytest.mark.parametrize("text, escaped", [("=SUM(A1)", "'=SUM(A1)"), ("+1", "'+1"), ("-1", "'-1"), ("@x", "'@x"),
                                           ("\tx", "'\tx"), ("\n=1", "'\n=1"), ("＝1", "'＝1"), ("plain", "plain"),
                                           ("a=b", "a=b"), ("", "")])
def test_escape_formula_for_csv_exports(text, escaped):
    assert escape_formula(text) == escaped


def test_ids_ignore_digits_that_are_not_plain_integers(store):
    store.append("items", {"item_id": "²", "name": "superscript"})     # str.isdigit() would accept it
    store.append("items", {"item_id": " 7 ", "name": "spaces"})
    store.append("items", {"item_id": "3.0", "name": "float"})
    assert store.insert("items", {"name": "next"}, "item_id") == "8"


def test_storage_objects_of_the_same_data_share_one_lock(tmp_path):
    book = FakeSpreadsheet(TABLES)
    assert SheetsStorage(book).lock is SheetsStorage(book).lock
    assert SheetsStorage(book).lock is not SheetsStorage(FakeSpreadsheet(TABLES)).lock
    path = tmp_path / "data.xlsx"
    first = ExcelStorage.create(path, TABLES)
    assert ExcelStorage(path).lock is first.lock
    assert ExcelStorage(tmp_path / "." / "data.xlsx").lock is first.lock
    assert MemoryStorage(TABLES).lock is not MemoryStorage(TABLES).lock


def test_two_storage_objects_of_one_spreadsheet_give_distinct_ids(monkeypatch):
    # one storage object per user session must not weaken the lock: slow reads widen any race
    import time

    from .fake_gspread import FakeWorksheet

    real = FakeWorksheet.get_all_values
    monkeypatch.setattr(FakeWorksheet, "get_all_values", lambda self: (time.sleep(0.005), real(self))[1])
    book = FakeSpreadsheet(TABLES)
    ids = []

    def work():
        session_storage = SheetsStorage(book, production=False)
        for _ in range(5):
            ids.append(session_storage.insert("items", {"name": "x"}, "item_id"))

    threads = [threading.Thread(target=work) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(ids, key=int) == [str(i) for i in range(1, 21)]


def test_sheets_requests_per_operation():
    book = FakeSpreadsheet(TABLES)
    store = SheetsStorage(book, production=False)
    store.read("items")                                  # first use lists the worksheets once
    for operation, reads, writes in [
        (lambda: store.read("items"), 1, 0),
        (lambda: store.read("items", require=["item_id", "name", "note"]), 1, 0),
        (lambda: store.require_columns("items", ["item_id", "name", "owner_id", "note"]), 1, 0),   # header row
        (lambda: store.append("items", {"name": "a"}), 1, 1),                                     # header row
        (lambda: store.insert("items", {"name": "b"}, "item_id"), 1, 1),
        (lambda: store.append_many("items", [{"name": "c"}, {"name": "d"}], id_column="item_id"), 1, 1),
        (lambda: store.update("items", "item_id", "1", {"note": "n", "name": "e"}), 1, 1),
    ]:
        book.reset_counts()
        operation()
        assert book.requests == {"read": reads, "write": writes}


def test_max_age_reuses_a_read_within_its_age(monkeypatch):
    import internal_tool_kit.storage as storage_module

    now = [100.0]
    monkeypatch.setattr(storage_module.time, "monotonic", lambda: now[0])
    book = FakeSpreadsheet(TABLES)
    store = SheetsStorage(book, production=False)
    store.read("items")
    book.reset_counts()
    store.read("items", max_age=5)
    store.columns("items", max_age=5)
    assert book.requests["read"] == 0
    now[0] += 5
    store.read("items", max_age=5)
    assert book.requests["read"] == 1
    store.read("items", max_age=5, fresh=True)           # fresh wins
    assert book.requests["read"] == 2


def test_sheets_retries_reads_after_quota_and_server_errors():
    waits = []
    book = FakeSpreadsheet(TABLES)
    store = SheetsStorage(book, production=False, sleep=waits.append)
    store.read("items")
    book.fail(429, 503)
    assert store.read("items") == []
    assert len(waits) == 2 and 1 <= waits[0] < 2 and 2 <= waits[1] < 3
    book.fail(403)                                       # not retryable: raised at once
    with pytest.raises(Exception, match="HTTP 403"):
        store.read("items")
    assert len(waits) == 2


def test_sheets_retries_a_write_only_after_a_quota_refusal():
    waits = []
    book = FakeSpreadsheet(TABLES)
    store = SheetsStorage(book, production=False, sleep=waits.append)
    store.read("items")
    sheet = book.sheets["items"]
    real_append = sheet.append_rows
    outcomes = iter([429, None])

    def append_once_refused(*args, **kwargs):
        code = next(outcomes)
        if code:
            from .fake_gspread import FakeAPIError
            raise FakeAPIError(code)
        return real_append(*args, **kwargs)

    sheet.append_rows = append_once_refused
    store.append("items", {"name": "a"})
    assert [r["name"] for r in store.read("items")] == ["a"] and len(waits) == 1
    outcomes = iter([503])
    with pytest.raises(Exception, match="HTTP 503"):     # may have happened: never repeated
        store.append("items", {"name": "b"})


def test_an_update_refused_for_the_quota_is_repeated_with_the_same_cells():
    book = FakeSpreadsheet(TABLES)
    store = SheetsStorage(book, production=False, sleep=lambda s: None)
    store.append_many("items", [{"item_id": "1", "name": "a"}, {"item_id": "2", "name": "b"}])
    book.fail(None, 429, 429)                            # the read before the update passes, the write is refused twice
    store.update("items", "item_id", "2", {"name": "c", "note": "x"})
    assert [(r["name"], r["note"]) for r in store.read("items")] == [("a", ""), ("c", "x")]


def test_retries_give_up_after_the_limit_with_capped_waits():
    waits = []
    book = FakeSpreadsheet(TABLES)
    store = SheetsStorage(book, production=False, retries=7, max_backoff=10, sleep=waits.append)
    store.read("items")
    book.fail(*[429] * 8)
    with pytest.raises(Exception, match="HTTP 429"):
        store.read("items")
    assert len(waits) == 7 and max(waits) == 10


def test_append_many_numbers_the_rows_and_writes_all_or_nothing(store):
    store.insert("items", {"name": "a"}, "item_id")
    rows = store.append_many("items", ({"name": n} for n in "bc"), id_column="item_id")
    assert [(r["item_id"], r["name"], r["note"]) for r in rows] == [("2", "b", ""), ("3", "c", "")]
    assert store.append_many("items", [{"item_id": "9"}])[0]["item_id"] == "9"
    with pytest.raises(KitError) as exc:
        store.append_many("items", [{"name": "d"}, {"colour": "red"}], id_column="item_id")
    assert exc.value.key == "storage.unknown_columns"
    assert store.append_many("items", []) == []
    assert [r["item_id"] for r in store.read("items", fresh=True)] == ["1", "2", "3", "9"]


def test_an_update_writes_only_the_cells_it_changes(tmp_path):
    import openpyxl

    path = tmp_path / "data.xlsx"
    store = ExcelStorage.create(path, {"orders": ["id", "quantity", "total", "status"]})
    book = openpyxl.load_workbook(path)
    book["orders"].append(["1", 3, "=B2*2", "open"])     # people keep a number and a formula in the sheet
    book.save(path)
    assert store.update("orders", "id", "1", {"status": "closed"})["status"] == "closed"
    cells = openpyxl.load_workbook(path)["orders"][2]
    assert [(c.value, c.data_type) for c in cells] == [("1", "s"), (3, "n"), ("=B2*2", "f"), ("closed", "s")]

    sheet = FakeSpreadsheet({"wide": [f"c{i}" for i in range(28)]})
    store = SheetsStorage(sheet, production=False)
    store.append("wide", {"c0": "1"})
    store.update("wide", "c0", "1", {"c1": "x", "c27": "y"})
    assert sheet.sheets["wide"].writes == ["append 1", "update B2 AB2"]
    row = store.read("wide")[0]
    assert (row["c0"], row["c1"], row["c26"], row["c27"]) == ("1", "x", "", "y")


def test_a_workbook_that_cannot_be_saved_keeps_nothing_of_the_change(tmp_path, monkeypatch):
    import os

    store = ExcelStorage.create(tmp_path / "data.xlsx", TABLES)
    store.insert("items", {"name": "a"}, "item_id")
    with monkeypatch.context() as patch:
        def refuse(*args):
            raise PermissionError("open in Excel")
        patch.setattr(os, "replace", refuse)
        with pytest.raises(PermissionError):
            store.insert("items", {"name": "refused"}, "item_id")
        with pytest.raises(PermissionError):
            store.update("items", "item_id", "1", {"name": "refused"})
    with pytest.raises(Exception, match="cannot be used"):    # openpyxl refuses control characters
        store.insert("items", {"name": "a\x0bb"}, "item_id")
    assert [r["name"] for r in store.read("items", fresh=True)] == ["a"]
    store.insert("items", {"name": "b"}, "item_id")
    assert [r["name"] for r in ExcelStorage(tmp_path / "data.xlsx").read("items")] == ["a", "b"]
    assert not list(tmp_path.glob("*.tmp"))


def test_a_text_longer_than_a_cell_is_refused_not_cut(tmp_path):
    excel = ExcelStorage.create(tmp_path / "data.xlsx", TABLES)
    sheets = SheetsStorage(FakeSpreadsheet(TABLES), production=False)
    for store, limit in ((excel, 32_767), (sheets, 50_000)):
        store.append("items", {"item_id": "1", "note": "x" * limit})
        assert len(store.read("items")[0]["note"]) == limit
        for write in (lambda s=store, n=limit: s.append("items", {"note": "x" * (n + 1)}),
                      lambda s=store, n=limit: s.update("items", "item_id", "1", {"note": "x" * (n + 1)})):
            with pytest.raises(KitError) as exc:
                write()
            assert exc.value.key == "storage.too_long" and "note" in exc.value.text("zh-TW")
        assert len(store.read("items", fresh=True)) == 1


def test_the_calls_to_gspread_fit_its_methods():
    # the stand-in cannot notice a method that gspread renames or a parameter it drops
    import inspect

    import gspread

    sheet = gspread.Worksheet
    inspect.signature(sheet.append_rows).bind(None, [], value_input_option="RAW", insert_data_option="INSERT_ROWS",
                                              table_range="A1")
    inspect.signature(sheet.batch_update).bind(None, [], value_input_option="RAW")
    inspect.signature(sheet.get_all_values).bind(None)
    inspect.signature(sheet.row_values).bind(None, 1)
    inspect.signature(gspread.Spreadsheet.worksheets).bind(None)


def test_a_service_account_gets_a_time_limit_and_no_access_to_drive(monkeypatch):
    import gspread
    from google.oauth2.credentials import Credentials

    from internal_tool_kit.storage.sheets import SCOPES

    made = []

    def from_dict(info, scopes):
        client = gspread.Client(auth=Credentials("token"))
        client.open_by_key = lambda key: FakeSpreadsheet(TABLES, spreadsheet_id=key)
        made.append((client, scopes))
        return client

    monkeypatch.setattr(gspread, "service_account_from_dict", from_dict)
    store = SheetsStorage.from_service_account({}, "key", timeout=20, production=False)
    [(client, scopes)] = made
    assert client.http_client.timeout == 20 and scopes == SCOPES and not any("drive" in s for s in scopes)
    assert store.read("items") == [] and not store.production
