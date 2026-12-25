import hashlib
import threading
import time

import pytest

from internal_tool_kit import accounts, login, passwords
from internal_tool_kit.accounts import AccountStore
from internal_tool_kit.i18n import KitError
from internal_tool_kit.login import LoginThrottle, authenticate
from internal_tool_kit.passwords import BcryptHasher
from internal_tool_kit.storage import MemoryStorage


class Clock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now


@pytest.fixture
def store():
    s = AccountStore(MemoryStorage({"accounts": accounts.COLUMNS}))
    s.create("anna", "Anna", "member", passwords.hash_password("river7stone"), must_change_password=False)
    s.create("ben", "Ben", "member", passwords.hash_password("ocean4wind"))
    return s


@pytest.fixture
def clock():
    return Clock()


def attempt(store, throttle, username, password):
    return authenticate(username, password, find_account=store.find_by_username, throttle=throttle)


def test_correct_login_returns_the_account_and_whether_it_must_change_its_password(store, clock):
    t = LoginThrottle(clock=clock)
    assert attempt(store, t, " Anna ", "river7stone").account.username == "anna"
    assert attempt(store, t, "ben", "ocean4wind").must_change_password


def test_every_failure_gives_the_same_answer(store, clock):
    store.update(store.find_by_username("ben").account_id, active=False)
    t = LoginThrottle(attempts=100, clock=clock)
    answers = set()
    for user, pw in [("anna", "wrong1pass"), ("nobody", "river7stone"), ("ben", "ocean4wind"), ("", "")]:
        with pytest.raises(KitError) as exc:
            attempt(store, t, user, pw)
        answers.add((exc.value.key, exc.value.text("en"), exc.value.text("zh-TW")))
    assert answers == {("login.invalid", "Incorrect username or password.", "帳號或密碼錯誤。")}


def test_unknown_usernames_are_hashed_too(store, clock, monkeypatch):
    calls = []
    real = passwords.check_password
    monkeypatch.setattr(passwords, "check_password", lambda *a, **k: calls.append(1) or real(*a, **k))
    with pytest.raises(KitError):
        attempt(store, LoginThrottle(clock=clock), "nobody", "x")
    assert calls == [1]


def test_sign_in_pauses_after_repeated_failures_and_resumes(store, clock):
    t = LoginThrottle(attempts=3, minutes=15, clock=clock)
    for _ in range(3):
        with pytest.raises(KitError):
            attempt(store, t, "anna", "wrong1pass")
    assert t.is_paused("ANNA")
    with pytest.raises(KitError) as exc:                 # even the right password is refused, with the same answer
        attempt(store, t, "anna", "river7stone")
    assert exc.value.key == "login.invalid"
    clock.now += 15 * 60 - 1
    assert t.is_paused("anna")
    clock.now += 2
    assert attempt(store, t, "anna", "river7stone").account.username == "anna"
    assert t.store == {}


def test_unknown_usernames_are_counted_and_an_administrator_can_lift_a_pause(store, clock):
    t = LoginThrottle(attempts=2, clock=clock)
    for _ in range(2):
        with pytest.raises(KitError):
            attempt(store, t, "ghost", "x")
    assert t.is_paused("ghost")
    for _ in range(2):
        with pytest.raises(KitError):
            attempt(store, t, "anna", "wrong1pass")
    t.unlock("anna")
    assert attempt(store, t, "anna", "river7stone")


def test_a_success_resets_the_count(store, clock):
    t = LoginThrottle(attempts=3, clock=clock)
    for _ in range(2):
        with pytest.raises(KitError):
            attempt(store, t, "anna", "wrong1pass")
    attempt(store, t, "anna", "river7stone")
    for _ in range(2):
        with pytest.raises(KitError):
            attempt(store, t, "anna", "wrong1pass")
    assert not t.is_paused("anna")


def test_the_rule_text_is_fixed_and_bilingual(clock):
    rule = LoginThrottle(attempts=5, minutes=15, clock=clock).rule()
    assert rule.text("en") == "After 5 failed attempts in a row, sign-in is paused for 15 minutes."
    assert rule.text("zh-TW") == "連續輸入錯誤 5 次後，將暫停登入 15 分鐘。"


def test_old_hashes_are_upgraded_on_login(store, clock):
    anna = store.find_by_username("anna")
    store.update(anna.account_id, password_hash=BcryptHasher(rounds=4).hash("river7stone"))
    result = attempt(store, LoginThrottle(clock=clock), "anna", "river7stone")
    assert result.new_hash.startswith("scrypt$")
    store.update(anna.account_id, password_hash=result.new_hash)
    assert attempt(store, LoginThrottle(clock=clock), "anna", "river7stone").new_hash is None


def test_password_change_checks_the_current_password_and_the_policy(store):
    anna = store.find_by_username("anna")
    for current, new, key in [("wrong1pass", "new9password", "password.current_wrong"),
                              ("river7stone", "river7stone", "password.same_as_old"),
                              ("river7stone", "short1", "password.too_short"),
                              ("river7stone", "my-anna-2026", "password.contains_username")]:
        with pytest.raises(KitError) as exc:
            login.new_password_hash(anna, current, new)
        assert exc.value.key == key
    new_hash = login.new_password_hash(anna, "river7stone", "new9password")
    changed = store.set_password(anna.account_id, new_hash, must_change_password=False)
    assert changed.password_version == anna.password_version + 1
    assert passwords.verify_password("new9password", changed.password_hash)


def test_failures_are_forgotten_after_the_pause_length(store, clock):
    t = LoginThrottle(attempts=3, minutes=15, clock=clock)
    for _ in range(2):
        with pytest.raises(KitError):
            attempt(store, t, "anna", "wrong1pass")
    clock.now += 15 * 60
    with pytest.raises(KitError):
        attempt(store, t, "anna", "wrong1pass")
    assert not t.is_paused("anna")                      # 1 recent failure, not 3


def test_expired_entries_are_cleaned_as_the_table_grows(store, clock):
    t = LoginThrottle(attempts=5, minutes=15, clock=clock)
    for i in range(3000):
        t.failure(f"nobody{i}")
        clock.now += 1                                  # spread over 50 minutes
    assert len(t.store) < 2000                          # the oldest names were dropped
    clock.now += 15 * 60
    assert t.prune() > 0 and t.store == {}


def test_a_username_cannot_be_used_to_pause_a_client(store, clock):
    t = LoginThrottle(attempts=1, client_attempts=1, clock=clock)
    with pytest.raises(KitError):
        attempt(store, t, "client:10.0.0.9", "x")
    assert not t.is_paused("someone", client="10.0.0.9")


def test_one_client_trying_many_usernames_is_paused(store, clock):
    t = LoginThrottle(attempts=5, client_attempts=3, clock=clock)
    for name in ("u1", "u2", "u3"):                     # one guess each: no username reaches its limit
        with pytest.raises(KitError):
            authenticate(name, "Summer2026", find_account=store.find_by_username, throttle=t, client="10.0.0.9")
    with pytest.raises(KitError) as exc:                # even a right password from that client, same answer
        authenticate("anna", "river7stone", find_account=store.find_by_username, throttle=t, client="10.0.0.9")
    assert exc.value.key == "login.invalid"
    assert authenticate("anna", "river7stone", find_account=store.find_by_username, throttle=t, client="10.0.0.7")
    t.unlock_client("10.0.0.9")
    assert authenticate("anna", "river7stone", find_account=store.find_by_username, throttle=t, client="10.0.0.9")


def test_a_success_does_not_clear_the_clients_count(store, clock):
    t = LoginThrottle(attempts=5, client_attempts=2, clock=clock)
    with pytest.raises(KitError):
        authenticate("u1", "x", find_account=store.find_by_username, throttle=t, client="c")
    authenticate("anna", "river7stone", find_account=store.find_by_username, throttle=t, client="c")
    with pytest.raises(KitError):
        authenticate("u2", "x", find_account=store.find_by_username, throttle=t, client="c")
    assert t.is_paused("anyone", client="c")


def test_wrong_current_passwords_pause_password_changes(store, clock):
    anna = store.find_by_username("anna")
    t = LoginThrottle(attempts=3, minutes=15, clock=clock)
    for _ in range(3):
        with pytest.raises(KitError) as exc:
            login.new_password_hash(anna, "guess1pass", "new9password", throttle=t)
        assert exc.value.key == "password.current_wrong"
    with pytest.raises(KitError) as exc:                # paused: even the right password waits
        login.new_password_hash(anna, "river7stone", "new9password", throttle=t)
    assert exc.value.key == "login.change_paused"
    assert exc.value.text("zh-TW") == "目前密碼輸入錯誤次數過多，請 15 分鐘後再試。"
    assert not t.is_paused("anna")                      # signing in is a separate count
    clock.now += 15 * 60
    assert login.new_password_hash(anna, "river7stone", "new9password", throttle=t)
    assert t.store == {}


class OwnHasher:
    """A hasher the kit does not know, as the Hasher protocol allows."""

    def hash(self, password):
        return "own$" + hashlib.sha256(password.encode()).hexdigest()

    def verify(self, password, stored):
        return self.hash(password) == stored

    def identifies(self, stored):
        return stored.startswith("own$")

    def needs_rehash(self, stored):
        return False


def test_a_hash_in_the_callers_own_format_still_signs_in_after_the_upgrade(store, clock):
    def sign_in():
        return authenticate("anna", "river7stone", find_account=store.find_by_username,
                            throttle=LoginThrottle(clock=clock), hasher=OwnHasher())
    first = sign_in()
    assert first.new_hash.startswith("own$")
    anna = store.update(first.account.account_id, password_hash=first.new_hash)
    assert sign_in().new_hash is None
    assert login.new_password_hash(anna, "river7stone", "ocean4wind", hasher=OwnHasher()).startswith("own$")


@pytest.mark.parametrize("stored", [None, "", "typed by hand", "scrypt$1024$8$1$AAAA", "scrypt$1024$8$1$AAAA$",
                                    f"scrypt${2 ** 70}$8$1$AAAA$AAAA", "$2b$04$cut-off", "$2b$99$" + "." * 53,
                                    "$argon2id$v=19$m=65536"])
def test_names_without_a_usable_hash_are_checked_against_a_dummy_in_the_same_format(store, clock, monkeypatch, stored):
    # otherwise an unknown name, or an account whose cell is empty, answers in another time than a real one
    if stored is not None:
        store.update(store.find_by_username("anna").account_id, password_hash=stored)
    checked = []                                        # the hashes that took the time of a check
    real = passwords.check_password

    def check(password, stored, *args):
        result = real(password, stored, *args)
        if result is not None:
            checked.append(stored)
        return result

    monkeypatch.setattr(passwords, "check_password", check)
    with pytest.raises(KitError):
        authenticate("nobody" if stored is None else "anna", "x", find_account=store.find_by_username,
                     throttle=LoginThrottle(clock=clock), hasher=BcryptHasher(rounds=4))
    assert [s[:7] for s in checked] == ["$2b$04$"]


def test_each_hasher_keeps_its_own_dummy_when_requests_overlap():
    class Interrupted(OwnHasher):
        def needs_rehash(self, stored):
            login._dummy(BcryptHasher(rounds=4))        # another request, between the check and the return
            return False

    own = login._dummy(Interrupted())
    assert own.startswith("own$")
    assert login._dummy(Interrupted()) == own           # not the bcrypt one, which this hasher cannot check
    other = login._dummy(BcryptHasher(rounds=4))
    assert other.startswith("$2b$04$") and login._dummy(BcryptHasher(rounds=4)) == other     # made once each


def test_parallel_guesses_cannot_pass_the_limit(store, clock, monkeypatch):
    real_hash, checked = store.find_by_username("anna").password_hash, []
    real = passwords.check_password

    def slow(password, stored, *args):
        if stored == real_hash:
            checked.append(password)
            time.sleep(0.02)                            # every thread starts before the first check ends
        return real(password, stored, *args)

    monkeypatch.setattr(passwords, "check_password", slow)
    t = LoginThrottle(attempts=3, clock=clock)

    def guess(i):
        with pytest.raises(KitError):
            attempt(store, t, "anna", f"guess{i}")

    threads = [threading.Thread(target=guess, args=(i,)) for i in range(12)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=10)
    assert len(checked) == 3 and t.is_paused("anna") and t._checking == {}


def test_parallel_correct_logins_all_succeed(store, clock):
    t, results = LoginThrottle(attempts=1, client_attempts=1, clock=clock), []

    def sign_in():
        results.append(authenticate("anna", "river7stone", find_account=store.find_by_username, throttle=t,
                                    client="office").account.username)

    threads = [threading.Thread(target=sign_in) for _ in range(6)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=10)
    assert results == ["anna"] * 6 and t.store == {}


def test_a_lookup_that_fails_frees_its_turn(store, clock):
    t = LoginThrottle(attempts=1, clock=clock)

    def broken(name):
        raise RuntimeError("no connection")

    for _ in range(2):
        with pytest.raises(RuntimeError):
            authenticate("anna", "river7stone", find_account=broken, throttle=t)
    assert t._checking == {} and attempt(store, t, "anna", "river7stone")


def test_an_overlong_username_does_not_fill_the_memory(clock):
    t = LoginThrottle(attempts=1, clock=clock)
    t.failure("x" * 1_000_000)
    assert max(map(len, t.store)) < 100 and t.is_paused("x" * 1_000_000)
    assert not t.is_paused("x" * 64)                    # the longest name an account can have is not affected


def test_the_dummys_password_opens_nothing(store, clock, monkeypatch):
    monkeypatch.setattr(login.secrets, "token_urlsafe", lambda n: "dummy")
    store.update(store.find_by_username("anna").account_id, password_hash="")
    for name in ("anna", "nobody"):
        with pytest.raises(KitError):
            attempt(store, LoginThrottle(clock=clock), name, "dummy")
