"""Checking a login, pausing sign-in after repeated failures, and changing a password.

Rules, each against a known way such systems get attacked:

- **One answer for every failure.** A wrong password, an unknown username, a deactivated account and a paused
  sign-in all raise ``login.invalid`` ("Incorrect username or password"), so the answer does not tell whether an
  account exists. Show the fixed rule text (:meth:`LoginThrottle.rule`) next to the form instead of counting down.
  An unknown username, or an account without a usable hash, is checked against a dummy hash made with the same
  ``hasher``, so it takes as long as a real one (while a table still holds hashes of another format, those answer
  in their own time until they are upgraded).
- **Pause, not lock.** After ``attempts`` failures, sign-in for that username is refused for ``minutes``; unknown
  usernames are counted too. Failures are forgotten ``minutes`` after the last one. A permanent lock would let
  anyone who knows a username shut its owner out (all administrators at once, if their usernames are known). An
  administrator can lift the pause early.
- **Parallel guesses count too.** A password check takes a noticeable time, so without care a burst of simultaneous
  attempts would all start before the first failure is recorded. No more checks run at once for a username (or a
  client) than it has failures left; further attempts wait for one of them to end.
- **Many usernames from one place.** Trying one common password on many usernames ("password spraying") fails
  only once per username. Pass ``client`` (for example the client's IP address, as the web framework reports it)
  and the client is paused too after ``client_attempts`` failures, whichever usernames it tried. A success does
  not clear the client's count, so an attacker cannot reset it by signing in to an account of their own. Behind a
  reverse proxy, make sure this is the visitor's address: with the proxy's own address everybody is one client,
  and with a header the visitor can write it is whatever they like.
- **Changing a password asks for the current one**, and wrong guesses are paused the same way when a throttle is
  given, so an unattended session cannot be used to find the password by trying.
- **The counts live in the process** (a dict, cleaned of expired entries as it grows) unless you pass a shared
  ``store``; with several servers, pass one backed by a database or Redis (string keys, tuple values). Attempts on
  different servers at the same moment do not wait for each other, so allow for one extra burst per server.
"""

from __future__ import annotations

import secrets
import threading
import time
from collections.abc import Callable, Iterator, MutableMapping
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass

from internal_tool_kit import passwords
from internal_tool_kit.accounts import MAX_USERNAME, Account, normalize_username
from internal_tool_kit.i18n import KitError, Message, register

register("login.invalid", "Incorrect username or password.", "帳號或密碼錯誤。")
register("login.rule", "After {attempts} failed attempts in a row, sign-in is paused for {minutes} minutes.",
         "連續輸入錯誤 {attempts} 次後，將暫停登入 {minutes} 分鐘。")
register("login.change_paused", "Too many wrong current passwords. Try again in {minutes} minutes.",
         "目前密碼輸入錯誤次數過多，請 {minutes} 分鐘後再試。")

_dummy_hashes: tuple[str, ...] = ()        # one for each hasher in use, the newest first
_PRUNE_FROM = 1024


def _dummy(hasher: passwords.Hasher | None = None) -> str:
    """A hash of a random password, made with ``hasher`` so that checking it takes as long as checking a real one."""
    global _dummy_hashes
    dummy = next((h for h in _dummy_hashes if not passwords.needs_rehash(h, hasher)), None)
    if dummy is None:
        dummy = passwords.hash_password(secrets.token_urlsafe(16), hasher)
        _dummy_hashes = (dummy, *_dummy_hashes[:7])
    return dummy


class LoginThrottle:
    """Failure counts per username (and per client, if given), each paused after its limit."""

    def __init__(self, attempts: int = 5, minutes: float = 15, *, client_attempts: int = 20,
                 store: MutableMapping | None = None, clock: Callable[[], float] = time.time):
        self.attempts, self.minutes, self.client_attempts, self.clock = attempts, minutes, client_attempts, clock
        self._own_store = store is None
        self.store = {} if store is None else store     # key -> (failures, paused until, last failure)
        self._prune_at = _PRUNE_FROM
        self._turn = threading.Condition()          # guards the counts; notified when a password check ends
        self._checking: dict[str, int] = {}         # key -> password checks running now

    def rule(self) -> Message:
        return Message("login.rule", {"attempts": self.attempts, "minutes": self.minutes})

    # keys never collide: a username typed as "client:..." becomes "user:client:..."
    @staticmethod
    def _user(username: str) -> str:
        # keep keys short, but one character longer than any username, so that no overlong name counts for a real one
        return "user:" + normalize_username(username)[:MAX_USERNAME + 1]

    @staticmethod
    def _client(client: str) -> str:
        return "client:" + str(client)

    @staticmethod
    def _change(account_id: str) -> str:
        return "change:" + str(account_id)

    def _state(self, key: str) -> tuple[int, float, float]:
        failures, until, last = self.store.get(key, (0, 0.0, 0.0))
        now = self.clock()
        if (until and now >= until) or (not until and now - last >= self.minutes * 60):
            return 0, 0.0, 0.0                              # the pause is over, or the failures are old
        return failures, until, last

    def _paused(self, key: str) -> bool:
        return self._state(key)[1] > self.clock()

    def _fail(self, key: str, limit: int) -> None:
        with self._turn:
            failures, until, _ = self._state(key)
            failures, now = failures + 1, self.clock()
            if failures >= limit:
                until = now + self.minutes * 60
            self.store[key] = (failures, until, now)
            if self._own_store and len(self.store) >= self._prune_at:
                self.prune()
                self._prune_at = max(_PRUNE_FROM, 2 * len(self.store))

    @contextmanager
    def _attempt(self, limits: dict[str, int]) -> Iterator[bool]:
        """Around one password check: yields whether it may run (no key of ``limits`` is paused). While as many
        checks are running as the key has failures left, it waits for one to end. Record a failure inside."""
        def free(key: str, limit: int) -> bool:
            running = self._checking.get(key, 0)
            return not running or self._state(key)[0] + running < limit

        def paused() -> bool:
            return any(self._paused(key) for key in limits)

        with self._turn:
            self._turn.wait_for(lambda: paused() or all(free(key, limit) for key, limit in limits.items()))
            admitted = not paused()
            if admitted:
                for key in limits:
                    self._checking[key] = self._checking.get(key, 0) + 1
        try:
            yield admitted
        finally:
            if admitted:
                with self._turn:
                    for key in limits:
                        self._checking[key] -= 1
                        if not self._checking[key]:
                            del self._checking[key]
                    self._turn.notify_all()

    def _limits(self, username: str, client: str | None) -> dict[str, int]:
        limits = {self._user(username): self.attempts}
        if client is not None:
            limits[self._client(client)] = self.client_attempts
        return limits

    def prune(self) -> int:
        """Drop entries that no longer count (pause over, or failures older than ``minutes``); returns how many."""
        with self._turn:
            expired = [k for k in list(self.store) if self._state(k) == (0, 0.0, 0.0)]
            for k in expired:
                self.store.pop(k, None)
        return len(expired)

    def is_paused(self, username: str, client: str | None = None) -> bool:
        return self._paused(self._user(username)) or (client is not None and self._paused(self._client(client)))

    def failure(self, username: str, client: str | None = None) -> None:
        for key, limit in self._limits(username, client).items():
            self._fail(key, limit)

    def _forget(self, key: str) -> None:
        with self._turn:
            self.store.pop(key, None)

    def success(self, username: str) -> None:
        self._forget(self._user(username))

    def unlock(self, username: str, account_id: str | None = None) -> None:
        """Lift a pause early (an administrator re-enabling an account, or a password reset). With ``account_id``
        also the pause on changing the password: after a reset the person has to change it at once."""
        self._forget(self._user(username))
        if account_id is not None:
            self._forget(self._change(account_id))

    def unlock_client(self, client: str) -> None:
        self._forget(self._client(client))


@dataclass(frozen=True)
class LoginResult:
    account: Account
    must_change_password: bool
    new_hash: str | None = None       # set when the stored hash should be replaced (older format or parameters)


def authenticate(username: str, password: str, *, find_account: Callable[[str], Account | None],
                 throttle: LoginThrottle, client: str | None = None,
                 hasher: passwords.Hasher | None = None) -> LoginResult:
    """The account for a correct username and password; otherwise ``KitError("login.invalid")``.

    ``find_account`` looks an account up by username (for example ``AccountStore.find_by_username``). ``client``
    identifies where the attempt comes from (see the module text). ``hasher`` is the format to keep hashes in, if
    not the default. When ``result.new_hash`` is set, store it (``AccountStore.update(id, password_hash=...)``);
    this upgrades old hashes as users log in."""
    name, hashers, dummy = normalize_username(username), (hasher,) if hasher else (), _dummy(hasher)
    with throttle._attempt(throttle._limits(name, client)) as admitted:
        if not admitted:
            passwords.check_password(password, dummy, hashers)
            raise KitError("login.invalid")
        account = find_account(name)
        ok = passwords.check_password(password, account.password_hash, hashers) if account else None
        if ok is None:                                  # nothing was checked: take as long as if it had been
            passwords.check_password(password, dummy, hashers)
        if not (ok and account.active):
            throttle.failure(name, client)
            raise KitError("login.invalid")
        throttle.success(name)
    new_hash = passwords.hash_password(password, hasher) if passwords.needs_rehash(account.password_hash, hasher) \
        else None
    return LoginResult(account, account.must_change_password, new_hash)


def new_password_hash(account: Account, current: str, new: str, *, throttle: LoginThrottle | None = None,
                      hasher: passwords.Hasher | None = None, **policy) -> str:
    """Check a password change made by the account holder and return the hash to store
    (``AccountStore.set_password(id, hash, must_change_password=False)``, which ends every session of the account:
    issue a new token for this one).
    With ``throttle``, ``throttle.attempts`` wrong current passwords pause changes for ``throttle.minutes``
    (``login.change_paused``). ``policy`` goes to :func:`passwords.check_policy`."""
    key = LoginThrottle._change(account.account_id)
    with nullcontext(True) if throttle is None else throttle._attempt({key: throttle.attempts}) as admitted:
        if not admitted:
            raise KitError("login.change_paused", minutes=throttle.minutes)
        if not passwords.verify_password(current, account.password_hash, (hasher,) if hasher else ()):
            if throttle is not None:
                throttle._fail(key, throttle.attempts)
            raise KitError("password.current_wrong")
        if throttle is not None:
            throttle._forget(key)
    if new == current:
        raise KitError("password.same_as_old")
    passwords.check_policy(new, username=account.username, **policy)
    return passwords.hash_password(new, hasher)
