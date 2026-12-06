"""Интеграционные тесты RedisSessionStorage. Нужен Redis на localhost:6379."""
from __future__ import annotations

import time
import unittest
from types import SimpleNamespace

import redis

from src.mybootstrap_core_itskovichanton.events import event_bus
from src.mybootstrap_core_itskovichanton.redis_service import RedisConfig, RedisService
from src.mybootstrap_core_itskovichanton.validation import ValidationException
from src.mybootstrap_mvc_itskovichanton.exceptions import CoreException
from src.mybootstrap_pyauth_itskovichanton.backend.auth import AuthentificatorImpl, StraightPasswordValidator
from src.mybootstrap_pyauth_itskovichanton.backend.session_storage import (
    EVENT_EXPIRED,
    EVENT_LOGOUT,
    RedisSessionStorage,
    SimpleTokenFactory,
)
from src.mybootstrap_pyauth_itskovichanton.backend.user_repo import InMemUserRepo
from src.mybootstrap_pyauth_itskovichanton.entities import AuthArgs, Session, User


class _Cfg:
    def app_name(self) -> str:
        return f"pyauth_test_{int(time.time() * 1000)}"

    def get_config(self):
        return SimpleNamespace(full_name=self.app_name)


def _redis_up() -> bool:
    try:
        redis.Redis(host="localhost", port=6379).ping()
        return True
    except Exception:
        return False


def _build_storage() -> RedisSessionStorage:
    redis_svc = RedisService.__new__(RedisService)
    redis_svc.config = RedisConfig(host="localhost", port=6379, password=None)
    redis_svc.config_service = _Cfg()

    storage = RedisSessionStorage.__new__(RedisSessionStorage)
    storage.token_factory = SimpleTokenFactory()
    storage.config_service = redis_svc.config_service
    storage.redis_service = redis_svc
    storage.session_ttl_sec = 3600
    storage.init()
    return storage


@unittest.skipUnless(_redis_up(), "Redis не запущен")
class RedisSessionStorageTest(unittest.TestCase):

    def setUp(self):
        self.storage = _build_storage()
        self.user = User(username="alice", password="secret-hash", role="regular-user", slug="a")

    def tearDown(self):
        self.storage.logout_all()

    def test_assign_and_find_by_token(self):
        session = self.storage.assign_session(self.user)
        self.assertTrue(len(session.token) >= 32)
        self.assertIsNone(session.account.password)

        found = self.storage.find_session(Session(token=session.token))
        self.assertEqual(found.account.username, "alice")
        self.assertIsNone(found.account.password)

    def test_find_by_username_and_single_session(self):
        first = self.storage.assign_session(self.user)
        second = self.storage.assign_session(self.user)
        self.assertNotEqual(first.token, second.token)
        self.assertIsNone(self.storage.find_session(Session(token=first.token)))
        found = self.storage.find_session(Session(account=User(username="alice", slug="a")))
        self.assertEqual(found.token, second.token)

    def test_second_device_logs_out_first(self):
        first = self.storage.assign_session(self.user)
        logged_out = []

        def on_logout(session):
            logged_out.append(session)

        event_bus.add_event(on_logout, EVENT_LOGOUT)
        try:
            second = self.storage.assign_session(self.user)
            self.assertEqual(len(logged_out), 1)
            self.assertEqual(logged_out[0].token, first.token)
            self.assertEqual(logged_out[0].account.username, "alice")
            self.assertIsNone(self.storage.find_session(Session(token=first.token)))
            found = self.storage.find_session(Session(token=second.token))
            self.assertEqual(found.token, second.token)
        finally:
            event_bus.remove_event(on_logout.__name__, EVENT_LOGOUT)

    def test_login_from_another_ip_kicks_previous_token(self):
        """A later login of the same username from another IP must drop the previous sessionToken."""
        user = User(
            username="alice",
            password="secret",
            role="regular-user",
            slug="a",
            ip="10.0.0.1",
        )
        repo = InMemUserRepo()
        repo.put(user)
        auth = AuthentificatorImpl(
            user_repo=repo,
            session_storage=self.storage,
            password_validator=StraightPasswordValidator(),
        )

        first = auth.login(AuthArgs(username="alice", password="secret"))
        self.assertTrue(first.token)
        self.assertEqual(first.account.ip, "10.0.0.1")
        self.assertIsNotNone(self.storage.find_session(Session(token=first.token)))

        user.ip = "10.0.0.2"
        second = auth.login(AuthArgs(username="alice", password="secret"))
        self.assertTrue(second.token)
        self.assertNotEqual(first.token, second.token)
        self.assertEqual(second.account.ip, "10.0.0.2")

        self.assertIsNone(self.storage.find_session(Session(token=first.token)))
        with self.assertRaises(ValidationException):
            auth.login(AuthArgs(session_token=first.token))

        current = auth.login(AuthArgs(session_token=second.token))
        self.assertEqual(current.token, second.token)
        self.assertEqual(current.account.ip, "10.0.0.2")
        self.assertEqual(current.account.username, "alice")

    def test_forced_token_logs_out_previous_device(self):
        first = self.storage.assign_session(self.user)
        second = self.storage.assign_session(self.user, forced_session_token="device-2-token")
        self.assertEqual(second.token, "device-2-token")
        self.assertIsNone(self.storage.find_session(Session(token=first.token)))
        self.assertEqual(
            self.storage.find_session(Session(token=second.token)).token,
            second.token,
        )

    def test_logout(self):
        session = self.storage.assign_session(self.user)
        self.storage.logout(Session(token=session.token))
        self.assertIsNone(self.storage.find_session(Session(token=session.token)))

    def test_logout_all_does_not_need_flushdb(self):
        self.storage.assign_session(self.user)
        self.storage.logout_all()
        self.assertEqual(self.storage.get_token_to_session_storage(), {})
        self.assertEqual(self.storage.get_username_to_token_storage(), {})

    def test_forced_token_too_short_rejected(self):
        with self.assertRaises(CoreException):
            self.storage.assign_session(self.user, forced_session_token="shrt")

    def test_expired_session_is_removed(self):
        self.storage._ttl = 1
        session = self.storage.assign_session(self.user)
        time.sleep(1.3)
        self.assertIsNone(self.storage.find_session(Session(token=session.token)))
        self.assertIsNone(
            self.storage.find_session(Session(account=User(username="alice", slug="a")))
        )
        self.assertEqual(self.storage.get_username_to_token_storage(), {})
        self.assertEqual(self.storage.get_token_to_session_storage(), {})

    def test_expired_emits_event(self):
        self.storage._ttl = 1
        session = self.storage.assign_session(self.user)
        got = []

        def on_expired(session):
            got.append(session)

        event_bus.add_event(on_expired, EVENT_EXPIRED)
        try:
            time.sleep(1.2)
            self.assertIsNone(self.storage.find_session(Session(token=session.token)))
            self.assertEqual(len(got), 1)
            self.assertEqual(got[0].token, session.token)
            self.assertEqual(got[0].account.username, "alice")
            self.assertIsNone(self.storage.find_session(Session(token=session.token)))
            self.assertEqual(len(got), 1)
        finally:
            event_bus.remove_event(on_expired.__name__, EVENT_EXPIRED)

    def test_refresh_extends_ttl(self):
        self.storage._ttl = 2
        session = self.storage.assign_session(self.user)
        time.sleep(1.2)
        found = self.storage.find_session(Session(token=session.token), refresh=True)
        self.assertIsNotNone(found)
        self.assertEqual(found.token, session.token)
        time.sleep(1.2)
        still = self.storage.find_session(Session(token=session.token))
        self.assertIsNotNone(still)
        self.assertEqual(still.token, session.token)

    def test_password_not_stored_in_dump(self):
        self.storage.assign_session(self.user)
        dump = self.storage.get_token_to_session_storage()
        for session in dump.values():
            self.assertTrue(session.account.password in (None, ""))


if __name__ == "__main__":
    unittest.main()
