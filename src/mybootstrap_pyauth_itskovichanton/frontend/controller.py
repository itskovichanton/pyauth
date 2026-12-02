"""MVC-actions и AuthController: login и админские операции над сессиями."""
from dataclasses import dataclass
from typing import Any, Callable

from src.mybootstrap_ioc_itskovichanton.ioc import bean
from src.mybootstrap_mvc_itskovichanton.exceptions import CoreException, \
    ERR_REASON_ACCESS_DENIED, ERR_REASON_AUTH_REQUIRED
from src.mybootstrap_mvc_itskovichanton.pipeline import Action, ActionRunner, Result

from src.mybootstrap_pyauth_itskovichanton.backend.auth import Authentificator
from src.mybootstrap_pyauth_itskovichanton.backend.session_storage import SessionStorage
from src.mybootstrap_pyauth_itskovichanton.entities import AuthArgs, Caller, Session, User


@bean
class LoginAction(Action):
    """Вход по AuthArgs. Пароль в ответе всегда обнуляется."""

    auth: Authentificator

    def run(self, params: AuthArgs = None) -> Any:
        r = self.auth.login(params)
        if r and r.account:
            r.account.password = None
        return r


@dataclass
class GetUserActionParams:
    """Параметры поиска сессии: по username, token или уже готовой Session."""

    session: Session
    token: str = None
    fail_if_absent: bool = True
    immediate_register: bool = False
    username: str = None


@bean
class GetUserAction(Action):
    """Резолвит Session по Caller / User / token. Нужен пайплайну авторизации."""

    session_storage: SessionStorage
    auther: Authentificator

    def run(self, params: Any = None) -> Any:
        if isinstance(params, User):
            return params

        if isinstance(params, Caller):
            params = params.session

        if isinstance(params, Session):
            params = GetUserActionParams(
                session=params,
                username=params.account.username if params.account else None,
                token=params.token,
            )

        if isinstance(params, GetUserActionParams):
            if params.username:
                r = self.session_storage.find_session(Session(account=User(username=params.username)))
            else:
                if len(params.token or "") > 0:
                    r = self.session_storage.find_session(Session(token=params.token))
                else:
                    r = self.session_storage.find_session(params.session)
            if not r and params.session and params.session.account and params.immediate_register:
                r = self.auther.login(
                    auth_args=AuthArgs(username=params.username, password=params.session.account.password),
                )
            if not r and params.fail_if_absent:
                raise CoreException(message="Пользователь не существует", reason=ERR_REASON_ACCESS_DENIED)

            if r and r.account:
                r.account.password = None
            return r

        raise CoreException(message="Невозможно определить пользователя", reason=ERR_REASON_ACCESS_DENIED)


@bean
class LogoutAllAction(Action):
    """Админская инвалидация всех сессий приложения."""

    session_storage: SessionStorage

    def run(self, params: Any = None) -> Any:
        self.session_storage.logout_all()
        return "Все сессии очищены"


@bean
class GetUserToTokenStorageAction(Action):
    """Дамп username→token (только админ)."""

    session_storage: SessionStorage

    def run(self, params: Any = None) -> Any:
        return self.session_storage.get_username_to_token_storage()


@bean
class GetTokenToSessionStorageAction(Action):
    """Дамп token→session (только админ)."""

    session_storage: SessionStorage

    def run(self, params: Any = None) -> Any:
        return self.session_storage.get_token_to_session_storage()


class CheckCallerRoleAction(Action):
    """Проверка роли и/или IP аккаунта. Не bean: создаётся с конкретными required_*."""

    def __init__(self, required_role: str | list[str] = None, required_ips: list[str] = None, fail_msg: str = None):
        self.required_role = [required_role] if isinstance(required_role, str) else required_role
        self.required_ips = required_ips
        self.fail_msg = fail_msg

    def run(self, params: Any = None) -> Any:
        passed_params = params

        if isinstance(params, Caller):
            params = params.session

        if isinstance(params, Session):
            params = params.account

        if (self.required_role and (not (params and params.role in self.required_role))) or \
                (self.required_ips and (not params or params.ip not in self.required_ips)):
            raise CoreException(reason=ERR_REASON_ACCESS_DENIED, message=self.fail_msg)

        return passed_params


@dataclass
class RunWithRoleCall:
    action: Action | Callable
    args: Any
    caller: Caller
    role: list[str] | str | None = None
    fail_msg: str = "Недостаточно прав"


@bean
class RunWithRoleAction(Action):
    """
    Обёртка для других экшенов.
    Авторизует пользователя, проверяет роль, потом выполняет экшн.
    Оборачивает ошибки входа в 401.
    """
    login_action: LoginAction

    def run(self, call: RunWithRoleCall) -> Any:
        try:
            session = self.login_action.run(call.caller.auth_args)
        except CoreException as e:
            raise CoreException(e.message, reason=ERR_REASON_AUTH_REQUIRED, cause=e) from e

        CheckCallerRoleAction(required_role=call.role, fail_msg=call.fail_msg).run(session)

        if isinstance(call.action, Action):
            call.action = call.action.run

        return call.action(call.args)


@bean
class AuthController:
    """Фасад FastAPI-роутов: login публичный, остальное только для role=admin."""

    action_runner: ActionRunner
    get_user_action: GetUserAction
    get_user_to_token_action: GetUserToTokenStorageAction
    get_token_to_session_action: GetTokenToSessionStorageAction
    login_action: LoginAction
    logout_all_action: LogoutAllAction

    async def _execute_if_admin(self, action: Action, caller):
        """Прогоняет action только если Caller — admin (через Login + CheckCallerRole)."""

        # Login вместо GetUser, т.к. GetUser ищет сессию по username, и любой
        # может дёрнуть ручку админа по его username, если у него есть сессия.
        return await self.action_runner.run(
            self.login_action,
            CheckCallerRoleAction(required_role="admin", fail_msg="Не достаточно прав"),
            action,
            call=caller.auth_args,
        )

    async def logout_all(self, caller: Caller) -> Result:
        return await self._execute_if_admin(action=self.logout_all_action, caller=caller)

    async def get_user(self, caller: Caller, username: str = None, token: str = None) -> Result:
        def _run(session: Session) -> Any:
            # ищем сессию, как раньше.
            params = GetUserActionParams(session=session, username=username, token=token)
            return self.get_user_action.run(params=params)

        # админом должен быть именно caller, не username.
        return await self._execute_if_admin(action=_run, caller=caller)

    async def get_user_to_token(self, caller: Caller) -> Result:
        return await self._execute_if_admin(action=self.get_user_to_token_action, caller=caller)

    async def get_token_to_session(self, caller: Caller) -> Result:
        return await self._execute_if_admin(self.get_token_to_session_action, caller=caller)

    async def login(self, auth_args: AuthArgs) -> Result:
        return await self.action_runner.run(self.login_action, call=auth_args)
