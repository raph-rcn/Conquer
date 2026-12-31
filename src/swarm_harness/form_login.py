"""Explicit, bounded HTML form and cookie contract for local discovery login."""

from __future__ import annotations

from dataclasses import dataclass
from html.parser import HTMLParser
import re


_FIELD = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}\Z")
_COOKIE_VALUE = re.compile(r"[A-Za-z0-9_~-]{16,256}\Z")


class FormContractError(ValueError):
    pass


class _HiddenInputParser(HTMLParser):
    def __init__(self, name: str) -> None:
        super().__init__(convert_charrefs=True)
        self.name = name
        self.values: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "input":
            return
        fields = {key.lower(): value for key, value in attrs}
        if (len(fields) != len(attrs) or fields.get("name") != self.name
                or fields.get("type", "").lower() != "hidden"):
            return
        value = fields.get("value")
        if isinstance(value, str):
            self.values.append(value)


@dataclass(frozen=True, slots=True)
class FormLoginRecipe:
    """Operator-supplied field names and optional one-use CSRF preflight.

    The fixture accepts one host-only HttpOnly SameSite=Lax cookie per response.
    Login responses are not trusted as identity evidence; a separate cookie
    authenticated read-back is mandatory. Complex forms are out of scope.
    """

    username_field: str
    password_field: str
    session_cookie_name: str
    preflight_url: str | None = None
    csrf_input_name: str | None = None
    csrf_form_field: str | None = None
    preflight_cookie_name: str | None = None

    def __post_init__(self) -> None:
        names = (
            self.username_field, self.password_field, self.session_cookie_name,
            self.csrf_input_name, self.csrf_form_field, self.preflight_cookie_name,
        )
        if any(value is not None and (not isinstance(value, str) or not _FIELD.fullmatch(value))
               for value in names):
            raise FormContractError("form or cookie name is outside the explicit contract")
        if self.username_field == self.password_field:
            raise FormContractError("username and password form fields must differ")
        csrf = (self.csrf_input_name, self.csrf_form_field, self.preflight_cookie_name)
        if self.preflight_url is None:
            if any(value is not None for value in csrf):
                raise FormContractError("CSRF fields require a preflight URL")
        elif not all(csrf):
            raise FormContractError("preflight requires hidden input, form field and cookie names")
        if self.csrf_form_field in {self.username_field, self.password_field}:
            raise FormContractError("CSRF form field conflicts with credentials")
        if self.preflight_cookie_name == self.session_cookie_name:
            raise FormContractError("preflight and session cookies must differ")

    def csrf_value(self, html: bytes) -> str:
        if self.csrf_input_name is None or len(html) > 32768:
            raise FormContractError("preflight HTML is unavailable or oversized")
        try:
            parser = _HiddenInputParser(self.csrf_input_name)
            parser.feed(html.decode("utf-8", errors="strict"))
            parser.close()
        except UnicodeDecodeError as exc:
            raise FormContractError("preflight HTML is not UTF-8") from exc
        if len(parser.values) != 1 or not _COOKIE_VALUE.fullmatch(parser.values[0]):
            raise FormContractError("preflight has no single bounded CSRF input")
        return parser.values[0]


def one_cookie(headers: tuple[tuple[str, str], ...], expected_name: str) -> str:
    """Read exactly one host-only cookie with the fixture's exact attributes."""

    values = [value for name, value in headers if name.lower() == "set-cookie"]
    if len(values) != 1:
        raise FormContractError("expected exactly one Set-Cookie header")
    parts = [part.strip() for part in values[0].split(";")]
    name, separator, value = parts[0].partition("=")
    if (name != expected_name or separator != "=" or not _COOKIE_VALUE.fullmatch(value)
            or set(parts[1:]) != {"Path=/", "HttpOnly", "SameSite=Lax"}
            or len(parts) != 4):
        raise FormContractError("cookie attributes differ from the explicit local contract")
    return value
