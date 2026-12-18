"""Exception hierarchy.

Every error that the command line tool reports as "execution, configuration or
input error" (exit code 2) derives from :class:`FQGError`.  Unexpected
exceptions are bugs and are never swallowed.
"""

from __future__ import annotations


class FQGError(Exception):
    """Base class for all expected, user-facing errors."""


class ConfigError(FQGError):
    """The configuration is invalid (unknown key, wrong type, bad value)."""


class InputError(FQGError):
    """An input document or argument is unreadable, too large or malformed."""


class AppLoadError(FQGError):
    """The FastAPI application could not be imported or inspected."""


class RuleExecutionError(FQGError):
    """A rule raised an unexpected exception.

    This indicates a bug in the rule, not in the analysed API.  The engine
    stops instead of silently dropping the rule's results.
    """

    def __init__(self, rule_id: str, original: BaseException) -> None:
        super().__init__(
            f"rule {rule_id} crashed with {type(original).__name__}: {original}. "
            "This is a bug in the rule; please report it."
        )
        self.rule_id = rule_id
        self.original = original
