class AppError(Exception):
    """An expected failure. `code` is stable, so the frontend can react to it.

    Make a new object for each raise. Python adds the call stack to an exception, so one shared
    object would keep the data of every failed request in memory.
    """

    def __init__(
        self, status: int, code: str, message: str, headers: dict[str, str] | None = None
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.headers = headers


def not_found(what: str) -> AppError:
    return AppError(404, "not_found", f"{what} not found")


def forbidden(message: str = "You do not have permission to do this") -> AppError:
    return AppError(403, "forbidden", message)
