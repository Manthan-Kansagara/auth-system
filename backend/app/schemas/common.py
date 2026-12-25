import re
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, EmailStr, StringConstraints


class Out(BaseModel):
    """Only the listed fields leave the API, so a password hash cannot slip out."""

    model_config = ConfigDict(from_attributes=True)


def _plain_name(value: str) -> str:
    # Names appear in emails. A name that is really a link would turn us into a spam sender.
    if re.search(r"https?:|www\.|[\x00-\x1f<>]", value, re.I):
        raise ValueError("Use a plain name without links")
    return value


Email = Annotated[EmailStr, AfterValidator(str.lower)]
Name = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=80),
    AfterValidator(_plain_name),
]
# The maximum stops someone from making us hash megabytes of text.
Password = Annotated[str, StringConstraints(min_length=1, max_length=128)]
Token = Annotated[str, StringConstraints(min_length=10, max_length=200)]
Code = Annotated[str, StringConstraints(strip_whitespace=True, min_length=6, max_length=20)]
