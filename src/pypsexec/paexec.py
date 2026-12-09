# Copyright: (c) 2019, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

# Deprecated: this module only exists for backwards compatibility of
# ProcessPriority and will be removed in a future version. Use
# pypsexec.ProcessPriority instead.

from __future__ import annotations

import typing as t
import warnings

from pypsexec._paexec import ProcessPriority as _ProcessPriority


def __getattr__(name: str) -> t.Any:
    if name == "ProcessPriority":
        warnings.warn(
            "Importing ProcessPriority from pypsexec.paexec is deprecated, use pypsexec.ProcessPriority instead",
            DeprecationWarning,
            stacklevel=2,
        )
        return _ProcessPriority

    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
