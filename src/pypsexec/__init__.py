# Copyright: (c) 2019, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

import logging
from logging import NullHandler

from .client import Client
from .paexec import ProcessPriority
from .pipe import _Capture

CAPTURE = _Capture.CAPTURE
"""Capture the stdout/stderr output and return it as bytes from Client.run_executable."""

logger = logging.getLogger(__name__)
logger.addHandler(NullHandler())

__all__ = [
    "CAPTURE",
    "Client",
    "ProcessPriority",
]
