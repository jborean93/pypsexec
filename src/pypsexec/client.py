# Copyright: (c) 2019, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

from __future__ import annotations

import collections.abc as c
import contextlib
import io
import logging
import os
import re
import socket
import threading
import time
import typing as t
import uuid
import warnings
from queue import Empty, Queue

from smbprotocol.connection import (
    Connection,
    NtStatus,
)
from smbprotocol.exceptions import (
    CannotDelete,
    SMBResponseException,
)
from smbprotocol.open import (
    CreateDisposition,
    CreateOptions,
    DirectoryAccessMask,
    FileAttributes,
    FileInformationClass,
    FilePipePrinterAccessMask,
    ImpersonationLevel,
    Open,
    ShareAccess,
)
from smbprotocol.session import (
    Session,
)
from smbprotocol.tree import (
    TreeConnect,
)

from pypsexec._paexec import (
    PAExecMsg,
    PAExecMsgId,
    PAExecReturnBuffer,
    PAExecSettingsBuffer,
    PAExecSettingsMsg,
    PAExecStartBuffer,
    ProcessPriority,
    get_unique_id,
    paexec_out_stream,
)
from pypsexec._pipe import (
    BinaryReader,
    BinaryWriter,
    Capture,
    InputPipe,
    OutputPipeReader,
    open_pipe,
)
from pypsexec._scmr import (
    EnumServiceState,
    SCManager,
    Service,
    ServiceType,
)
from pypsexec.exceptions import (
    PypsexecException,
)
from pypsexec.pipe import (
    OutputPipe,
)

log = logging.getLogger(__name__)

# The id is used in the service name, executable name, and pipe names so is
# limited to characters that are valid in all of them. The length is capped
# well below the 256 character limit for service and pipe names.
_SERVICE_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,128}$")

_OutputTarget: t.TypeAlias = Capture | BinaryWriter | type[OutputPipe] | None
"""The stdout/stderr values accepted by Client.run_executable."""

_NoCapture: t.TypeAlias = BinaryWriter | None
"""The stdout/stderr values that make Client.run_executable return None for that output."""

_InputSource: t.TypeAlias = bytes | BinaryReader | c.Callable[[], c.Iterable[bytes]] | None
"""The stdin values accepted by Client.run_executable."""

_NoOutputTarget: t.TypeAlias = Capture | type[OutputPipe] | None
"""The stdout/stderr values accepted by Client.run_executable for an asynchronous or interactive process."""


class Client:
    def __init__(
        self,
        server: str,
        username: str | None = None,
        password: str | None = None,
        port: int = 445,
        encrypt: bool = True,
        *,
        service_id: str | None = None,
    ) -> None:
        """
        The main client used to run processes on a remote Windows host.

        :param server: The hostname or IP address of the server.
        :param username: The username to authenticate with, None uses the
            Kerberos credential cache.
        :param password: The password for username.
        :param port: The SMB port to connect to.
        :param encrypt: Whether to require SMB encryption.
        :param service_id: A unique identifier used to name the PAExec
            service as PAExec-<service_id>. It must only contain the
            characters A-Z, a-z, 0-9, '.', '_', '-' and be no more than 128
            characters long. Defaults to a random UUID. Clients connecting to
            the same host at the same time must use different ids.
        """
        if service_id is None:
            service_id = uuid.uuid4().hex
        elif not _SERVICE_ID_PATTERN.match(service_id):
            raise ValueError(
                "service_id must only contain the characters A-Z, a-z, 0-9, '.', '_', '-' and be between 1 and 128 "
                + f"characters long, got: {service_id!r}"
            )

        self.server = server
        self.port = port
        self.pid = os.getpid()
        self.current_host = socket.gethostname()
        self._username = username
        self._password = password
        self._encrypt = encrypt

        self.service_id = service_id
        self.service_name = f"PAExec-{service_id}"
        log.info("Creating PyPsexec Client with unique name: %s" % self.service_name)
        self._exe_file = f"{self.service_name}.exe"

        # PAExec names the stdio pipes from the computer name and pid sent in
        # the start message. Only the pipe names use these values, so the
        # service name is used instead of the hostname to keep them unique
        # for each client rather than each Python process.
        self._comp_name = self.service_name
        self._stdout_pipe_name = f"PaExecOut{self._comp_name}{self.pid}"
        self._stderr_pipe_name = f"PaExecErr{self._comp_name}{self.pid}"
        self._stdin_pipe_name = f"PaExecIn{self._comp_name}{self.pid}"
        self._unique_id = get_unique_id(self.pid, self._comp_name)
        log.info("Generated unique ID for PyPsexec Client: %d" % self._unique_id)
        self._service_created = False
        self._session, self._scm, self._service = self._create_smb_objects()

    @property
    def connection(self) -> Connection:
        """Deprecated: the smbprotocol Connection used by the client."""
        warnings.warn(
            "Client.connection is deprecated and will be removed in a future version",
            DeprecationWarning,
            stacklevel=2,
        )
        return self._session.connection

    @property
    def session(self) -> Session:
        """Deprecated: the smbprotocol Session used by the client."""
        warnings.warn(
            "Client.session is deprecated and will be removed in a future version",
            DeprecationWarning,
            stacklevel=2,
        )
        return self._session

    def __enter__(self) -> t.Self:
        try:
            self.connect()
        except BaseException:
            # Ensure a partially established connection doesn't leave the
            # socket open. Any cleanup failure is logged so the original
            # connection error is what gets raised.
            try:
                self.disconnect()
            except Exception:
                log.exception("Failed to clean up connection after connect failure")
            raise

        return self

    def __exit__(self, *args: object) -> None:
        # Any failure here is raised with the exception from the with block
        # (if any) set as its __context__ so the full chain is shown.
        try:
            if self._service_created:
                self.remove_service()
        finally:
            self.disconnect()

    def connect(self, timeout: int = 60) -> None:
        if self._session.connection.transport is not None:
            # The connection has been used before, i.e. this is a reconnect
            # after disconnect() or a failed connect(), so cannot be reused.
            self._session, self._scm, self._service = self._create_smb_objects()

        log.info("Setting up SMB Connection to %s:%d" % (self.server, self.port))
        self._session.connection.connect(timeout=timeout)
        log.info("Authenticating SMB Session")
        self._session.connect()
        log.info("Opening handle to SCMR")
        self._scm.open()

    def disconnect(self) -> None:
        log.info("Closing handle of PAExec service and SCMR")
        try:
            try:
                self._service.close()
            finally:
                self._scm.close()
        finally:
            # The transport is only created in connect(), skip if the client
            # was never connected or the connection failed before it was set.
            if self._session.connection.transport is not None:
                log.info("Closing SMB Connection")
                self._session.connection.disconnect(close=False)

    def create_service(self) -> None:
        # check if the service exists and delete it
        log.debug("Ensuring service is deleted before starting")
        self._service.delete()

        # copy across the PAExec payload to C:\Windows\
        smb_tree = TreeConnect(self._session, r"\\%s\ADMIN$" % self.server)
        log.info("Connecting to SMB Tree %s" % smb_tree.share_name)
        smb_tree.connect()
        paexec_file = Open(smb_tree, self._exe_file)
        log.debug("Creating open to PAExec file")
        paexec_file.create(
            ImpersonationLevel.Impersonation,
            FilePipePrinterAccessMask.FILE_WRITE_DATA,
            FileAttributes.FILE_ATTRIBUTE_NORMAL,
            ShareAccess.FILE_SHARE_READ,
            CreateDisposition.FILE_OVERWRITE_IF,
            CreateOptions.FILE_NON_DIRECTORY_FILE,
        )
        # The executable now exists on the remote host, mark it so the
        # context manager knows to remove it even if a later step fails.
        self._service_created = True
        log.info("Creating PAExec executable at %s\\%s" % (smb_tree.share_name, self._exe_file))
        # max_write_size is set by connect(), which _service.delete() above already required.
        for data, o in paexec_out_stream(t.cast(int, self._session.connection.max_write_size)):
            paexec_file.write(data, o)
        log.debug("Closing open to PAExec file")
        paexec_file.close(False)
        log.info("Disconnecting from SMB Tree %s" % smb_tree.share_name)
        smb_tree.disconnect()

        # create the PAExec service
        service_path = rf'"%SystemRoot%\{self._exe_file}" -service'
        log.info("Creating PAExec service %s" % self.service_name)
        self._service.create(service_path)

    def remove_service(self) -> None:
        """
        Removes the PAExec service and executable that was created as part of
        the create_service function. This does not remove any older executables
        or services from previous runs, use cleanup() instead for that purpose.
        """
        # Cleared upfront so a failed explicit call isn't retried on exit.
        self._service_created = False

        # Stops/remove the PAExec service and removes the executable
        log.debug("Deleting PAExec service at the end of the process")
        self._service.delete()

        # delete the PAExec executable
        smb_tree = TreeConnect(self._session, r"\\%s\ADMIN$" % self.server)
        log.info("Connecting to SMB Tree %s" % smb_tree.share_name)
        smb_tree.connect()
        log.info("Creating open to PAExec file with delete on close flags")
        self._delete_file(smb_tree, self._exe_file)
        log.info("Disconnecting from SMB Tree %s" % smb_tree.share_name)
        smb_tree.disconnect()

    def cleanup(self) -> None:
        """
        Cleans up any old services or payloads that may have been left behind
        on a previous failure. This will search C:\\Windows for any files
        starting with PAExec-*.exe and delete them. It will also stop and
        remove any services that start with PAExec-* if they exist.

        Before calling this function, the connect() function must have already
        been called.
        """
        services = self._scm.enum_services(ServiceType.SERVICE_WIN32_OWN_PROCESS, EnumServiceState.SERVICE_STATE_ALL)
        for service in services:
            if service["service_name"].lower().startswith("paexec"):
                # delete() closes the service handle it opens, close() is for when it fails before that.
                svc = Service(service["service_name"], self._scm)
                with _closing(svc.close, f"handle for service {svc.name}"):
                    svc.delete()

        smb_tree = TreeConnect(self._session, r"\\%s\ADMIN$" % self.server)
        log.info("Connecting to SMB Tree %s" % smb_tree.share_name)
        smb_tree.connect()
        with _closing(smb_tree.disconnect, f"SMB Tree {smb_tree.share_name}"):
            self._delete_paexec_files(smb_tree)

    def _delete_paexec_files(self, smb_tree: TreeConnect) -> None:
        """Deletes any PAExec-*.exe files in the ADMIN$ share."""
        share = Open(smb_tree, "")
        create_msg, create_recv = share.create(
            ImpersonationLevel.Impersonation,
            DirectoryAccessMask.FILE_READ_ATTRIBUTES
            | DirectoryAccessMask.SYNCHRONIZE
            | DirectoryAccessMask.FILE_LIST_DIRECTORY,
            FileAttributes.FILE_ATTRIBUTE_DIRECTORY,
            ShareAccess.FILE_SHARE_READ | ShareAccess.FILE_SHARE_WRITE | ShareAccess.FILE_SHARE_DELETE,
            CreateDisposition.FILE_OPEN,
            CreateOptions.FILE_DIRECTORY_FILE,
            send=False,
        )
        query_msg, query_recv = share.query_directory(
            "PAExec-*.exe", FileInformationClass.FILE_NAMES_INFORMATION, send=False
        )
        close_msg, close_recv = share.close(False, send=False)
        create_req, query_req, close_req = self._session.connection.send_compound(
            [create_msg, query_msg, close_msg], self._session.session_id, smb_tree.tree_connect_id, related=True
        )
        # receive response for open and close
        create_recv(create_req)
        close_recv(close_req)
        try:
            # receive the response for query_directory
            files = query_recv(query_req)
        except SMBResponseException as exc:
            if exc.status != NtStatus.STATUS_NO_SUCH_FILE:
                raise exc
            files = []

        for file in files:
            self._delete_file(smb_tree, file["file_name"].get_value().decode("utf-16-le"))

    # The overloads narrow the stdout/stderr return values, they are None for an asynchronous or interactive
    # process or when that output is not captured. The narrowed overloads are keyword only after processors, a
    # required Literal cannot follow parameters with defaults, and are mutually exclusive so their order does not
    # change which is used. The default call is first as editors show the first overload while it is written.
    # test_run_executable_overloads_have_all_params checks each overload has every parameter.
    @t.overload
    def run_executable(
        self,
        executable: str,
        arguments: str | None = None,
        processors: c.Iterable[int] | None = None,
        *,
        asynchronous: t.Literal[False] = False,
        load_profile: bool = True,
        interactive_session: int = 0,
        interactive: t.Literal[False] = False,
        run_elevated: bool = False,
        run_limited: bool = False,
        username: str | None = None,
        password: str | None = None,
        use_system_account: bool = False,
        working_dir: str | None = None,
        show_ui_on_win_logon: bool = False,
        priority: ProcessPriority = ProcessPriority.NORMAL_PRIORITY_CLASS,
        remote_log_path: str | None = None,
        timeout_seconds: int = 0,
        stdout: t.Literal[Capture.CAPTURE] = Capture.CAPTURE,
        stderr: t.Literal[Capture.CAPTURE] = Capture.CAPTURE,
        stdin: _InputSource = None,
        wow64: bool = False,
        output_close_timeout: float = 5,
    ) -> tuple[bytes, bytes, int]: ...
    @t.overload
    def run_executable(
        self,
        executable: str,
        arguments: str | None = None,
        processors: c.Iterable[int] | None = None,
        *,
        asynchronous: t.Literal[False] = False,
        load_profile: bool = True,
        interactive_session: int = 0,
        interactive: t.Literal[False] = False,
        run_elevated: bool = False,
        run_limited: bool = False,
        username: str | None = None,
        password: str | None = None,
        use_system_account: bool = False,
        working_dir: str | None = None,
        show_ui_on_win_logon: bool = False,
        priority: ProcessPriority = ProcessPriority.NORMAL_PRIORITY_CLASS,
        remote_log_path: str | None = None,
        timeout_seconds: int = 0,
        stdout: t.Literal[Capture.CAPTURE] = Capture.CAPTURE,
        stderr: _NoCapture,
        stdin: _InputSource = None,
        wow64: bool = False,
        output_close_timeout: float = 5,
    ) -> tuple[bytes, None, int]: ...
    @t.overload
    def run_executable(
        self,
        executable: str,
        arguments: str | None = None,
        processors: c.Iterable[int] | None = None,
        *,
        asynchronous: t.Literal[False] = False,
        load_profile: bool = True,
        interactive_session: int = 0,
        interactive: t.Literal[False] = False,
        run_elevated: bool = False,
        run_limited: bool = False,
        username: str | None = None,
        password: str | None = None,
        use_system_account: bool = False,
        working_dir: str | None = None,
        show_ui_on_win_logon: bool = False,
        priority: ProcessPriority = ProcessPriority.NORMAL_PRIORITY_CLASS,
        remote_log_path: str | None = None,
        timeout_seconds: int = 0,
        stdout: _NoCapture,
        stderr: t.Literal[Capture.CAPTURE] = Capture.CAPTURE,
        stdin: _InputSource = None,
        wow64: bool = False,
        output_close_timeout: float = 5,
    ) -> tuple[None, bytes, int]: ...
    @t.overload
    def run_executable(
        self,
        executable: str,
        arguments: str | None = None,
        processors: c.Iterable[int] | None = None,
        *,
        asynchronous: t.Literal[False] = False,
        load_profile: bool = True,
        interactive_session: int = 0,
        interactive: t.Literal[False] = False,
        run_elevated: bool = False,
        run_limited: bool = False,
        username: str | None = None,
        password: str | None = None,
        use_system_account: bool = False,
        working_dir: str | None = None,
        show_ui_on_win_logon: bool = False,
        priority: ProcessPriority = ProcessPriority.NORMAL_PRIORITY_CLASS,
        remote_log_path: str | None = None,
        timeout_seconds: int = 0,
        stdout: _NoCapture,
        stderr: _NoCapture,
        stdin: _InputSource = None,
        wow64: bool = False,
        output_close_timeout: float = 5,
    ) -> tuple[None, None, int]: ...
    # No output is written and stdin cannot be sent for an asynchronous or interactive process.
    @t.overload
    def run_executable(
        self,
        executable: str,
        arguments: str | None = None,
        processors: c.Iterable[int] | None = None,
        *,
        asynchronous: t.Literal[True],
        load_profile: bool = True,
        interactive_session: int = 0,
        interactive: bool = False,
        run_elevated: bool = False,
        run_limited: bool = False,
        username: str | None = None,
        password: str | None = None,
        use_system_account: bool = False,
        working_dir: str | None = None,
        show_ui_on_win_logon: bool = False,
        priority: ProcessPriority = ProcessPriority.NORMAL_PRIORITY_CLASS,
        remote_log_path: str | None = None,
        timeout_seconds: int = 0,
        stdout: _NoOutputTarget = Capture.CAPTURE,
        stderr: _NoOutputTarget = Capture.CAPTURE,
        stdin: None = None,
        wow64: bool = False,
        output_close_timeout: float = 5,
    ) -> tuple[None, None, int]: ...
    @t.overload
    def run_executable(
        self,
        executable: str,
        arguments: str | None = None,
        processors: c.Iterable[int] | None = None,
        *,
        asynchronous: bool = False,
        load_profile: bool = True,
        interactive_session: int = 0,
        interactive: t.Literal[True],
        run_elevated: bool = False,
        run_limited: bool = False,
        username: str | None = None,
        password: str | None = None,
        use_system_account: bool = False,
        working_dir: str | None = None,
        show_ui_on_win_logon: bool = False,
        priority: ProcessPriority = ProcessPriority.NORMAL_PRIORITY_CLASS,
        remote_log_path: str | None = None,
        timeout_seconds: int = 0,
        stdout: _NoOutputTarget = Capture.CAPTURE,
        stderr: _NoOutputTarget = Capture.CAPTURE,
        stdin: None = None,
        wow64: bool = False,
        output_close_timeout: float = 5,
    ) -> tuple[None, None, int]: ...
    # The fallbacks for calls the overloads above cannot narrow, like positional arguments past processors, the
    # deprecated OutputPipe classes, or a bool variable for asynchronous/interactive. A bool may be True so that one
    # only accepts what an asynchronous or interactive process does.
    @t.overload
    def run_executable(
        self,
        executable: str,
        arguments: str | None = None,
        processors: c.Iterable[int] | None = None,
        asynchronous: t.Literal[False] = False,
        load_profile: bool = True,
        interactive_session: int = 0,
        interactive: t.Literal[False] = False,
        run_elevated: bool = False,
        run_limited: bool = False,
        username: str | None = None,
        password: str | None = None,
        use_system_account: bool = False,
        working_dir: str | None = None,
        show_ui_on_win_logon: bool = False,
        priority: ProcessPriority = ProcessPriority.NORMAL_PRIORITY_CLASS,
        remote_log_path: str | None = None,
        timeout_seconds: int = 0,
        stdout: _OutputTarget = Capture.CAPTURE,
        stderr: _OutputTarget = Capture.CAPTURE,
        stdin: _InputSource = None,
        wow64: bool = False,
        output_close_timeout: float = 5,
    ) -> tuple[bytes | None, bytes | None, int]: ...
    @t.overload
    def run_executable(
        self,
        executable: str,
        arguments: str | None = None,
        processors: c.Iterable[int] | None = None,
        asynchronous: bool = False,
        load_profile: bool = True,
        interactive_session: int = 0,
        interactive: bool = False,
        run_elevated: bool = False,
        run_limited: bool = False,
        username: str | None = None,
        password: str | None = None,
        use_system_account: bool = False,
        working_dir: str | None = None,
        show_ui_on_win_logon: bool = False,
        priority: ProcessPriority = ProcessPriority.NORMAL_PRIORITY_CLASS,
        remote_log_path: str | None = None,
        timeout_seconds: int = 0,
        stdout: _NoOutputTarget = Capture.CAPTURE,
        stderr: _NoOutputTarget = Capture.CAPTURE,
        stdin: None = None,
        wow64: bool = False,
        output_close_timeout: float = 5,
    ) -> tuple[bytes | None, bytes | None, int]: ...
    def run_executable(
        self,
        executable: str,
        arguments: str | None = None,
        processors: c.Iterable[int] | None = None,
        asynchronous: bool = False,
        load_profile: bool = True,
        interactive_session: int = 0,
        interactive: bool = False,
        run_elevated: bool = False,
        run_limited: bool = False,
        username: str | None = None,
        password: str | None = None,
        use_system_account: bool = False,
        working_dir: str | None = None,
        show_ui_on_win_logon: bool = False,
        priority: ProcessPriority = ProcessPriority.NORMAL_PRIORITY_CLASS,
        remote_log_path: str | None = None,
        timeout_seconds: int = 0,
        stdout: _OutputTarget = Capture.CAPTURE,
        stderr: _OutputTarget = Capture.CAPTURE,
        stdin: _InputSource = None,
        wow64: bool = False,
        output_close_timeout: float = 5,
    ) -> tuple[bytes | None, bytes | None, int]:
        """
        Runs a command over the PAExec/PSExec interface based on the options
        provided. At a minimum the executable argument is required and the
        rest can stay as the defaults.

        The default configuration for a process (with no changes) is;
            User: The user that authenticated the SMB Session
            Elevation: Highest possible
            Working Dir: %SYSTEM_ROOT%\\System32
            Interactive: False
            Priority: Normal

        :param executable: (String) The executable to be run
        :param arguments: (String) Arguments to run with the executable
        :param processors: (List<Int>) The processors that the process can run
            on, default is all the processors
        :param asynchronous: (Bool) Whether to run the process and not wait for
            the output, it will continue to run in the background. The stdout
            and stderr return value will be None and the rc is not reflective
            of the running process
        :param load_profile: (Bool) Whether to load the user profile, default
            is True
        :param interactive_session: (Int) The session id that an
            interactive process will run on, use with interactive=True to
            run a process on an existing session
        :param interactive: (Bool) Whether to run on an interative session or
            not, default is False. The stdout and stderr will be None
        :param run_elevated: (Bool) Whether to run as an elevated process or
            not, default is False (This only applies when username is supplied)
        :param run_limited: (Bool) Whether to run as a limited user context,
            admin rights are removed, or not, default is False (This only
            applied when username is applied)
        :param username: (String) The username to run the process as, if not
            set then either the SMB Session account is used or
            NT AUTHORITY\\SYSTEM (use_system_account=True) is used
        :param password: (String) The password for the username account
        :param use_system_account: (Bool) Whether to use the
            NT AUTHORITY\\SYSTEM account isn't of a normal user
        :param working_dir: (String) The working directory that is used when
            spawning the process
        :param show_ui_on_win_logon: (Bool) Whether to display the UI on the
            Winlogon secure desktop (use_system_account=True only), default is
            False
        :param priority: (paexec.ProcessPriority) The process priority level,
            default is NORMAL_PRIORITY_CLASS
        :param remote_log_path: (String) A path on the remote host to output
            log files for the PAExec service process (for debugging purposes)
        :param timeout_seconds: (Int) A timeout that will force the PAExec
            process to stop once reached, default is 0 (no timeout)
        :param stdout: Controls how the stdout output is handled. The
            default pypsexec.CAPTURE returns the output as a byte string. Set to None
            to discard the output or to an object with a write(bytes) method,
            like io.BytesIO or a file opened in binary mode, to write the
            output to as it is received. The object is written to from a
            background thread and is not closed. An object cannot be used
            when asynchronous or interactive is set as there is no output.
            Passing a pipe.OutputPipe subclass is deprecated.
        :param stderr: Controls how the stderr output is handled, see stdout.
            The same object can be used for both stdout and stderr.
        :param stdin: The input to send over the stdin pipe. Either a byte
            string, an object with a read(size) method, like io.BytesIO or a
            file opened in binary mode, that is read until it returns b"", or
            a function that returns an iterable of byte strings, like a
            generator function. The stdin pipe is closed once all the input
            has been sent so the process sees EOF. A reader object is not
            closed.
        :param wow64: Set to True to run the executable as a 32-bit process.
        :param output_close_timeout: The seconds to wait, once the process has
            finished, for the stdout and stderr pipes to be closed so all the
            output is read. A process the executable starts that inherits
            them, like a background process, keeps them open until it exits.
            Once the timeout is reached a TheadCloseTimeoutWarning is emitted
            and any further output is discarded. Set to -1 to wait until the
            pipes are closed, 0 stops reading once the process has finished.
        :return: Tuple(stdout, stderr, rc)
            stdout: (Bytes) The stdout output if stdout=CAPTURE, the
                get_output() value of a deprecated pipe.OutputPipe class,
                otherwise None. Always None when asynchronous or interactive
            stderr: (Bytes) The stderr output, same rules as stdout
            rc: (Int) The return code of the process (The pid of the async
                process when async=True)
        """
        if run_elevated and run_limited:
            raise PypsexecException("Both run_elevated and run_limited are set, only 1 of these can be true")
        if stdin is not None and (asynchronous or interactive):
            raise PypsexecException("Cannot send stdin data on an interactive or asynchronous process")
        if output_close_timeout < 0 and output_close_timeout != -1:
            raise ValueError(f"output_close_timeout must be -1 or 0 or greater, got {output_close_timeout}")
        _validate_input_source(stdin)
        _validate_output_target("stdout", stdout)
        _validate_output_target("stderr", stderr)
        if asynchronous or interactive:
            for name, value in (("stdout", stdout), ("stderr", stderr)):
                # The deprecated OutputPipe classes were always ignored here, keep accepting them.
                if value is not None and value is not Capture.CAPTURE and not isinstance(value, type):
                    raise PypsexecException(
                        f"Cannot write {name} to an object on an interactive or asynchronous process, the output is "
                        + "not available"
                    )

        log.debug("Making sure PAExec service is running")
        self._service.start()

        settings = PAExecSettingsBuffer(
            processors=tuple(processors) if processors else (),
            asynchronous=asynchronous,
            dont_load_profile=not load_profile,
            interactive_session=interactive_session,
            interactive=interactive,
            run_elevated=run_elevated,
            run_limited=run_limited,
            username=username or "",
            password=password or "",
            use_system_account=use_system_account,
            working_dir=working_dir or "",
            show_ui_on_win_logon=show_ui_on_win_logon,
            priority=priority,
            executable=executable,
            arguments=arguments or "",
            remote_log_path=remote_log_path or "",
            timeout_seconds=timeout_seconds,
            disable_file_redirection=not wow64,
        )
        input_data = PAExecSettingsMsg(unique_id=self._unique_id, buffer=settings)

        smb_tree = TreeConnect(self._session, r"\\%s\IPC$" % self.server)
        log.info("Connecting to SMB Tree %s" % smb_tree.share_name)
        smb_tree.connect()

        # Everything opened below is closed if a later step fails, including the user's stdin, stdout, and stderr
        # objects raising, so a failed call doesn't leave pipes open or threads writing to the output after it.
        with _closing(smb_tree.disconnect, f"SMB Tree {smb_tree.share_name}"):
            main_pipe = self._open_main_pipe(smb_tree)
            with _closing(main_pipe.close, "main PAExec pipe"):
                log.info("Writing PAExecSettingsMsg to the main PAExec pipe")
                log.info(str(input_data))
                main_pipe.write(input_data.pack(), 0)

                log.info("Reading PAExecMsg from the PAExec pipe")
                settings_resp_raw = main_pipe.read(0, 1024)
                settings_resp = PAExecMsg.unpack(settings_resp_raw)
                log.debug(str(settings_resp))
                settings_resp.check_resp()

                # start the process now
                start_buffer = PAExecStartBuffer(process_id=self.pid, comp_name=self._comp_name)
                start_msg = PAExecMsg(
                    msg_id=PAExecMsgId.MSGID_START_APP,
                    unique_id=self._unique_id,
                    buffer=start_buffer.pack(),
                )

                log.info("Writing PAExecMsg with PAExecStartBuffer to start the remote process")
                log.debug(str(start_msg))
                main_pipe.write(start_msg.pack(), 0)

                readers: list[OutputPipeReader] = []
                stdout_target: BinaryWriter | OutputPipe | None = None
                stderr_target: BinaryWriter | OutputPipe | None = None
                try:
                    if not interactive and not asynchronous:
                        stdout_target, stderr_target = self._start_std_pipes(smb_tree, stdout, stderr, stdin, readers)

                    # read the final response from the process
                    log.info("Reading result of PAExec process")
                    exe_result_raw = main_pipe.read(0, 1024)
                    log.info("Results read of PAExec process")
                except BaseException:
                    # The process may still be running, stop reading its output as the caller won't get it.
                    for reader in readers:
                        reader.close(cancel=True)
                    raise

                log.info("Closing PAExec stdout and stderr pipes")
                # stdout and stderr share the timeout, it's how long to wait for the output after the process ends.
                deadline = None if output_close_timeout == -1 else time.monotonic() + output_close_timeout
                for reader in readers:
                    reader.close(timeout=None if deadline is None else max(0.0, deadline - time.monotonic()))
                pipe_exc = next((r.exception for r in readers if r.exception is not None), None)

                log.info("Getting stdout and stderr from the pipe targets")
                stdout_out = _get_output(stdout, stdout_target)
                stderr_out = _get_output(stderr, stderr_target)

        if pipe_exc is not None:
            raise pipe_exc

        log.info("Unpacking PAExecMsg data from process result")
        exe_result = PAExecMsg.unpack(exe_result_raw)
        log.debug(str(exe_result))
        exe_result.check_resp()
        log.debug("Unpacking PAExecReturnBuffer from main PAExecMsg")
        rc = PAExecReturnBuffer.unpack(exe_result.buffer)
        log.debug(str(rc))

        return_code = rc.return_code
        log.info("Process finished with exit code: %d" % return_code)
        log.debug("RC: %d" % return_code)
        return stdout_out, stderr_out, return_code

    def _open_main_pipe(self, smb_tree: TreeConnect) -> Open:
        """Opens the main PAExec pipe, retrying while the service is still starting up and hasn't created it."""
        pipe_access_mask = (
            FilePipePrinterAccessMask.GENERIC_READ
            | FilePipePrinterAccessMask.GENERIC_WRITE
            | FilePipePrinterAccessMask.FILE_APPEND_DATA
            | FilePipePrinterAccessMask.READ_CONTROL
            | FilePipePrinterAccessMask.SYNCHRONIZE
        )
        attempt = 0
        while True:
            attempt += 1
            try:
                return open_pipe(smb_tree, self._exe_file, pipe_access_mask)
            except SMBResponseException as exc:
                if exc.status != NtStatus.STATUS_OBJECT_NAME_NOT_FOUND:
                    raise exc
                elif attempt == 3:
                    raise PypsexecException(
                        "Failed to open main PAExec pipe %s, no more attempts remaining" % self._exe_file
                    )
                log.warning(
                    "Main pipe %s does not exist yet on attempt %d. Trying again in 5 seconds"
                    % (self._exe_file, attempt)
                )
                time.sleep(5)

    def _start_std_pipes(
        self,
        smb_tree: TreeConnect,
        stdout: _OutputTarget,
        stderr: _OutputTarget,
        stdin: _InputSource,
        readers: list[OutputPipeReader],
    ) -> tuple[BinaryWriter | OutputPipe | None, BinaryWriter | OutputPipe | None]:
        """
        Starts reading the stdout and stderr pipes then sends the stdin input.

        Each reader is added to readers once started so the caller can stop
        them if this, or anything after it, fails.

        :return: The stdout and stderr targets the readers write to.
        """
        log.info("Connecting to remote pipes to retrieve output")
        stdout_target = _resolve_output_target(stdout, smb_tree, self._stdout_pipe_name)
        stderr_target = _resolve_output_target(stderr, smb_tree, self._stderr_pipe_name)
        stdout_lock = threading.Lock()
        stderr_lock = stdout_lock if stdout_target is stderr_target else threading.Lock()

        stdout_sent = threading.Event()
        stderr_sent = threading.Event()

        stdout_pipe = OutputPipeReader(smb_tree, self._stdout_pipe_name, stdout_target, stdout_lock, stdout_sent)
        stdout_pipe.start()
        readers.append(stdout_pipe)
        stderr_pipe = OutputPipeReader(smb_tree, self._stderr_pipe_name, stderr_target, stderr_lock, stderr_sent)
        stderr_pipe.start()
        readers.append(stderr_pipe)
        stdin_pipe = InputPipe(smb_tree, self._stdin_pipe_name)

        # wait until the stdout and stderr pipes have sent their first
        # response
        log.debug("Waiting for stdout pipe to send first request")
        stdout_sent.wait()
        log.debug("Waiting for stderr pipe to send first request")
        stderr_sent.wait()

        # PAExec gives the process the server end of this pipe as its stdin so closing our end is what signals EOF.
        # Close it once all the input has been sent, otherwise a process that reads stdin, like PowerShell 2.0 or
        # powershell.exe -Command $input, never sees EOF and never exits.
        with _closing(stdin_pipe.close, f"stdin pipe {self._stdin_pipe_name}"):
            # send any input if there was any
            try:
                if isinstance(stdin, bytes):
                    log.info("Sending stdin bytes over stdin pipe: %s" % self._stdin_pipe_name)
                    stdin_pipe.write(stdin)
                elif _is_reader(stdin):
                    log.info("Sending stdin reader bytes over stdin pipe: %s" % self._stdin_pipe_name)
                    stdin_pipe.write_from(stdin)
                elif callable(stdin):
                    log.info("Sending stdin generator bytes over stdin pipe: %s" % self._stdin_pipe_name)
                    for stdin_data in stdin():
                        stdin_pipe.write(stdin_data)
            except SMBResponseException as exc:
                # if it fails with a STATUS_PIPE_BROKEN exception, continue as
                # the actual error will be in the response (process failed)
                if exc.status != NtStatus.STATUS_PIPE_BROKEN:
                    raise exc
                log.warning("Failed to send data through stdin: %s" % str(exc))

        return stdout_target, stderr_target

    def _create_smb_objects(self) -> tuple[Session, SCManager, Service]:
        # The smbprotocol Connection and Session objects keep the protocol
        # state like the message sequence window and session keys so cannot
        # be reused after a disconnect. A fresh set is needed for each new
        # connection. The connection is accessed through the session.
        connection = Connection(uuid.uuid4(), self.server, self.port)
        session = Session(connection, self._username, self._password, require_encryption=self._encrypt)
        scm = SCManager(session)
        return session, scm, Service(self.service_name, scm)

    def _empty_queue(self, queue: Queue[bytes]) -> bytes:
        data = b""
        while True:
            try:
                data += queue.get(block=False)
            except Empty:
                break

        return data

    def _delete_file(self, tree: TreeConnect, name: str, timeout: float = 10) -> None:
        """
        Deletes the file, retrying for up to timeout seconds while it cannot
        be deleted. Stopping a service only requests the stop, the executable
        stays mapped until the service process has exited.
        """
        deadline = time.monotonic() + timeout
        while True:
            try:
                self._delete_file_once(tree, name)
                return
            except CannotDelete:
                if time.monotonic() >= deadline:
                    raise

            log.debug("File %s cannot be deleted yet, retrying" % name)
            time.sleep(0.2)

    def _delete_file_once(self, tree: TreeConnect, name: str) -> None:
        file_open = Open(tree, name)
        create_msg, create_recv = file_open.create(
            ImpersonationLevel.Impersonation,
            FilePipePrinterAccessMask.DELETE,
            FileAttributes.FILE_ATTRIBUTE_NORMAL,
            0,
            CreateDisposition.FILE_OPEN_IF,
            CreateOptions.FILE_NON_DIRECTORY_FILE | CreateOptions.FILE_DELETE_ON_CLOSE,
            send=False,
        )
        close_msg, close_recv = file_open.close(get_attributes=False, send=False)
        create_req, close_req = self._session.connection.send_compound(
            [create_msg, close_msg], sid=self._session.session_id, tid=tree.tree_connect_id, related=True
        )
        # Receive both responses so neither is left in the outstanding
        # requests. When the create fails the related close fails too, the
        # create error is the one that matters.
        try:
            create_recv(create_req)
        except SMBResponseException:
            with contextlib.suppress(SMBResponseException):
                close_recv(close_req)
            raise
        close_recv(close_req)


@contextlib.contextmanager
def _closing(close: c.Callable[[], object], name: str) -> c.Generator[None]:
    """
    Calls close once the block exits. If the block raised, a failure in close
    is logged instead of raised so it doesn't replace the original exception.
    """
    try:
        yield
    except BaseException:
        log.info("Closing %s after an error", name)
        try:
            close()
        except Exception:
            log.warning("Failed to close %s after an earlier error", name, exc_info=True)
        raise

    log.info("Closing %s", name)
    close()


def _is_reader(value: object) -> t.TypeGuard[BinaryReader]:
    return not isinstance(value, type) and callable(getattr(value, "read", None))


def _validate_input_source(value: object) -> None:
    if value is None or isinstance(value, bytes) or _is_reader(value) or callable(value):
        return

    raise TypeError(
        "stdin must be None, bytes, an object with a read(size) method, or a function that returns an iterable of "
        + f"bytes, got {value!r}"
    )


def _validate_output_target(name: str, value: object) -> None:
    if value is None or value is Capture.CAPTURE:
        return

    if isinstance(value, type) and issubclass(value, OutputPipe):
        warnings.warn(
            f"Passing a pipe.OutputPipe class to {name} is deprecated, pass an object with a write(bytes) method "
            + "like io.BytesIO instead",
            DeprecationWarning,
            stacklevel=3,
        )
        return

    if isinstance(value, type) or not callable(getattr(value, "write", None)):
        raise TypeError(f"{name} must be CAPTURE, None, or an object with a write(bytes) method, got {value!r}")


def _resolve_output_target(value: _OutputTarget, tree: TreeConnect, name: str) -> BinaryWriter | OutputPipe | None:
    """Returns the object the output pipe reader writes to for the stdout/stderr value."""
    if value is Capture.CAPTURE:
        return io.BytesIO()
    if isinstance(value, type):
        return value(tree, name)
    return value


def _get_output(value: _OutputTarget, target: BinaryWriter | OutputPipe | None) -> bytes | None:
    """Returns the stdout/stderr value returned by run_executable."""
    if value is Capture.CAPTURE and isinstance(target, io.BytesIO):
        return target.getvalue()
    if isinstance(target, OutputPipe):
        return target.get_output()
    return None
