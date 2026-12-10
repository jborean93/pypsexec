# Copyright: (c) 2019, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

from __future__ import annotations

import dataclasses
import enum
import logging
import struct
import time
import typing as t
import uuid

from smbprotocol.connection import (
    NtStatus,
)
from smbprotocol.exceptions import (
    SMBResponseException,
)
from smbprotocol.ioctl import (
    CtlCode,
    IOCTLFlags,
    SMB2IOCTLRequest,
    SMB2IOCTLResponse,
)
from smbprotocol.open import (
    CreateDisposition,
    CreateOptions,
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

from pypsexec._rpc import (
    BindAckPDU,
    BindPDU,
    ContextElement,
    PFlags,
    RequestPDU,
    ResponsePDU,
    SyntaxIdElement,
    parse_pdu,
)
from pypsexec.exceptions import (
    PDUException,
    PypsexecException,
    SCMRException,
)

log = logging.getLogger(__name__)


class ControlCode:
    """
    https://msdn.microsoft.com/en-us/library/cc245921.aspx
    """

    SERVICE_CONTROL_CONTINUE = 0x00000003
    SERVICE_CONTROL_INTERROGATE = 0x00000004
    SERVICE_CONTROL_NETBINDADD = 0x00000007
    SERVICE_CONTROL_NETBINDDISABLE = 0x0000000A
    SERVICE_CONTROL_NETBINDENABLE = 0x00000009
    SERVICE_CONTROL_NETBINDREMOVE = 0x00000008
    SERVICE_CONTROL_PARAMCHANGE = 0x00000006
    SERVICE_CONTROL_PAUSE = 0x00000002
    SERVICE_CONTROL_STOP = 0x00000001


class DesiredAccess:
    """
    https://msdn.microsoft.com/en-us/library/cc245853.aspx
    """

    DELETE = 0x00010000
    READ_CONTROL = 0x00020000
    WRITE_DAC = 0x00040000
    WRITE_OWNER = 0x00080000
    SERVICE_ALL_ACCESS = 0x000F01FF
    SERVICE_CHANGE_CONFIG = 0x00000002
    SERVICE_ENUMERATE_DEPENDENTS = 0x00000008
    SERVICE_INTERROGATE = 0x00000080
    SERVICE_PAUSE_CONTINUE = 0x00000040
    SERVICE_QUERY_CONFIG = 0x00000001
    SERVICE_QUERY_STATUS = 0x00000004
    SERVICE_START = 0x00000010
    SERVICE_STOP = 0x00000020
    SERVICE_USER_DEFINED_CONTROL = 0x00000100
    SERVICE_SET_STATUS = 0x00008000
    SC_MANAGER_LOCK = 0x00000008
    SC_MANAGER_CREATE_SERVICE = 0x00000002
    SC_MANAGER_ENUMERATE_SERVICE = 0x00000004
    SC_MANAGER_CONNECT = 0x00000001
    SC_MANAGER_QUERY_LOCK_STATUS = 0x00000010
    SC_MANAGER_MODIFY_BOOT_CONFIG = 0x00000020


class ServiceType(enum.IntFlag):
    """
    https://msdn.microsoft.com/en-us/library/cc245925.aspx
    dwServiceType
    flags
    """

    SERVICE_KERNEL_DRIVER = 0x00000001
    SERVICE_FILE_SYSTEM_DRIVER = 0x00000002
    SERVICE_WIN32_OWN_PROCESS = 0x00000010
    SERVICE_WIN32_SHARE_PROCESS = 0x00000020
    SERVICE_INTERACTIVE_PROCESS = 0x00000100


class StartType:
    """
    https://msdn.microsoft.com/en-us/library/cc245925.aspx
    dwStartType
    enum
    """

    SERVICE_BOOT_START = 0x00000000
    SERVICE_SYSTEM_START = 0x00000001
    SERVICE_AUTO_START = 0x00000002
    SERVICE_DEMAND_START = 0x00000003
    SERVICE_DISABLED = 0x00000004


class ErrorControl:
    """
    https://msdn.microsoft.com/en-us/library/cc245925.aspx
    dwErrorControl
    enum
    """

    SERVICE_ERROR_IGNORE = 0x00000000
    SERVICE_ERROR_NORMAL = 0x00000001
    SERVICE_ERROR_SEVERE = 0x00000002
    SERVICE_ERROR_CRITICAL = 0x00000003


class CurrentState(enum.IntEnum):
    """
    https://msdn.microsoft.com/en-us/library/cc245911.aspx
    dwCurrentState
    enum
    """

    SERVICE_CONTINUE_PENDING = 0x00000005
    SERVICE_PAUSE_PENDING = 0x00000006
    SERVICE_PAUSED = 0x00000007
    SERVICE_RUNNING = 0x00000004
    SERVICE_START_PENDING = 0x00000002
    SERVICE_STOP_PENDING = 0x00000003
    SERVICE_STOPPED = 0x00000001


class ControlsAccepted(enum.IntFlag):
    """
    https://msdn.microsoft.com/en-us/library/cc245911.aspx
    dwControlsAccepted
    flags
    """

    SERVICE_ACCEPT_PARAMCHANGE = 0x00000008
    SERVICE_ACCEPT_PAUSE_CONTINUE = 0x00000002
    SERVICE_ACCEPT_SHUTDOWN = 0x00000004
    SERVICE_ACCEPT_STOP = 0x00000001
    SERVICE_ACCEPT_HARDWAREPROFILECHANGE = 0x00000020
    SERVICE_ACCEPT_POWEREVENT = 0x00000040
    SERVICE_ACCEPT_SESSIONCHANGE = 0x00000080
    SERVICE_ACCEPT_PRESHUTDOWN = 0x00000100
    SERVICE_ACCEPT_TIMECHANGE = 0x00000200
    SERVICE_ACCEPT_TRIGGEREVENT = 0x00000400


class EnumServiceState:
    """
    https://msdn.microsoft.com/en-us/library/cc245933.aspx
    dwServiceState
    Specifies the service records to enumerate
    """

    SERVICE_ACTIVE = 0x00000001
    SERVICE_INACTIVE = 0x00000002
    SERVICE_STATE_ALL = 0x00000003


class ScmrReturnValues:
    # The return values a RPC request can return
    ERROR_SUCCESS = 0
    ERROR_SUCCESS_NOTIFY_CHANGED = 0xFE75FFFF
    ERROR_SUCCESS_LAST_NOTIFY_CHANGED = 0xFD75FFFF
    ERROR_FILE_NOT_FOUND = 2
    ERROR_PATH_NOT_FOUND = 3
    ERROR_ACCESS_DENIED = 5
    ERROR_INVALID_HANDLE = 6
    ERROR_INVALID_DATA = 13
    ERROR_INVALID_PARAMETER = 87
    ERROR_INVALID_NAME = 123
    ERROR_MORE_DATA = 234
    ERROR_DEPENDENT_SERVICES_RUNNING = 1051
    ERROR_INVALID_SERVICE_CONTROL = 1052
    ERROR_SERVICE_REQUEST_TIMEOUT = 1053
    ERROR_SERVICE_NO_THREAD = 1054
    ERROR_SERVICE_DATABASE_LOCKED = 1055
    ERROR_SERVICE_ALREADY_RUNNING = 1056
    ERROR_INVALID_SERVICE_ACCOUNT = 1057
    ERROR_SERVICE_DISABLED = 1058
    ERROR_CIRCULAR_DEPENDENCY = 1059
    ERROR_SERVICE_DOES_NOT_EXIST = 1060
    ERROR_SERVICE_CANNOT_ACCEPT_CTRL = 1061
    ERROR_SERVICE_NOT_ACTIVE = 1062
    ERROR_DATABASE_DOES_NOT_EXIST = 1065
    ERROR_SERVICE_DEPENDENCY_FAIL = 1068
    ERROR_SERVICE_LOGON_FAILED = 1069
    ERROR_SERVICE_MARKED_FOR_DELETE = 1072
    ERROR_SERVICE_EXISTS = 1073
    ERROR_SERVICE_DEPENDENCY_DELETED = 1075
    ERROR_DUPLICATE_SERVICE_NAME = 1078
    ERROR_SHUTDOWN_IN_PROGRESS = 1115


@dataclasses.dataclass(frozen=True, kw_only=True)
class ServiceStatus:
    """
    [MS-SCMR] 2.2.47 SERVICE_STATUS
    https://msdn.microsoft.com/en-us/library/cc245911.aspx

    Defines Information about a service
    """

    _STRUCT: t.ClassVar[struct.Struct] = struct.Struct("<7I")

    service_type: ServiceType
    current_state: CurrentState
    controls_accepted: ControlsAccepted
    win32_exit_code: int = 0
    service_specified_exit_code: int = 0
    check_point: int = 0
    wait_hint: int = 0

    def pack(self) -> bytes:
        return self._STRUCT.pack(
            self.service_type,
            self.current_state,
            self.controls_accepted,
            self.win32_exit_code,
            self.service_specified_exit_code,
            self.check_point,
            self.wait_hint,
        )

    @classmethod
    def unpack(cls, data: bytes | memoryview) -> "ServiceStatus":
        (
            service_type,
            current_state,
            controls_accepted,
            win32_exit_code,
            service_specified_exit_code,
            check_point,
            wait_hint,
        ) = cls._STRUCT.unpack_from(data, 0)
        return cls(
            service_type=ServiceType(service_type),
            current_state=CurrentState(current_state),
            controls_accepted=ControlsAccepted(controls_accepted),
            win32_exit_code=win32_exit_code,
            service_specified_exit_code=service_specified_exit_code,
            check_point=check_point,
            wait_hint=wait_hint,
        )


class ServiceInfo(t.TypedDict):
    """A service returned by SCMRApi.enum_services_status_w."""

    display_name: str
    service_name: str
    service_status: ServiceStatus


class SCManager:
    def __init__(self, smb_session: Session) -> None:
        """
        A handle to the Service Control Manager (SCM) on the remote host.

        Opening it connects to the IPC$ tree, opens and binds the svcctl pipe,
        and calls ROpenSCManagerW. It is opened once and shared by each
        Service on the host rather than each Service doing that itself.

        :param smb_session: A connected SMB Session that can be used to connect
            to the IPC$ tree.
        """
        self.smb_session = smb_session
        self._api: SCMRApi | None = None
        self._handle: bytes | None = None

    @property
    def is_open(self) -> bool:
        return self._api is not None

    def open(self) -> None:
        if self._api is not None:
            log.debug("Handle for SCMR on %s is already open" % self.smb_session.connection.server_name)
            return

        # connect to the SCMR Endpoint
        log.info("Opening handle for SCMR on %s" % self.smb_session.connection.server_name)
        api = SCMRApi(self.smb_session)
        try:
            api.open()
            handle = api.open_sc_manager_w(
                self.smb_session.connection.server_name,
                None,
                DesiredAccess.SC_MANAGER_CONNECT
                | DesiredAccess.SC_MANAGER_CREATE_SERVICE
                | DesiredAccess.SC_MANAGER_ENUMERATE_SERVICE,
            )
        except BaseException:
            try:
                api.close()
            except Exception:
                log.debug("Failed to close SCMR bindings after failing to open the SCM handle", exc_info=True)
            raise

        self._api = api
        self._handle = handle

    def close(self) -> None:
        """Closes the SCM handle and SCMR bindings, any Service handles opened through it are no longer valid."""
        api = self._api
        if api is None:
            return

        handle = self._handle
        self._api = None
        self._handle = None
        try:
            if handle:
                log.info("Closing SCMR handle")
                api.close_service_handle_w(handle)
        finally:
            log.info("Closing bindings for SCMR")
            api.close()

    def enum_services(self, service_type: int, service_state: int) -> list[ServiceInfo]:
        api, handle = self.get()
        return api.enum_services_status_w(handle, service_type, service_state)

    def get(self) -> tuple[SCMRApi, bytes]:
        """Returns the SCMR API and the SCM handle, open() must have been called."""
        if self._api is None or self._handle is None:
            raise PypsexecException(
                "The SCMR handle for %s is not open, call open() first" % self.smb_session.connection.server_name
            )
        return self._api, self._handle


class Service:
    def __init__(self, name: str, scm: SCManager) -> None:
        """
        Higher-level interface over SCMR to manage Windows services. This is
        customised for the PAExec service to really just be used in that
        scenario.

        :param name: The name of the service
        :param scm: The SCManager of the host the service is on, it must be
            open before calling any of the service methods.
        """
        self.name = name
        self.scm = scm

        self._handle: bytes | None = None

    def close(self) -> None:
        """Closes the handle to the service if open, the SCManager is left open."""
        handle = self._handle
        if not handle:
            return

        self._handle = None
        if not self.scm.is_open:
            # The handle was closed along with the SCM handle it was opened from.
            return

        log.info("Closing Service handle for service %s" % self.name)
        self.scm.get()[0].close_service_handle_w(handle)

    def start(self) -> None:
        scmr = self.scm.get()[0]
        handle = self._open_service()
        if handle is None:
            raise PypsexecException("Cannot start service %s as it does not exist" % self.name)

        try:
            scmr.start_service_w(handle)
        except SCMRException as exc:
            if exc.return_code != ScmrReturnValues.ERROR_SERVICE_ALREADY_RUNNING:
                raise exc

    def stop(self) -> None:
        scmr = self.scm.get()[0]
        handle = self._open_service()
        if handle is None:
            raise PypsexecException("Cannot stop service %s as it does not exist" % self.name)

        try:
            scmr.control_service(handle, ControlCode.SERVICE_CONTROL_STOP)
        except SCMRException as exc:
            if exc.return_code != ScmrReturnValues.ERROR_SERVICE_NOT_ACTIVE:
                raise exc

    def create(self, path: str, timeout: float = 30) -> None:
        """
        Creates the service, an existing service with the same name is used
        as is.

        :param path: The binary path of the service.
        :param timeout: Wait up to this many seconds for an existing service
            that is marked for deletion to be removed before creating it. The
            SCM only removes a service once it has stopped and all handles to
            it are closed.
        """
        scmr, scmr_handle = self.scm.get()
        if self._handle:
            return

        deadline = time.monotonic() + timeout
        while True:
            try:
                self._handle = scmr.create_service_w(
                    scmr_handle,
                    self.name,
                    self.name,
                    DesiredAccess.SERVICE_QUERY_STATUS
                    | DesiredAccess.SERVICE_START
                    | DesiredAccess.SERVICE_STOP
                    | DesiredAccess.DELETE,
                    ServiceType.SERVICE_WIN32_OWN_PROCESS,
                    StartType.SERVICE_DEMAND_START,
                    ErrorControl.SERVICE_ERROR_NORMAL,
                    path,
                    None,
                    0,
                    None,
                    None,
                    None,
                )[1]
                return
            except SCMRException as exc:
                if exc.return_code == ScmrReturnValues.ERROR_SERVICE_EXISTS:
                    log.debug("Service %s already exists, using the existing service" % self.name)
                    self._open_service()
                    return
                elif exc.return_code != ScmrReturnValues.ERROR_SERVICE_MARKED_FOR_DELETE:
                    raise

            # OpenService succeeds on a service marked for deletion so only
            # CreateService tells us the existing one is still going away.
            if time.monotonic() >= deadline:
                raise PypsexecException(
                    f"Timed out after {timeout} seconds waiting for service {self.name} marked for deletion to be "
                    + "removed, it may still be stopping or another process has a handle open to it"
                )

            log.debug("Waiting for service %s marked for deletion to be removed" % self.name)
            time.sleep(0.5)

    def delete(self) -> None:
        scmr = self.scm.get()[0]
        handle = self._open_service()
        if handle is None:
            return

        self.stop()
        try:
            scmr.delete_service(handle)
        except SCMRException as exc:
            # Something else, like cleanup() on another client, has already
            # deleted the service. It is removed once stopped and all handles
            # are closed, the same outcome as deleting it here.
            if exc.return_code != ScmrReturnValues.ERROR_SERVICE_MARKED_FOR_DELETE:
                raise
            log.debug("Service %s is already marked for deletion" % self.name)

        # The SCM only removes the service once all handles are closed, the
        # handle is also no longer valid for a subsequent create() call.
        scmr.close_service_handle_w(handle)
        self._handle = None

    def _open_service(self) -> bytes | None:
        """Opens the service handle if not already open, returns None if the service does not exist."""
        if self._handle:
            return self._handle

        scmr, scmr_handle = self.scm.get()

        # connect to the desired service in question
        desired_access = (
            DesiredAccess.SERVICE_QUERY_STATUS
            | DesiredAccess.SERVICE_START
            | DesiredAccess.SERVICE_STOP
            | DesiredAccess.DELETE
        )
        try:
            log.info("Opening handle for Service %s" % self.name)
            self._handle = scmr.open_service_w(scmr_handle, self.name, desired_access)
        except SCMRException as exc:
            if exc.return_code != ScmrReturnValues.ERROR_SERVICE_DOES_NOT_EXIST:
                raise exc
            else:
                log.debug("Could not open handle for service %s as it did not exist" % self.name)

        return self._handle


class SCMRApi:
    def __init__(self, smb_session: Session) -> None:
        # connect to the IPC tree and open a handle at svcctl
        self.tree = TreeConnect(smb_session, r"\\%s\IPC$" % smb_session.connection.server_name)
        self.handle = Open(self.tree, "svcctl")
        self.call_id = 0

    def open(self) -> None:
        log.debug("Connecting to SMB Tree %s for SCMR" % self.tree.share_name)
        self.tree.connect()

        log.debug("Opening handle to svcctl pipe")
        self.handle.create(
            ImpersonationLevel.Impersonation,
            FilePipePrinterAccessMask.GENERIC_READ | FilePipePrinterAccessMask.GENERIC_WRITE,
            0,
            ShareAccess.FILE_SHARE_READ | ShareAccess.FILE_SHARE_WRITE | ShareAccess.FILE_SHARE_DELETE,
            CreateDisposition.FILE_OPEN,
            CreateOptions.FILE_NON_DIRECTORY_FILE,
        )

        # we need to bind svcctl to SCManagerW over DCE/RPC
        svcctl_syntax = SyntaxIdElement(uuid=uuid.UUID("367ABB81-9844-35F1-AD32-98F038001003"), version=2)

        # https://msdn.microsoft.com/en-us/library/cc243843.aspx
        ndr_syntax = SyntaxIdElement(uuid=uuid.UUID("8a885d04-1ceb-11c9-9fe8-08002b104860"), version=2)

        # https://msdn.microsoft.com/en-us/library/cc243715.aspx
        # uuid prefix = 6CB71C2C-9812-4540
        # uuid prefix bytes = b'\x2c\x1c\xb7\x6c\x12\x98\x40\x45'
        # BindTimeFeatureNegotiateBitmask
        # https://msdn.microsoft.com/en-us/library/cc243884.aspx
        # SecurityContextMultiplexingSupported = 0x01
        # KeepConnectionOnOrphanSupported = 0x02
        # version number is 1
        bind_syntax = SyntaxIdElement(uuid=uuid.UUID("6cb71c2c-9812-4540-0300-000000000000"), version=1)

        bind = BindPDU(
            pfx_flags=PFlags.PFC_FIRST_FRAG | PFlags.PFC_LAST_FRAG,
            call_id=self.call_id,
            context_elems=(
                ContextElement(context_id=0, abstract_syntax=svcctl_syntax, transfer_syntaxes=(ndr_syntax,)),
                ContextElement(context_id=1, abstract_syntax=svcctl_syntax, transfer_syntaxes=(bind_syntax,)),
            ),
        )
        self.call_id += 1
        bind_data = bind.pack()

        log.info("Sending bind request to svcctl")
        log.debug(str(bind))
        self.handle.write(bind_data)

        log.info("Receiving bind result for svcctl")
        bind_data = self.handle.read(0, 1024)
        bind_result = parse_pdu(bind_data)
        log.debug(str(bind_result))
        if not isinstance(bind_result, BindAckPDU):
            raise PDUException("Expecting BindAckPDU for initial bind result but got: %s" % str(bind_result))

    def close(self) -> None:
        log.info("Closing bind to svcctl")
        self.handle.close(False)
        self.tree.disconnect()

    # SCMR Functions below

    def close_service_handle_w(self, handle: bytes) -> bytes:
        # https://msdn.microsoft.com/en-us/library/cc245920.aspx
        opnum = 0

        res = self._invoke("RCloseServiceHandleW", opnum, handle)
        handle = res[:20]
        return_code = struct.unpack("<i", res[20:])[0]
        self._parse_error(return_code, "RCloseServiceHandleW")
        return handle

    def control_service(self, service_handle: bytes, control_code: int) -> ServiceStatus:
        # https://msdn.microsoft.com/en-us/library/cc245921.aspx
        opnum = 1

        data = service_handle
        data += struct.pack("<i", control_code)

        res = self._invoke("RControlService", opnum, data)
        return_code = struct.unpack("<i", res[-4:])[0]
        self._parse_error(return_code, "RControlService")

        return ServiceStatus.unpack(res[:-4])

    def delete_service(self, service_handle: bytes) -> None:
        # https://msdn.microsoft.com/en-us/library/cc245926.aspx
        opnum = 2

        res = self._invoke("RDeleteService", opnum, service_handle)
        return_code = struct.unpack("<i", res)[0]
        self._parse_error(return_code, "RDeleteService")

    def query_service_status(self, service_handle: bytes) -> ServiceStatus:
        # https://msdn.microsoft.com/en-us/library/cc245952.aspx
        opnum = 6

        res = self._invoke("RQueryServiceStatus", opnum, service_handle)
        return_code = struct.unpack("<i", res[-4:])[0]
        self._parse_error(return_code, "RQueryServiceStatus")

        return ServiceStatus.unpack(res[:-4])

    def enum_services_status_w(self, server_handle: bytes, service_type: int, service_state: int) -> list[ServiceInfo]:
        """
        Enumerates the services based on the criteria selected

        :param server_handle: A handle to SCMR
        :param service_type: ServiceType flags to filter by service type
        :param service_state: EnumServiceState enum value
        :return: List dictionaries with the following entries
            service_name: The service name of the service
            display_name: The display name of the service
            service_status: ServiceStatus structure of the service
        """
        # https://msdn.microsoft.com/en-us/library/cc245933.aspx
        opnum = 14

        # sent 0 bytes on the buffer size for the 1st request to get the
        # buffer size that is required
        req_data = server_handle
        req_data += struct.pack("<i", service_type)
        req_data += struct.pack("<i", service_state)
        req_data += struct.pack("<i", 0)
        req_data += b"\x00\x00\x00\x00"
        res = self._invoke("REnumServicesStatusW", opnum, req_data)

        # now send another request with the total buffer size sent
        buffer_size = struct.unpack("<i", res[4:8])[0]
        req_data = server_handle
        req_data += struct.pack("<i", service_type)
        req_data += struct.pack("<i", service_state)
        req_data += res[4:8]
        req_data += b"\x00\x00\x00\x00"

        try:
            res = self._invoke("REnumServicesStatusW", opnum, req_data)
            data = res
        except SMBResponseException as exc:
            if exc.status != NtStatus.STATUS_BUFFER_OVERFLOW:
                raise exc

            ioctl_resp = SMB2IOCTLResponse()
            ioctl_resp.unpack(exc.header["data"].get_value())
            pdu_resp = self._parse_pdu(t.cast(bytes, ioctl_resp["buffer"].get_value()), opnum)
            read_data = self.handle.read(0, 3256)  # 4280 - 1024
            data = pdu_resp + read_data

        while len(data) < buffer_size:
            read_data = self.handle.read(0, 4280)
            data += self._parse_pdu(read_data, opnum)

        return_code = struct.unpack("<i", data[-4:])[0]
        self._parse_error(return_code, "REnumServicesStatusW")

        def extract_unicode(buffer: bytes) -> str:
            # https://github.com/jborean93/pypsexec/issues/36
            # When ending with ASCII chars the 2nd byte is 00.
            null_idx = buffer.index(b"\x00\x00")
            null_idx += null_idx % 2
            return buffer[:null_idx].decode("utf-16-le")

        # now we have all the data, let's unpack it
        services: list[ServiceInfo] = []
        services_returned = struct.unpack("<i", data[-12:-8])[0]
        offset = 4
        for _ in range(0, services_returned):
            name_offset = struct.unpack("<i", data[offset : 4 + offset])[0]
            disp_offset = struct.unpack("<i", data[4 + offset : 8 + offset])[0]
            service_name = extract_unicode(data[name_offset + 4 :])
            display_name = extract_unicode(data[disp_offset + 4 :])
            service_status = ServiceStatus.unpack(data[offset + 8 :])

            services.append(
                ServiceInfo(
                    display_name=display_name,
                    service_name=service_name,
                    service_status=service_status,
                )
            )
            offset += 8 + ServiceStatus._STRUCT.size

        return services

    def open_sc_manager_w(self, machine_name: str, database_name: str | None, desired_access: int) -> bytes:
        # https://msdn.microsoft.com/en-us/library/cc245942.aspx
        opnum = 15

        data = self._marshal_string(machine_name, unique=True)
        data += self._marshal_string(database_name)
        data += struct.pack("<i", desired_access)

        res = self._invoke("ROpenSCManagerW", opnum, data)
        server_handle = res[:20]
        return_code = struct.unpack("<i", res[20:])[0]
        self._parse_error(return_code, "ROpenSCManagerW")
        return server_handle

    def open_service_w(self, server_handle: bytes, service_name: str, desired_access: int) -> bytes:
        # https://msdn.microsoft.com/en-us/library/cc245944.aspx
        opnum = 16

        data = server_handle
        data += self._marshal_string(service_name)
        data += struct.pack("<i", desired_access)

        res = self._invoke("ROpenServiceW", opnum, data)
        service_handle = res[:20]
        return_code = struct.unpack("<i", res[20:])[0]
        self._parse_error(return_code, "ROpenServiceW")
        return service_handle

    def start_service_w(self, service_handle: bytes, *args: str) -> None:
        opnum = 19

        data = service_handle
        data += struct.pack("<i", len(args))
        data += b"".join([self._marshal_string(arg) for arg in args])
        data += b"\x00" * 4  # terminate arg list

        res = self._invoke("RStartServiceW", opnum, data)
        return_code = struct.unpack("<i", res)[0]
        self._parse_error(return_code, "RStartServiceW")

    def create_service_w(
        self,
        server_handle: bytes,
        service_name: str,
        display_name: str,
        desired_access: int,
        service_type: int,
        start_type: int,
        error_control: int,
        path: str,
        load_order_group: str | None,
        tag_id: int,
        dependencies: bytes | None,
        username: str | None,
        password: str | None,
    ) -> tuple[bytes, bytes]:
        # https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-scmr/6a8ca926-9477-4dd4-b766-692fab07227e
        opnum = 12

        data = server_handle
        data += self._marshal_string(service_name)
        data += self._marshal_string(display_name, unique=True)
        data += struct.pack("<i", desired_access)
        data += struct.pack("<i", service_type)
        data += struct.pack("<i", start_type)
        data += struct.pack("<i", error_control)
        data += self._marshal_string(path)
        data += self._marshal_string(load_order_group)
        data += struct.pack("<i", tag_id)

        # TODO: convert list of string to a byte object
        dependencies_bytes = dependencies if dependencies else b"\x00" * 6
        data += dependencies_bytes
        dependencies_length = len(dependencies) if dependencies else 0
        data += struct.pack("<i", dependencies_length)

        data += self._marshal_string(username)

        pass_bytes = self._marshal_string(password)
        data += pass_bytes
        pass_len = len(pass_bytes) if password else 0
        data += struct.pack("<i", pass_len)

        res = self._invoke("RCreateServiceW", opnum, data)
        res_tag_id = res[0:4]
        service_handle = res[4:24]
        return_code = struct.unpack("<i", res[24:])[0]
        self._parse_error(return_code, "RCreateServiceW")
        return res_tag_id, service_handle

    def _invoke(self, function_name: str, opnum: int, data: bytes) -> bytes:
        req = RequestPDU(
            pfx_flags=PFlags.PFC_FIRST_FRAG | PFlags.PFC_LAST_FRAG,
            call_id=self.call_id,
            opnum=opnum,
            stub_data=data,
        )
        self.call_id += 1

        ioctl_request = SMB2IOCTLRequest()
        ioctl_request["ctl_code"] = CtlCode.FSCTL_PIPE_TRANSCEIVE
        ioctl_request["file_id"] = self.handle.file_id
        ioctl_request["max_output_response"] = 1024
        ioctl_request["flags"] = IOCTLFlags.SMB2_0_IOCTL_IS_FSCTL
        ioctl_request["buffer"] = req.pack()

        log.info("Sending svcctl RPC request for %s" % function_name)
        log.debug(str(req))
        request = self.tree.session.connection.send(
            ioctl_request, sid=self.tree.session.session_id, tid=self.tree.tree_connect_id
        )
        log.info("Receiving svcctl RPC response for %s" % function_name)
        ioctl_resp = SMB2IOCTLResponse()
        ioctl_resp.unpack(self.tree.session.connection.receive(request)["data"].get_value())
        log.debug(str(ioctl_resp))

        pdu_resp = self._parse_pdu(t.cast(bytes, ioctl_resp["buffer"].get_value()), opnum)
        return pdu_resp

    def _parse_pdu(self, data: bytes, opnum: int) -> bytes:
        pdu_resp = parse_pdu(data)
        if not isinstance(pdu_resp, ResponsePDU):
            raise PDUException("Expecting ResponsePDU for opnum %d response but got: %s" % (opnum, str(pdu_resp)))
        return pdu_resp.stub_data

    def _parse_error(self, return_code: int, function_name: str) -> None:
        error_string = "ERROR_UNKNOWN"
        for error_name, error_val in vars(ScmrReturnValues).items():
            if isinstance(error_val, int) and error_val == return_code:
                error_string = error_name
                break
        if not error_string.startswith("ERROR_SUCCESS"):
            raise SCMRException(function_name, return_code, error_string)

    def _marshal_string(self, string: str | None, unique: bool = False) -> bytes:
        """
        Strings are encoding as a UTF-16-LE byte structure and are marshalled
        in a particular format to send over RPC. The format is as follows

            Referent ID (Int32): A unique ID for the string, we just set to 1
            Max Count (Int32): If the server can return a value, this is the
                size that can be returned in the buffer otherwise just the
                numbers of chars in the input string
            Offset (Int32): The offset of the string, defaults to 0
            Actual Count (Int32): The number of chars (not bytes) or the string
                itself including the NULL terminator
            Bytes (Bytes): The string encoded as a UTF-16-LE byte string with
                a NULL terminator
            Padding (Bytes): The value must align to a 4-byte boundary so this
                is some NULL bytes to pad the length

        :param string: The string to marshal
        :param unique: Whether the string is unique and requires an ID
        :return: A byte string of the marshaled string
        """
        # return NULL Pointer for a null string
        if not string:
            return b"\x00" * 4

        referent = b"\x00\x00\x00\x01" if unique else b""
        unicode_string = string.encode("utf-16-le") + b"\x00\x00"
        unicode_count = int(len(unicode_string) / 2)
        count = struct.pack("<i", unicode_count)
        offset = b"\x00" * 4
        bytes = referent + count + offset + count + unicode_string

        # each parameter needs to be aligned at a 4-byte boundary so get the
        # padding length if necessary
        mod = len(bytes) % 4
        padding_len = 0 if mod == 0 else 4 - mod
        return bytes + (b"\x00" * padding_len)
