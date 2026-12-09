# Copyright: (c) 2019, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

from __future__ import annotations

import collections.abc as c
import dataclasses
import datetime
import enum
import os
import pkgutil
import struct

from pypsexec.exceptions import PAExecException

_EPOCH_FILETIME = 116444736000000000  # 1970-01-01 as a MS FILETIME int
_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.UTC)


def paexec_out_stream(buffer_size: int = 4096) -> c.Iterator[tuple[bytes, int]]:
    """
    Creates a generator to read the PAExec executable data as a bytes stream. Currently the version of the paexec.exe
    is at 1.31.

    https://www.poweradmin.com/paexec/paexec.exe

    :param buffer_size: The size of the buffer yielded
    :return:  (bytes, offset) = the butes and the offset of the bytes string
    """
    b_data = pkgutil.get_data("pypsexec", "paexec.exe")
    assert b_data is not None
    byte_count = len(b_data)
    for i in range(0, byte_count, buffer_size):
        yield b_data[i : i + buffer_size], i


def get_unique_id(pid: int, computer_name: str) -> int:
    """
    https://github.com/poweradminllc/PAExec/blob/master/Remote.cpp#L1045-L1065
    DWORD RemMsg::GetUniqueID()

    Creates a unique ID based on the PID of the local host and the name of the
    local host. It is derived from the first 4 bytes of a UTF-16 Little Endian
    encoded computer name and the local PID xor'd together.

    This value is sent in the PAExecSettingsMsg to define the process details
    and also the PAExecResponseMsg to control the execution and results of
    the processed based on the settings.

    :param pid: (int) the process id of the current host
    :param computer_name: (str/unicode) of the current hostname
    :return: int of the unique ID derived from the PID and Computer Name
    """
    bcomp_name = computer_name.encode("utf-16-le")[:4]
    bcomp_name = bcomp_name + (b"\x00" * (4 - len(bcomp_name)))
    return pid ^ struct.unpack("<L", bcomp_name)[0]


def _pack_filetime(value: datetime.datetime) -> bytes:
    if value.tzinfo is None:
        value = value.replace(tzinfo=datetime.UTC)
    microseconds = (value - _EPOCH) // datetime.timedelta(microseconds=1)
    return struct.pack("<Q", _EPOCH_FILETIME + (microseconds * 10))


def _unpack_filetime(data: bytes | memoryview) -> datetime.datetime:
    value = struct.unpack("<Q", data)[0]
    try:
        return _EPOCH + datetime.timedelta(microseconds=(value - _EPOCH_FILETIME) // 10)
    except OverflowError:
        # 9999 is the max value a datetime can be so we just default to that.
        return datetime.datetime.max


def _pack_str(value: str) -> bytes:
    """Packs a string as a UInt32 char count followed by the UTF-16-LE bytes."""
    b_value = value.encode("utf-16-le")
    return struct.pack("<I", len(b_value) // 2) + b_value


def _unpack_str(view: memoryview, offset: int) -> tuple[str, int]:
    """Unpacks a string packed by _pack_str, returning the value and the offset after it."""
    length = struct.unpack_from("<I", view, offset)[0] * 2
    offset += 4
    return bytes(view[offset : offset + length]).decode("utf-16-le"), offset + length


class PAExecMsgId(enum.IntEnum):
    """
    https://github.com/poweradminllc/PAExec/blob/master/stdafx.h#L52-L57
    The various ID's used by PAExec when sending messages to and from the
    remote service.
    """

    MSGID_SETTINGS = 1
    MSGID_RESP_SEND_FILES = 2
    MSGID_SENT_FILES = 3
    MSGID_OK = 4
    MSGID_START_APP = 5
    MSGID_FAILED = 6


class ProcessPriority(enum.IntEnum):
    """
    https://msdn.microsoft.com/en-us/library/windows/desktop/ms683211(v=vs.85).aspx
    Set's the priority of the thread in the current process
    """

    ABOVE_NORMAL_PRIORITY_CLASS = 0x00008000
    BELOW_NORMAL_PRIORITY_CLASS = 0x00004000
    HIGH_PRIORITY_CLASS = 0x00000080
    IDLE_PRIORITY_CLASS = 0x00000040
    NORMAL_PRIORITY_CLASS = 0x00000020
    REALTIME_PRIORITY_CLASS = 0x00000100


@dataclasses.dataclass(frozen=True, kw_only=True)
class PAExecMsg:
    """
    Generic message from PAExec, the first 2 bytes denotes the Msg ID
    that tells the host the type of message it is and the buffer contents
    varies based on the type of message that is being sent of received.

    This is slightly different to the PAExecSettingsMsg as the data in the
    settings msg is xor'd to slightly obfuscate the data. The current buffer
    structures that have been defined are PAStartBuffer, PAReturnBuffer
    """

    msg_id: PAExecMsgId
    unique_id: int
    buffer: bytes = b""

    def pack(self) -> bytes:
        return struct.pack("<HII", self.msg_id, self.unique_id, len(self.buffer)) + self.buffer

    @classmethod
    def unpack(cls, data: bytes | memoryview) -> PAExecMsg:
        msg_id, unique_id, buffer_length = struct.unpack_from("<HII", data, 0)
        return cls(
            msg_id=PAExecMsgId(msg_id),
            unique_id=unique_id,
            buffer=bytes(data[10 : 10 + buffer_length]),
        )

    def check_resp(self) -> None:
        if self.msg_id != PAExecMsgId.MSGID_OK:
            raise PAExecException(self.msg_id, self.buffer)


@dataclasses.dataclass(frozen=True, kw_only=True)
class PAExecSettingsMsg:
    """
    Custom PAExecMsg structure that contains the settings used by PAExec to
    configure the remote process. The structure is different from the standard
    PAExecMsg as the values past the msg_id is xor'd and the initial XOR value
    is generated randomly and stored after the msg_id.

    This does not encrypt the data but rather scrambles it so that someone
    snooping on the network traffic isn't easily able to see the settings as it
    can contain the credentials of a user. SMB encryption should really be used
    in most cases if it is available as that actually encrypts the data.

    The buffer value contains the PAExecSettingsBuffer type that contains all
    the settings used by PAExec.
    """

    unique_id: int
    buffer: PAExecSettingsBuffer
    msg_id: PAExecMsgId = PAExecMsgId.MSGID_SETTINGS
    xor_val: int = dataclasses.field(default_factory=lambda: struct.unpack("<I", os.urandom(4))[0])

    def pack(self) -> bytes:
        # The unique id, buffer length, and buffer are xor'd. This matches
        # RemMsg::GetDataToSend in PAExec's Remote.cpp.
        buffer = self.buffer.pack()
        input_data = struct.pack("<II", self.unique_id, len(buffer)) + buffer
        return struct.pack("<HI", self.msg_id, self.xor_val) + _xor_data(self.xor_val, input_data)

    @classmethod
    def unpack(cls, data: bytes | memoryview) -> PAExecSettingsMsg:
        msg_id, xor_val = struct.unpack_from("<HI", data, 0)
        buffer_data = _xor_data(xor_val, bytes(data[6:]))
        unique_id = struct.unpack_from("<I", buffer_data, 0)[0]

        return cls(
            msg_id=PAExecMsgId(msg_id),
            xor_val=xor_val,
            unique_id=unique_id,
            buffer=PAExecSettingsBuffer.unpack(buffer_data[8:]),
        )


def _xor_data(xor_value: int, data: bytes) -> bytes:
    buffer = bytearray()
    next_bytes = data[:4]

    for i in range(0, len(data) - 4):
        int_value = struct.unpack("<L", next_bytes)[0]
        new_bytes = struct.pack("<L", int_value ^ xor_value)
        buffer += new_bytes[:1]
        next_bytes = new_bytes[1:] + data[i + 4 : i + 5]
        xor_value = (xor_value + 3) & 0xFFFFFFFF

    int_value = struct.unpack("<L", next_bytes)[0]
    buffer += struct.pack("<L", int_value ^ xor_value)

    return bytes(buffer)


@dataclasses.dataclass(frozen=True, kw_only=True)
class PAExecSettingsBuffer:
    """
    https://github.com/poweradminllc/PAExec/blob/master/stdafx.h#L132-L341
    A PAExec buffer that contains the settings used by the remote PAExec
    service to start a process. It contains a wide range of settings that can
    be configured such as the remote user as well as the executable and
    arguments used to start the process.

    String fields are encoded as UTF-16-LE when packed.
    """

    version: int = 1
    processors: tuple[int, ...] = ()
    copy_files: bool = False
    force_copy: bool = False
    copy_if_newer_or_higher_ver: bool = False
    asynchronous: bool = False
    dont_load_profile: bool = False
    interactive_session: int = 0
    interactive: bool = False
    run_elevated: bool = False
    run_limited: bool = False
    password: str = dataclasses.field(default="", repr=False)
    username: str = ""
    use_system_account: bool = False
    working_dir: str = ""
    show_ui_on_win_logon: bool = False
    priority: ProcessPriority = ProcessPriority.NORMAL_PRIORITY_CLASS
    executable: str = ""
    arguments: str = ""
    disable_file_redirection: bool = False
    enable_debug: bool = False
    remote_log_path: str = ""
    no_delete: bool = False
    src_dir: str = ""
    dest_dir: str = ""
    src_files: tuple[PAExecFileInfo, ...] = ()
    dest_files: tuple[PAExecFileInfo, ...] = ()
    timeout_seconds: int = 0

    def pack(self) -> bytes:
        return b"".join(
            [
                struct.pack(f"<II{len(self.processors)}I", self.version, len(self.processors), *self.processors),
                struct.pack(
                    "<?????I???",
                    self.copy_files,
                    self.force_copy,
                    self.copy_if_newer_or_higher_ver,
                    self.asynchronous,
                    self.dont_load_profile,
                    self.interactive_session,
                    self.interactive,
                    self.run_elevated,
                    self.run_limited,
                ),
                _pack_str(self.password),
                _pack_str(self.username),
                struct.pack("<?", self.use_system_account),
                _pack_str(self.working_dir),
                struct.pack("<?I", self.show_ui_on_win_logon, self.priority),
                _pack_str(self.executable),
                _pack_str(self.arguments),
                struct.pack("<??", self.disable_file_redirection, self.enable_debug),
                _pack_str(self.remote_log_path),
                struct.pack("<?", self.no_delete),
                _pack_str(self.src_dir),
                _pack_str(self.dest_dir),
                struct.pack("<I", len(self.src_files)),
                *(f.pack() for f in self.src_files),
                struct.pack("<I", len(self.dest_files)),
                *(f.pack() for f in self.dest_files),
                struct.pack("<I", self.timeout_seconds),
            ]
        )

    @classmethod
    def unpack(cls, data: bytes | memoryview) -> PAExecSettingsBuffer:
        view = memoryview(data)

        version, num_processors = struct.unpack_from("<II", view, 0)
        offset = 8
        processors = struct.unpack_from(f"<{num_processors}I", view, offset)
        offset += num_processors * 4

        (
            copy_files,
            force_copy,
            copy_if_newer_or_higher_ver,
            asynchronous,
            dont_load_profile,
            interactive_session,
            interactive,
            run_elevated,
            run_limited,
        ) = struct.unpack_from("<?????I???", view, offset)
        offset += 12

        password, offset = _unpack_str(view, offset)
        username, offset = _unpack_str(view, offset)
        use_system_account = struct.unpack_from("<?", view, offset)[0]
        offset += 1
        working_dir, offset = _unpack_str(view, offset)
        show_ui_on_win_logon, priority = struct.unpack_from("<?I", view, offset)
        offset += 5
        executable, offset = _unpack_str(view, offset)
        arguments, offset = _unpack_str(view, offset)
        disable_file_redirection, enable_debug = struct.unpack_from("<??", view, offset)
        offset += 2
        remote_log_path, offset = _unpack_str(view, offset)
        no_delete = struct.unpack_from("<?", view, offset)[0]
        offset += 1
        src_dir, offset = _unpack_str(view, offset)
        dest_dir, offset = _unpack_str(view, offset)

        file_lists: list[tuple[PAExecFileInfo, ...]] = []
        for _ in range(2):
            num_files = struct.unpack_from("<I", view, offset)[0]
            offset += 4
            files = []
            for _ in range(num_files):
                file_info, offset = PAExecFileInfo._unpack_from(view, offset)
                files.append(file_info)
            file_lists.append(tuple(files))

        timeout_seconds = struct.unpack_from("<I", view, offset)[0]

        return cls(
            version=version,
            processors=processors,
            copy_files=copy_files,
            force_copy=force_copy,
            copy_if_newer_or_higher_ver=copy_if_newer_or_higher_ver,
            asynchronous=asynchronous,
            dont_load_profile=dont_load_profile,
            interactive_session=interactive_session,
            interactive=interactive,
            run_elevated=run_elevated,
            run_limited=run_limited,
            password=password,
            username=username,
            use_system_account=use_system_account,
            working_dir=working_dir,
            show_ui_on_win_logon=show_ui_on_win_logon,
            priority=ProcessPriority(priority),
            executable=executable,
            arguments=arguments,
            disable_file_redirection=disable_file_redirection,
            enable_debug=enable_debug,
            remote_log_path=remote_log_path,
            no_delete=no_delete,
            src_dir=src_dir,
            dest_dir=dest_dir,
            src_files=file_lists[0],
            dest_files=file_lists[1],
            timeout_seconds=timeout_seconds,
        )


@dataclasses.dataclass(frozen=True, kw_only=True)
class PAExecFileInfo:
    """
    https://github.com/poweradminllc/PAExec/blob/master/stdafx.h#L59-L82
    class FileInfo

    Structure the contains information about a file to copy or move and is set
    in PAExecSettingsBuffer. The filename is encoded as UTF-16-LE when packed.
    """

    filename: str
    file_last_write: datetime.datetime
    file_version_ls: int = 0
    file_version_ms: int = 0
    copy_file: bool = False

    def pack(self) -> bytes:
        return (
            _pack_str(self.filename)
            + _pack_filetime(self.file_last_write)
            + struct.pack("<II?", self.file_version_ls, self.file_version_ms, self.copy_file)
        )

    @classmethod
    def unpack(cls, data: bytes | memoryview) -> PAExecFileInfo:
        return cls._unpack_from(memoryview(data), 0)[0]

    @classmethod
    def _unpack_from(cls, view: memoryview, offset: int) -> tuple[PAExecFileInfo, int]:
        filename, offset = _unpack_str(view, offset)
        file_last_write = _unpack_filetime(view[offset : offset + 8])
        file_version_ls, file_version_ms, copy_file = struct.unpack_from("<II?", view, offset + 8)

        info = cls(
            filename=filename,
            file_last_write=file_last_write,
            file_version_ls=file_version_ls,
            file_version_ms=file_version_ms,
            copy_file=copy_file,
        )
        return info, offset + 17


@dataclasses.dataclass(frozen=True, kw_only=True)
class PAExecStartBuffer:
    """
    Can't find where this is explicitly defined but this is the buffer used in
    the PAExecMsg to start a remote process. On receipt of this message, the
    remote process will match the settings based on the unique_id passed in and
    start the process based on those settings.

    The process_id and comp_name are used by the remote service to name the
    stdout, stderr, and stdin pipes as PAExec{Out,Err,In}<comp_name><pid>.
    PAExec does not use them for anything else so they do not need to be the
    real pid and hostname, just unique for each client. The comp_name is
    encoded as UTF-16-LE when packed.
    """

    process_id: int
    comp_name: str

    def pack(self) -> bytes:
        return struct.pack("<I", self.process_id) + _pack_str(self.comp_name)

    @classmethod
    def unpack(cls, data: bytes | memoryview) -> PAExecStartBuffer:
        view = memoryview(data)
        process_id = struct.unpack_from("<I", view, 0)[0]
        comp_name = _unpack_str(view, 4)[0]
        return cls(process_id=process_id, comp_name=comp_name)


@dataclasses.dataclass(frozen=True, kw_only=True)
class PAExecReturnBuffer:
    """
    The buffer used in the PAExecMsg that is sent by the remote service on
    completion of the remote process. It contains a single Int32 value that is
    the return code of the process.
    """

    return_code: int

    def pack(self) -> bytes:
        return struct.pack("<I", self.return_code)

    @classmethod
    def unpack(cls, data: bytes | memoryview) -> PAExecReturnBuffer:
        return cls(return_code=struct.unpack_from("<I", data, 0)[0])
