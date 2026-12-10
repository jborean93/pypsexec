# Changelog

## 0.4.0 - 2026-12-10

* Dropped old Python versions, new minimum is 3.11
* Added support for Python 3.15
* Updated the `PAExec` executable to `1.31`
* Exposed `Client` and `ProcessPriority` directly from the `pypsexec` package, e.g. `from pypsexec import Client`
* The `pypsexec.rpc` and `pypsexec.scmr` modules are now private
* `pypsexec.paexec` only contains `ProcessPriority`, importing it from there is deprecated, use `from pypsexec import ProcessPriority` instead
* `pypsexec.pipe` only contains the deprecated `OutputPipe` and `OutputPipeBytes` classes
* Added context manager support to `Client`, e.g. `with Client(...) as c:`
    * The connection is opened on entry and closed on exit
    * If `create_service()` was called and the service was not explicitly removed, `remove_service()` is called on exit
* Added the `service_id` keyword argument to `Client` to control the remote service name `PAExec-<service_id>`
* The default service name is now `PAExec-<random UUID>` instead of `PAExec-<pid>-<hostname>` so multiple clients in the same process do not conflict
* `run_executable()` now accepts an object with a `write(bytes)` method, like `io.BytesIO` or a binary file, for `stdout` and `stderr` to stream the output to as it is received
    * The default `pypsexec.CAPTURE` keeps the existing behaviour of returning the output as bytes
    * Set to `None` to discard the output
    * Passing an object with `asynchronous` or `interactive` set raises an error as no output is available, like `stdin` already does
    * Passing a `pypsexec.pipe.OutputPipe` class is deprecated and will be removed in a future version
    * Errors raised while reading or handling the output are now raised by `run_executable()` instead of being lost in the background thread
* `run_executable()` now closes its pipes and SMB tree connection if it fails part way, like when the `stdin` input or `stdout`/`stderr` object raises an error, or on `KeyboardInterrupt`
    * The output is no longer read or written to the `stdout`/`stderr` object once `run_executable()` has raised the error, the remote process may still be running
* `run_executable()` no longer keeps writing to the `stdout`/`stderr` object after returning when the output pipe is still open 5 seconds after the process has finished, like when the process started a background process that inherited it
    * The `TheadCloseTimeoutWarning` warning is still emitted and any further output is discarded
    * Added the `output_close_timeout` keyword argument to `run_executable()` to control how long to wait for the output pipes to close once the process has finished, defaults to `5` seconds, set to `-1` to wait until they are closed
    * The stdout and stderr pipes now share the timeout instead of waiting up to 5 seconds each
* Improved the speed of receiving large `stdout` and `stderr` output, the output pipes are now read in up to 64KiB chunks instead of 1KiB
* Fixed `create_service()` failing to recreate a service that was deleted earlier on the same connection
* `remove_service()` and `cleanup()` no longer fail with `ERROR_SERVICE_MARKED_FOR_DELETE` when the service has already been deleted, like by `cleanup()` on another client
* `create_service()` now waits up to 30 seconds for an existing service with the same name that is marked for deletion to be removed, instead of reusing it
* The stdin pipe is now closed once all the `stdin` input has been sent, or straight away if there is none, so the process sees EOF instead of the pipe staying open until it exits
    * Fixes processes that read stdin hanging, like `powershell.exe` 2.0 on Windows Server 2008/2008 R2 or `powershell.exe -Command $input`
* `run_executable()` now accepts an object with a `read(size)` method, like `io.BytesIO` or a binary file, for `stdin` to stream the input from
    * The object is read until it returns `b""`, then the stdin pipe is closed so the process sees EOF
    * `read1(size)` is used instead if the object has it so data is sent as soon as it is available
    * The object is not closed
    * An invalid `stdin` value now raises a `TypeError` before the process is started
* Fixed sending large `stdin` input failing with `Request requires X credits but only Y credits are available`, the input is now split into writes that fit in the credits available on the connection
* Added type annotations to the public API and a `py.typed` marker so type checkers use them
* Fixed `connect()` failing with `SMBConnectionClosed` when reconnecting a `Client` after `disconnect()`, a new SMB connection and session are now created on each reconnect
* The `Client.connection` and `Client.session` attributes are deprecated and will be removed in a future version, they are now read only
    * They are internal details of the client and are replaced when reconnecting so should not be relied on

## 0.3.0 - 2021-10-22

* Dropped Python 2.7 and 3.5, new minimum is 3.6
* Updated the `PAExec` executable to `1.29`


## 0.2.0 - 2020-12-14

* Breaking change where processes are run as the native architecture bitness, e.g. 64-bit on 64-bit OS' and 32-bit on 32-bit OS'
    * This changes the old behaviour of always running as a 32-bit process.
    * Any application relying on running with 32-bit paths will need to set `wow64=True` on `run_executable()` to restore the older behaviour.
* Dropped support for Python 2.6 and Python 3.4.
* Updated the `PAExec` executable to `1.27`.
* Handle non-ASCII characters when enumerating the services on the remote host.


## 0.1.0 2018-03-07

Initial release of pypsexec.
