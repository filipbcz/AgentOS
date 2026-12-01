"""Bounded QEMU monitor transport, shared by the host acceptance tools."""
import json
import re
import socket
import time


class Qmp:
    """Small QMP client; input is delivered to QEMU's emulated keyboard."""
    def __init__(self, path):
        self.link = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.file = None
        self.sequence = 0
        try:
            self.link.settimeout(5)
            self.link.connect(str(path))
            self.file = self.link.makefile("rwb", buffering=0)
            greeting = self._receive()
            details = greeting.get("QMP")
            # QMP explicitly forbids asynchronous events before capability
            # negotiation. Do not filter a wrong first message into success.
            if (not isinstance(details, dict) or
                not isinstance(details.get("version"), dict) or
                not isinstance(details.get("capabilities"), list) or
                not all(isinstance(value, str) for value in details["capabilities"])):
                raise RuntimeError(f"QEMU did not send its QMP greeting: {greeting!r}"[:2048])
            self.greeting = greeting
            if self.execute("qmp_capabilities") != {}:
                raise RuntimeError("Invalid QMP capabilities negotiation result")
        except BaseException:
            self.close()
            raise

    def _receive(self):
        line = self.file.readline(1024 * 1024)
        if not line or not line.endswith(b"\n"):
            raise RuntimeError("Truncated or disconnected QMP response")
        try:
            response = json.loads(line)
        except (ValueError, UnicodeError) as error:
            raise RuntimeError(f"Malformed QMP message: {line[:512]!r}") from error
        if not isinstance(response, dict):
            raise RuntimeError(f"Non-object QMP message: {response!r}"[:2048])
        return response

    def execute(self, name, arguments=None):
        self.sequence += 1
        command = {"execute": name, "id": self.sequence}
        if arguments is not None:
            command["arguments"] = arguments
        self.file.write(json.dumps(command).encode("ascii") + b"\r\n")
        until = time.monotonic() + 10
        while time.monotonic() < until:
            response = self._receive()
            if "event" in response:
                continue
            if response.get("id") != self.sequence:
                raise RuntimeError("QMP reply ID does not match the request")
            if "error" in response:
                raise RuntimeError(f"QMP {name}: {response['error']}")
            if "return" not in response:
                raise RuntimeError(f"Invalid QMP {name} response")
            return response["return"]
        raise TimeoutError(f"QMP {name} did not complete")

    def screenshot(self, path):
        path.unlink(missing_ok=True)
        self.execute("screendump", {"filename": str(path)})
        if not path.is_file():
            raise RuntimeError("QEMU did not capture its actual guest framebuffer")

    def keyboard(self, command):
        # QMP send-key accepts QKeyCode, including explicit Backspace/Return.
        # https://www.qemu.org/docs/master/interop/qemu-qmp-ref.html#command-send-key
        special = {" ": "spc", "-": "minus", "\b": "backspace", "\r": "ret"}
        for char in command + "\r":
            if char not in special and not re.fullmatch("[a-z0-9]", char):
                raise ValueError(f"Unsupported acceptance keyboard character: {char!r}")
            self.execute("send-key", {"keys": [{"type": "qcode", "data": special.get(char, char)}],
                                      "hold-time": 20})
            time.sleep(0.06)

    def close(self):
        try:
            if self.file is not None:
                self.file.close()
        finally:
            self.link.close()
