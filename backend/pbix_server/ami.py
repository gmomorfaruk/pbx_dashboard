from __future__ import annotations

import asyncio
import uuid


class AMIError(RuntimeError):
    pass


class AMIClient:
    def __init__(self, host: str, port: int, username: str, password: str, timeout: float = 4.0):
        self.host, self.port = host, port
        self.username, self.password = username, password
        self.timeout = timeout

    async def action(self, action: str, **fields: str) -> dict[str, str]:
        if not self.username or not self.password:
            raise AMIError("AMI_USERNAME and AMI_PASSWORD are required")
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port), timeout=self.timeout
            )
        except (OSError, asyncio.TimeoutError) as exc:
            raise AMIError(f"Unable to connect to Asterisk AMI at {self.host}:{self.port}") from exc
        try:
            greeting = await asyncio.wait_for(reader.readline(), timeout=self.timeout)
            if not greeting.startswith(b"Asterisk Call Manager"):
                raise AMIError("Unexpected response from Asterisk AMI")
            login = await self._send(reader, writer, {
                "Action": "Login",
                "Username": self.username,
                "Secret": self.password,
                "Events": "off",
                "ActionID": str(uuid.uuid4()),
            })
            if login.get("Response") != "Success":
                raise AMIError("Asterisk AMI login failed")
            result = await self._send(reader, writer, {
                "Action": action,
                "ActionID": str(uuid.uuid4()),
                **fields,
            })
            if result.get("Response") == "Error":
                raise AMIError(result.get("Message", f"AMI action {action} failed"))
            return result
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    async def _send(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, fields: dict[str, str]) -> dict[str, str]:
        data = "".join(f"{key}: {value}\r\n" for key, value in fields.items()) + "\r\n"
        writer.write(data.encode())
        await writer.drain()
        try:
            response = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=self.timeout)
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError) as exc:
            raise AMIError("Timed out waiting for an Asterisk AMI response") from exc
        result: dict[str, str] = {}
        for line in response.decode(errors="replace").splitlines():
            if ": " in line:
                key, value = line.split(": ", 1)
                if key == "Output" and key in result:
                    result[key] += f"\n{value}"
                else:
                    result[key] = value
        return result

    async def command(self, command: str) -> str:
        if not self.username or not self.password:
            raise AMIError("AMI_USERNAME and AMI_PASSWORD are required")
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port), timeout=self.timeout
            )
        except (OSError, asyncio.TimeoutError) as exc:
            raise AMIError(f"Unable to connect to Asterisk AMI at {self.host}:{self.port}") from exc
        try:
            greeting = await asyncio.wait_for(reader.readline(), timeout=self.timeout)
            if not greeting.startswith(b"Asterisk Call Manager"):
                raise AMIError("Unexpected response from Asterisk AMI")
            login = await self._send(reader, writer, {
                "Action": "Login",
                "Username": self.username,
                "Secret": self.password,
                "Events": "off",
                "ActionID": str(uuid.uuid4()),
            })
            if login.get("Response") != "Success":
                raise AMIError("Asterisk AMI login failed")
            result = await self._send(reader, writer, {
                "Action": "Command",
                "Command": command,
                "ActionID": str(uuid.uuid4()),
            })
            response = result.get("Response")
            output_follows = response == "Follows" or (
                response == "Success" and result.get("Message", "").casefold() == "command output follows"
            )
            if not output_follows:
                raise AMIError(result.get("Message", "Asterisk did not execute the command"))
            if response == "Success":
                return result.get("Output", "")
            try:
                body = await asyncio.wait_for(reader.readuntil(b"--END COMMAND--"), timeout=self.timeout)
            except (asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError) as exc:
                raise AMIError("Timed out waiting for Asterisk command output") from exc
            return body.decode(errors="replace").split("\r\n\r\n", 1)[-1].replace("--END COMMAND--", "").strip()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
