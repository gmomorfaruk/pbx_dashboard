from __future__ import annotations

import asyncio
import unittest

from pbix_server.ami import AMIClient, AMIError


class AMICommandTests(unittest.IsolatedAsyncioTestCase):
    async def _run_command_response(self, response: bytes) -> str:
        async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            writer.write(b"Asterisk Call Manager/9.0.0\r\n")
            await writer.drain()
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"Response: Success\r\nMessage: Authentication accepted\r\n\r\n")
            await writer.drain()
            await reader.readuntil(b"\r\n\r\n")
            writer.write(response)
            await writer.drain()
            await reader.read()
            writer.close()
            await writer.wait_closed()

        server = await asyncio.start_server(handle_client, "127.0.0.1", 0)
        async with server:
            address = server.sockets[0].getsockname()
            client = AMIClient("127.0.0.1", address[1], "user", "secret")
            return await client.command("dongle show devices")

    async def test_accepts_follows_response(self) -> None:
        output = await self._run_command_response(
            b"Response: Follows\r\n\r\nOutput: dongle0 Free\r\n--END COMMAND--\r\n"
        )
        self.assertIn("dongle0 Free", output)

    async def test_accepts_success_command_output_response(self) -> None:
        output = await self._run_command_response(
            b"Response: Success\r\nMessage: Command output follows\r\n"
            b"Output: ID Group State\r\nOutput: dongle0 0 Free\r\n\r\n"
        )
        self.assertIn("ID Group State", output)
        self.assertIn("dongle0 0 Free", output)

    async def test_rejects_other_success_response(self) -> None:
        with self.assertRaisesRegex(AMIError, "Command not permitted"):
            await self._run_command_response(
                b"Response: Success\r\nMessage: Command not permitted\r\n\r\n"
            )


if __name__ == "__main__":
    unittest.main()
