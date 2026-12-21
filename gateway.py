"""把 127.0.0.1 上的 port 轉發到 --internal 網路裡的 lab 容器。

Docker 的 --internal 網路連不到外網，但也不能發布 port。所以 lab 容器全放在 internal
網路，只有這個容器接得到兩邊，而且只做 TCP 轉發，不執行任何 lab 程式。
用法：python gateway.py 8101=mcplab-01-vulnerable 9001=mcplab-01-secure ...
"""
import asyncio
import sys

TARGET_PORT = 8000


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except OSError:
        pass
    finally:
        writer.close()


def _forward_to(host: str):
    async def handle(client_r: asyncio.StreamReader, client_w: asyncio.StreamWriter) -> None:
        try:
            server_r, server_w = await asyncio.open_connection(host, TARGET_PORT)
        except OSError:
            client_w.close()  # lab 還沒起來：直接斷線，呼叫端會看到連線失敗
            return
        await asyncio.gather(_pipe(client_r, server_w), _pipe(server_r, client_w))

    return handle


async def main() -> None:
    routes = [arg.split("=", 1) for arg in sys.argv[1:]]
    servers = [await asyncio.start_server(_forward_to(host), "0.0.0.0", int(port)) for port, host in routes]
    await asyncio.gather(*(s.serve_forever() for s in servers))


asyncio.run(main())
