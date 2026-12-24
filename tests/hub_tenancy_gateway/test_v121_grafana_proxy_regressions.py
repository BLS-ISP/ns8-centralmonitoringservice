"""Regression tests for v1.2.1 Grafana white-screen, proxy streaming & plugin fixes."""

from __future__ import annotations

import gzip
import aiohttp
from aiohttp import web
from multidict import CIMultiDict
import pytest
from yarl import URL

from hub_gateway.app import GatewaySettings, create_gateway_app


@pytest.mark.asyncio
class TestV121GrafanaProxyRegressions:
    async def test_gzip_html_and_chunked_js_bundles_preserved_byte_for_byte(
        self, aiohttp_server, aiohttp_client, tmp_path
    ):
        """Bug #1: auto_decompress=False must preserve raw gzip wire bytes + Content-Encoding."""
        html_plain = (
            b'<!DOCTYPE html><html lang="en"><head>'
            b'<script src="/public/build/runtime.abc123.js"></script>'
            b'<script src="/public/build/app.def456.js"></script>'
            b'</head><body><div id="reactRoot"></div></body></html>'
        )
        js_plain = (b"console.log('grafana-13-bundle-ok');\n" * 4000)
        html_gz = gzip.compress(html_plain)
        js_gz = gzip.compress(js_plain)

        g_app = web.Application()

        async def handle_login(req: web.Request) -> web.Response:
            assert "gzip" in req.headers.get("Accept-Encoding", "")
            return web.Response(
                status=200,
                body=html_gz,
                headers={
                    "Content-Type": "text/html; charset=UTF-8",
                    "Content-Encoding": "gzip",
                    "Vary": "Accept-Encoding",
                },
            )

        async def handle_chunked_js(req: web.Request) -> web.StreamResponse:
            # Emulate Grafana 13 middleware.Gziper(): Content-Encoding: gzip + chunked transfer
            resp = web.StreamResponse(
                status=200,
                headers={
                    "Content-Type": "application/javascript; charset=utf-8",
                    "Content-Encoding": "gzip",
                    "Vary": "Accept-Encoding",
                },
            )
            await resp.prepare(req)
            for idx in range(0, len(js_gz), 4096):
                await resp.write(js_gz[idx : idx + 4096])
            await resp.write_eof()
            return resp

        g_app.router.add_get("/login", handle_login)
        g_app.router.add_get("/public/build/app.def456.js", handle_chunked_js)
        g_srv = await aiohttp_server(g_app)

        gw_app = create_gateway_app(
            GatewaySettings(
                tenants_file=tmp_path / "tenants.json",
                grafana_upstream_url=f"http://127.0.0.1:{g_srv.port}",
            )
        )
        client = await aiohttp_client(gw_app)

        # Raw wire check (auto_decompress=False): bytes MUST be valid gzip matching header!
        async with aiohttp.ClientSession(auto_decompress=False) as raw_sess:
            async with raw_sess.get(
                f"http://127.0.0.1:{client.port}/login",
                headers={"Accept-Encoding": "gzip, deflate, br, zstd"},
            ) as r_html:
                assert r_html.status == 200
                assert r_html.headers.get("Content-Encoding") == "gzip"
                assert r_html.headers.get("X-Content-Type-Options") == "nosniff"
                wire_html = await r_html.read()
                assert wire_html[:2] == b"\x1f\x8b"
                assert gzip.decompress(wire_html) == html_plain

            async with raw_sess.get(
                f"http://127.0.0.1:{client.port}/public/build/app.def456.js",
                headers={"Accept-Encoding": "gzip, deflate, br, zstd"},
            ) as r_js:
                assert r_js.status == 200
                assert r_js.headers.get("Content-Encoding") == "gzip"
                wire_js = await r_js.read()
                assert wire_js[:2] == b"\x1f\x8b"
                assert gzip.decompress(wire_js) == js_plain

        # Browser-like auto-decompressing client also decodes cleanly
        resp_auto = await client.get(
            "/login", headers={"Accept-Encoding": "gzip, deflate, br, zstd"}
        )
        assert resp_auto.status == 200
        assert (await resp_auto.read()) == html_plain

    async def test_brotli_and_zstd_assets_passed_through_without_502(
        self, aiohttp_server, aiohttp_client, tmp_path
    ):
        """Bug #3: Brotli/Zstd upstream responses must NEVER trigger 502 ClientPayloadError."""
        fake_br = b"\x8b\x0e\x80console.log('br-asset');\x03"
        fake_zstd = b"\x28\xb5\x2f\xfd\x00\x58\x11\x00\x00zstd-asset"

        g_app = web.Application()

        async def handle_br(_req: web.Request) -> web.Response:
            return web.Response(
                status=200,
                body=fake_br,
                headers={"Content-Type": "application/javascript", "Content-Encoding": "br"},
            )

        async def handle_zstd(_req: web.Request) -> web.Response:
            return web.Response(
                status=200,
                body=fake_zstd,
                headers={"Content-Type": "text/css", "Content-Encoding": "zstd"},
            )

        g_app.router.add_get("/public/build/asset.br.js", handle_br)
        g_app.router.add_get("/public/build/asset.zstd.css", handle_zstd)
        g_srv = await aiohttp_server(g_app)

        gw_app = create_gateway_app(
            GatewaySettings(
                tenants_file=tmp_path / "tenants.json",
                grafana_upstream_url=f"http://127.0.0.1:{g_srv.port}",
            )
        )
        client = await aiohttp_client(gw_app)

        async with aiohttp.ClientSession(auto_decompress=False) as raw_sess:
            async with raw_sess.get(
                f"http://127.0.0.1:{client.port}/public/build/asset.br.js",
                headers={"Accept-Encoding": "gzip, deflate, br, zstd"},
            ) as r_br:
                assert r_br.status == 200
                assert r_br.headers.get("Content-Encoding") == "br"
                assert (await r_br.read()) == fake_br

            async with raw_sess.get(
                f"http://127.0.0.1:{client.port}/public/build/asset.zstd.css",
                headers={"Accept-Encoding": "gzip, deflate, br, zstd"},
            ) as r_zstd:
                assert r_zstd.status == 200
                assert r_zstd.headers.get("Content-Encoding") == "zstd"
                assert (await r_zstd.read()) == fake_zstd

    async def test_http2_split_cookie_headers_merged_for_grafana_session(
        self, aiohttp_server, aiohttp_client, tmp_path
    ):
        """Bug #4: Multiple Cookie headers from HTTP/2 proxies (Traefik) must merge with '; '."""
        seen_cookies: list[list[str]] = []
        g_app = web.Application()

        async def handle_user(req: web.Request) -> web.Response:
            seen_cookies.append(req.headers.getall("Cookie", []))
            return web.json_response({"ok": True})

        g_app.router.add_get("/api/user", handle_user)
        g_srv = await aiohttp_server(g_app)

        gw_app = create_gateway_app(
            GatewaySettings(
                tenants_file=tmp_path / "tenants.json",
                grafana_upstream_url=f"http://127.0.0.1:{g_srv.port}",
            )
        )
        client = await aiohttp_client(gw_app)

        split_headers: CIMultiDict[str] = CIMultiDict()
        split_headers.add("Cookie", "grafana_session=deadbeef123456")
        split_headers.add("Cookie", "grafana_session_expiry=1999999999")
        split_headers.add("Cookie", "redirect_to=%2Fd%2Fns8-multi-cluster-overview")

        resp = await client.get("/api/user", headers=split_headers)
        assert resp.status == 200
        assert len(seen_cookies) == 1
        assert seen_cookies[0] == [
            "grafana_session=deadbeef123456; grafana_session_expiry=1999999999; redirect_to=%2Fd%2Fns8-multi-cluster-overview"
        ]

    async def test_websocket_live_strips_browser_handshake_headers(
        self, aiohttp_server, aiohttp_client, tmp_path
    ):
        """Bug #5: /api/live/ws must not forward raw browser Sec-WebSocket-Key / Extensions."""
        seen_ws_headers: list[dict[str, str]] = []
        g_app = web.Application()

        async def handle_ws(req: web.Request) -> web.WebSocketResponse:
            seen_ws_headers.append({k.lower(): v for k, v in req.headers.items()})
            ws = web.WebSocketResponse()
            await ws.prepare(req)
            async for msg in ws:
                if msg.type == aiohttp.WSMsgType.TEXT:
                    await ws.send_str(f"echo:{msg.data}")
                    break
            await ws.close()
            return ws

        g_app.router.add_get("/api/live/ws", handle_ws)
        g_srv = await aiohttp_server(g_app)

        gw_app = create_gateway_app(
            GatewaySettings(
                tenants_file=tmp_path / "tenants.json",
                grafana_upstream_url=f"http://127.0.0.1:{g_srv.port}",
            )
        )
        client = await aiohttp_client(gw_app)

        custom_ext = "permessage-deflate; client_max_window_bits; x-browser-test=1"
        async with client.ws_connect(
            "/api/live/ws",
            headers={"Sec-WebSocket-Extensions": custom_ext},
        ) as ws:
            await ws.send_str("ping-live")
            reply = await ws.receive_str()
            assert reply == "echo:ping-live"

        assert len(seen_ws_headers) == 1
        assert "x-browser-test=1" not in seen_ws_headers[0].get("sec-websocket-extensions", "")

    async def test_encoded_query_params_and_no_body_statuses_preserved(
        self, aiohttp_server, aiohttp_client, tmp_path
    ):
        """Bug #6: Preserve raw percent-encoded query strings and RFC 9110 204/304/HEAD semantics."""
        seen_raw_paths: list[str] = []
        g_app = web.Application()

        async def handle_dash(req: web.Request) -> web.Response:
            seen_raw_paths.append(req.raw_path)
            return web.json_response({"ok": True})

        async def handle_304(_req: web.Request) -> web.Response:
            return web.Response(
                status=304,
                headers={"ETag": '"v13-asset"', "Content-Encoding": "gzip"},
            )

        async def handle_204(_req: web.Request) -> web.Response:
            return web.Response(status=204)

        async def handle_head(_req: web.Request) -> web.Response:
            return web.Response(
                status=200,
                headers={
                    "Content-Type": "application/javascript",
                    "Content-Encoding": "gzip",
                },
            )

        g_app.router.add_get("/d/ns8-multi-cluster-overview", handle_dash)
        g_app.router.add_get("/public/build/cached.js", handle_304)
        g_app.router.add_delete("/api/user/stars/dashboard/1", handle_204)
        g_app.router.add_head("/public/build/app.js", handle_head)
        g_srv = await aiohttp_server(g_app)

        gw_app = create_gateway_app(
            GatewaySettings(
                tenants_file=tmp_path / "tenants.json",
                grafana_upstream_url=f"http://127.0.0.1:{g_srv.port}",
            )
        )
        client = await aiohttp_client(gw_app)

        encoded_qs = "/d/ns8-multi-cluster-overview?var-mount=%2Fvar%2Flib&panes=%7B%22a%22%3A1%7D"
        async with aiohttp.ClientSession(auto_decompress=False) as raw_sess:
            async with raw_sess.get(
                URL(f"http://127.0.0.1:{client.port}{encoded_qs}", encoded=True)
            ) as r_dash:
                assert r_dash.status == 200
            assert seen_raw_paths == [encoded_qs]

            async with raw_sess.get(
                f"http://127.0.0.1:{client.port}/public/build/cached.js",
                headers={"If-None-Match": '"v13-asset"'},
            ) as r_304:
                assert r_304.status == 304
                assert (await r_304.read()) == b""
                assert "Content-Length" not in r_304.headers

            async with raw_sess.delete(
                f"http://127.0.0.1:{client.port}/api/user/stars/dashboard/1"
            ) as r_204:
                assert r_204.status == 204
                assert (await r_204.read()) == b""
                assert "Content-Length" not in r_204.headers

            async with raw_sess.head(
                f"http://127.0.0.1:{client.port}/public/build/app.js",
                headers={"Accept-Encoding": "gzip"},
            ) as r_head:
                assert r_head.status == 200
                assert r_head.headers.get("Content-Encoding") == "gzip"
                assert (await r_head.read()) == b""
