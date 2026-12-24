#!/usr/bin/env python3
"""Preview and check the S3 AdBlock UI without a board.

Run from anywhere; put this file in the repo's tools/ folder.
    pip install playwright && python -m playwright install chromium
    python tools/ui_check.py            # checks + screenshots in ui-shots/
    python tools/ui_check.py --serve    # http://127.0.0.1:8765 (/portal, /flasher)

The API is mocked. It tests layout only, not firmware behaviour.
Exit code 1 means at least one check failed.
"""
import http.server, json, re, socketserver, sys, threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PORT = 8765
PAGES = ["overview", "dnslog", "qstats", "lists", "rewrites", "clients", "settings", "device"]
SIZES = [(320, 640), (360, 740), (390, 844), (768, 1024), (1024, 768), (1440, 900)]


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def dashboard():
    return read("src/dashboard_html.h").split('R"HTML(', 1)[1].split(')HTML"', 1)[0]


def portal():
    """Rough extraction of the C++ string literals in portalPage()."""
    src = read("src/main.cpp")
    seg = src[src.index("static String portalPage()"):src.index("static void runCaptivePortal")]
    out = []
    for line in seg[seg.index("String html ="):].splitlines():
        s = line.strip()
        if s.startswith('"'):
            for lit in re.findall(r'"((?:[^"\\]|\\.)*)"', s):
                out.append(re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t"}.get(m[1], m[1]), lit))
    return "".join(out)


CLIENTS = [dict(ip=f"192.168.1.{i}", mac=f"a4:5e:60:1b:2c:{i:02x}", blocked=b, allowed=a, banned=x, name=n)
           for i, a, b, x, n in [(12, 8421, 2210, False, "living-room-tv"), (23, 3012, 640, False, "My iPhone"),
                                 (31, 1200, 90, False, ""), (44, 88, 512, True, "unknown-iot-camera-backyard"),
                                 (57, 6500, 1900, False, "work-laptop")]]
DOMAINS = ["google.com", "ads.doubleclick.net", "graph.facebook.com", "api.weather.com",
           "telemetry.microsoft.com", "very-long-tracking-subdomain.metrics.analytics.some-ad-network.example.com",
           "github.com", "i.ytimg.com", "netflix.com", "app-measurement.com"]
API = {
    "/api/stats": dict(
        version="1.4.1-s3", ip="192.168.1.50", blocked=18432, allowed=51234, rewritten=42, domains=1712345,
        fstotal=12451840, fsused=8912896, fwsize=1203000, fwfree=2097152, blsize=8757062, bloomsz=2097152,
        rssi=-58, temp=47.2, heap=118000, heaptop=327680, uptime="3d 7h 22m", timesynced=True,
        bloom="2048 KB (PSRAM)", bloomFprTheory=0.0123, dhcp=True, staticip=False, wifi="HomeNetwork-5G",
        token="t", upurl="https://example.github.io/ESP32-S3-N16R8-AdBlocker/blocklist.bin", upiv=24,
        upstat="updated 1712345 domains (signed)", dns="1.1.1.1", dnsSource="Cloudflare", blocking=True,
        resumeIn=0, sigreq=False, psram=8192, psramfree=5600, otapw="a1b2c3d4e5f6",
        reboot=dict(m=2, d=0, t="04:00", n=200000), clients=CLIENTS,
        custom=["ads.example.com", "tracker.very-long-subdomain.analytics.example-network.com"],
        allow=["cdn.example.com"],
        rewrites=dict(max=64, items=[dict(d="nas.home", t="192.168.1.10", k="ipv4", forever=True, s=0),
                                     dict(d="*.dev.lan", t="fd00::1234:5678:9abc:def0", k="ipv6", forever=False, s=3000)])),
    "/dnslog": dict(on=True, cap=500, tz=360, e=[
        dict(t=1000 - i, ts=1798114000 - i * 37, ip=CLIENTS[i % 5]["ip"], d=DOMAINS[i % 10], q=[1, 28, 65][i % 3],
             r=["allowed", "blocked", "allowed", "failed", "rewritten"][i % 5], w=[0, 2, 0, 5, 6][i % 5])
        for i in range(60)]),
    "/querystats": dict(cap=512, e=[dict(d=d, ip=CLIENTS[i % 5]["ip"], a=900 - i * 80 if i % 3 else 0,
                                         b=0 if i % 3 else 700 - i * 40, f=i % 4, w=0) for i, d in enumerate(DOMAINS)]),
    "/dhcp/leases": dict(pool="192.168.1.100-192.168.1.200", lo=100, hi=200, res=[], leases=[
        dict(ip="192.168.1.101", mac="a4:5e:60:1b:2c:0c", host="LivingRoomTV", left=80000, name="living-room-tv"),
        dict(ip="192.168.1.102", mac="a4:5e:60:1b:2c:17", host="iPhone", left=3000, res=True)]),
    "/api/config": dict(dns_mode="cf", dns_ip="1.1.1.1", txpower="8.5", wifips="min", rb_mode="weekly",
                        rb_day="0", rb_time="04:00"),
    "/wifiscan": dict(state="done", networks=[
        dict(ssid="HomeNetwork-5G", rssi=-48, ch=36, enc=True, cur=True),
        dict(ssid="Neighbour_Very_Long_Network_Name_2.4G", rssi=-77, ch=6, enc=True)]),
}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, body, kind="application/json"):
        body = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0]
        if p in API:
            return self.send(json.dumps(API[p]))
        if p == "/portal":
            return self.send(portal(), "text/html")
        if p == "/flasher":
            return self.send(read("docs/index.html"), "text/html")
        if p == "/banner.jpg":
            return self.send((ROOT / "docs/banner.jpg").read_bytes(), "image/jpeg")
        self.send(dashboard(), "text/html")

    def do_POST(self):
        self.send("ok", "text/plain")


MEASURE = """() => {
 const vis = e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0 &&
   r.right > 0 && r.left < innerWidth && getComputedStyle(e).visibility !== 'hidden' };
 const all = s => [...document.querySelectorAll(s)].filter(vis);
 const name = e => e.id ? '#' + e.id : e.tagName.toLowerCase() + ' "' + (e.textContent || e.placeholder || e.name || '').trim().slice(0, 18) + '"';
 const out = [], w = innerWidth, d = document.documentElement;
 if (d.scrollWidth > d.clientWidth + 1) out.push('page scrolls sideways');
 if (w <= 640) all('.tw, #wfDlgNets, #scanres').forEach(e => { if (e.scrollWidth > e.clientWidth + 1)
   out.push('table scrolls sideways: #' + (e.querySelector('table')?.id || e.id)) });
 all('input:not([type=checkbox]), select, #dlSug, #dlCombo').forEach(e => { if (e.getBoundingClientRect().height > 60)
   out.push('control stretched tall: ' + name(e)) });
 all('.fld').forEach(e => { if (e.getBoundingClientRect().height > 110) out.push('field leaves a gap: ' + name(e)) });
 if (w <= 768) {
   const small = all('button, input:not([type=checkbox]), select, summary, nav a').filter(e => e.getBoundingClientRect().height < 43.5);
   if (small.length) out.push(small.length + ' touch targets under 44px, e.g. ' + small.slice(0, 3).map(name).join(', '));
   const zoom = all('input:not([type=checkbox]), select').filter(e => parseFloat(getComputedStyle(e).fontSize) < 16);
   if (zoom.length) out.push(zoom.length + ' fields under 16px font (iOS zooms on focus)');
 }
 const h = document.querySelector('#hamburger'), b = document.querySelector('.top .brand');
 if (h && b && vis(h)) { const x = h.getBoundingClientRect(), y = b.getBoundingClientRect();
   if (x.left < y.right && x.right > y.left && x.top < y.bottom && x.bottom > y.top) out.push('menu button covers the brand') }
 const s = document.querySelector('.sidebar');
 if (s && w > 768) { scrollTo(0, 0); if (s.getBoundingClientRect().bottom < innerHeight - 1) out.push('sidebar stops short of the viewport bottom') }
 return out }"""


def main():
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", PORT), Handler)
    srv.daemon_threads = True
    srv.handle_error = lambda *a: None  # browser closing a page mid-response
    if "--serve" in sys.argv:
        print(f"http://127.0.0.1:{PORT}")
        srv.serve_forever()
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    from playwright.sync_api import sync_playwright
    shots = ROOT / "ui-shots"
    shots.mkdir(exist_ok=True)
    fails = []
    base = f"http://127.0.0.1:{PORT}/"
    with sync_playwright() as p:
        browser = p.chromium.launch()
        for w, h in SIZES:
            for scheme in ("light", "dark"):
                pg = browser.new_page(viewport={"width": w, "height": h}, color_scheme=scheme)
                errors = []
                pg.on("pageerror", lambda e: errors.append(str(e)))
                for name in PAGES + ["portal"]:
                    pg.goto(base + ("portal" if name == "portal" else "#" + name))
                    pg.reload()
                    pg.wait_for_timeout(3300 if name == "settings" else 700)
                    pg.screenshot(path=str(shots / f"{w}-{scheme}-{name}.png"), full_page=True)
                    if scheme == "light":
                        fails += [f"{w}px {name}: {m}" for m in pg.evaluate(MEASURE)]
                fails += [f"{w}px {scheme}: JS error: {e}" for e in set(errors)]
                pg.close()
        browser.close()
    srv.shutdown()
    print("\n".join(fails) if fails else "All checks passed")
    print(f"\n{len(fails)} failures. Screenshots: {shots}")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
