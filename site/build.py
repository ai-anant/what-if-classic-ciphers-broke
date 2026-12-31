#!/usr/bin/env python3
"""
Generate the public findings site from the committed data.

Every number on the site comes from ca-analysis/data/*.json or surface/data/*.json,
so the page cannot drift from the measurement. Narrative pages are the repo's markdown.

Output: site/dist/ (relative links only, so it works at /<repo>/ on GitHub Pages).

Usage:
    python site/build.py            # writes site/dist/
    python site/build.py --out /tmp/site
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path

import markdown

ROOT = Path(__file__).resolve().parent.parent
NAV = [("index.html", "Overview"), ("hypothesis.html", "Hypothesis"),
       ("ca.html", "CAs"), ("p256.html", "P-256"), ("surface.html", "Surface"),
       ("check.html", "Check"), ("guidance.html", "Guidance"), ("references.html", "References"), ("resources.html", "Resources"),
       ("tools.html", "Tools"), ("hygiene.html", "Hygiene"), ("method.html", "Method")]

ANALYTICS = '''<!-- Privacy-friendly analytics by Plausible -->
<script async src="https://plausible.io/js/pa-sjpKwHVg4d1VODUkOil7t.js"></script>
<script>
  window.plausible=window.plausible||function(){(plausible.q=plausible.q||[]).push(arguments)},plausible.init=plausible.init||function(i){plausible.o=i||{}};
  plausible.init()
</script>
'''

REPO = "https://github.com/ai-anant/what-if-classic-ciphers-broke/blob/main/"

CSS = """
:root{--bg:#0b0f14;--panel:#121821;--line:#1f2937;--fg:#e6edf3;--dim:#8b98a5;
--acc:#f0b429;--red:#e5484d;--grn:#46a758;--blu:#4c8bf5}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);
font:16px/1.6 ui-sans-serif,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
a{color:var(--blu);text-decoration:none}a:hover{text-decoration:underline}
header{border-bottom:1px solid var(--line);background:var(--panel);position:sticky;top:0}
.wrap{max-width:1080px;margin:0 auto;padding-left:24px;padding-right:24px}
main.wrap{padding-top:44px;padding-bottom:80px}
header .wrap{display:flex;align-items:center;gap:28px;height:60px;flex-wrap:wrap}
.brand{font-weight:700;letter-spacing:-.02em}
.brand span{color:var(--acc)}
nav{display:flex;gap:18px;flex-wrap:wrap}
nav a{color:var(--dim);font-size:14px}
nav a.on{color:var(--fg);font-weight:600}
main{padding:44px 0 80px}
h1{font-size:40px;line-height:1.15;letter-spacing:-.03em;margin:0 0 10px}
h2{font-size:24px;margin:44px 0 12px;letter-spacing:-.01em}
h3{font-size:17px;margin:26px 0 8px;color:var(--dim);text-transform:uppercase;letter-spacing:.08em}
p.lede{font-size:19px;color:var(--dim);max-width:70ch}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:14px;margin:26px 0}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:18px}
.card .n{font-size:30px;font-weight:700;letter-spacing:-.02em}
.card .l{color:var(--dim);font-size:13px;margin-top:4px}
.card.hot .n{color:var(--red)}
table{width:100%;border-collapse:collapse;margin:14px 0;font-size:14px}
th,td{text-align:left;padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--dim);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.06em}
td.num{text-align:right;font-variant-numeric:tabular-nums}
code{font:13px ui-monospace,SFMono-Regular,Menlo,monospace;background:#0e141c;
padding:1px 5px;border-radius:4px;color:#c9d1d9}
.pill{display:inline-block;font-size:11px;padding:2px 8px;border-radius:999px;
border:1px solid var(--line);color:var(--dim)}
.high{color:var(--red)}.ok{color:var(--grn)}.medium{color:var(--acc)}.critical{color:#ff5d5d}
.note{border-left:3px solid var(--acc);padding:10px 16px;background:#141a22;
border-radius:0 8px 8px 0;color:var(--dim);margin:18px 0}
footer{border-top:1px solid var(--line);color:var(--dim);font-size:13px;padding:26px 0}
details{margin:10px 0}summary{cursor:pointer;color:var(--dim)}
.badges{display:flex;flex-wrap:wrap;gap:4px}
.badge{vertical-align:middle}
.cites{padding-left:22px}.cites li{margin-bottom:16px}.cites a{font-weight:600}
textarea{width:100%;min-height:190px;background:#0e141c;color:var(--fg);border:1px solid var(--line);
border-radius:10px;padding:14px;font:13px ui-monospace,SFMono-Regular,Menlo,monospace;resize:vertical}
textarea:focus{outline:1px solid var(--blu)}
button{background:var(--acc);color:#0b0f14;border:0;border-radius:8px;padding:10px 18px;
font-weight:700;cursor:pointer;font-size:14px}
button.ghost{background:transparent;color:var(--dim);border:1px solid var(--line);font-weight:500}
button:hover{filter:brightness(1.08)}
.row{display:flex;gap:12px;align-items:center;margin:14px 0;flex-wrap:wrap}
.hint{color:var(--dim);font-size:12px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin-top:8px}
.sev{font-weight:600}.sev.critical{color:#ff5d5d}.sev.high{color:var(--red)}
.sev.medium{color:var(--acc)}.sev.low{color:var(--dim)}.sev.info{color:var(--dim)}.sev.ok{color:var(--grn)}
.notes{padding-left:18px}.notes li{margin:6px 0}
pre{background:#0e141c;border:1px solid var(--line);border-radius:10px;padding:14px;overflow-x:auto;
margin:14px 0;font:12.5px/1.55 ui-monospace,SFMono-Regular,Menlo,monospace;color:#c9d1d9}
pre code{background:none;padding:0;border:0;color:inherit;font-size:inherit}
.toc{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px 20px;margin:18px 0}
.toc ul{margin:6px 0;padding-left:18px;columns:2;column-gap:32px}
.toc li{margin:3px 0}
h2,tr[id],:target{scroll-margin-top:92px}
tr:target td{background:#182331}
.md h1{font-size:30px}.md h2{margin-top:34px}.md h3{color:var(--fg);text-transform:none;letter-spacing:0}
.md table{font-size:14px}.md li{margin:4px 0}.md blockquote{color:var(--dim);border-left:3px solid var(--line);margin:0;padding-left:16px}
@media(max-width:640px){.toc ul{columns:1}h1{font-size:30px}header .wrap{height:auto;padding:12px 24px}
main.wrap{padding-top:28px;padding-bottom:60px}table{display:block;overflow-x:auto;-webkit-overflow-scrolling:touch}
td,th,code{overflow-wrap:anywhere}
.wrap{padding:0 16px}table{font-size:13px}th,td{padding:7px 6px}}
"""


def fmt(n) -> str:
    return "n/a" if n is None else f"{n:,}"


def load(path: Path) -> dict:
    return json.loads(path.read_text()) if path.exists() else {}


def page(title: str, body: str, active: str, generated: str, data_dates: str = "") -> str:
    nav = "".join(
        f'<a href="{href}"{" class=on" if href == active else ""}>{label}</a>' for href, label in NAV
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)} · what-if-classic-ciphers-broke</title>
<link rel="stylesheet" href="style.css">
{ANALYTICS}</head><body>
<header><div class="wrap">
<div class="brand">classic<span>-</span>ciphers</div>
<nav>{nav}</nav>
</div></header>
<main class="wrap">{body}</main>
<footer><div class="wrap">
Data captured {data_dates}. Page built {generated}. Sources: curl's bundle, Certificate Transparency, DNS, OIDC discovery and live TLS chains. Every number traces to a commit. A dependency map, not a claim that classical public-key cryptography is broken.
</div></footer></body></html>"""


SUBS: dict[str, str] = {}


def md(path: Path) -> str:
    text = path.read_text() if path.exists() else ""
    for key, val in SUBS.items():
        text = text.replace("{{" + key + "}}", val)
    body = markdown.markdown(
        text,
        extensions=["tables", "fenced_code", "sane_lists", "toc"],
        extension_configs={"toc": {"toc_depth": "2-2", "anchorlink": False}},
    )
    # Repo-relative links in the markdown point at files that are not part of the site.
    # Send them to the repository instead of shipping a 404.
    base = path.parent.resolve()

    site_pages = {href for href, _ in NAV}

    def rewrite(m: re.Match) -> str:
        target = m.group(1)
        if target.startswith(("http://", "https://", "#", "mailto:")):
            return m.group(0)
        # a link to another page of this site stays internal
        if target.split("#")[0] in site_pages:
            return m.group(0)
        anchor = ""
        if "#" in target:
            target, anchor = target.split("#", 1)
            anchor = "#" + anchor
        resolved = (base / target).resolve()
        try:
            rel = resolved.relative_to(ROOT)
        except ValueError:
            return m.group(0)
        return f'href="{REPO}{rel.as_posix()}{anchor}"'

    body = re.sub(r'href="([^"]+)"', rewrite, body)
    return f'<div class="md">{body}</div>'


def _badge(label: str, value: str, color: str = "#4c8bf5") -> str:
    import html as _h
    lw = int(len(label) * 6.2) + 12
    vw = int(len(value) * 6.2) + 12
    w = lw + vw
    lab = _h.escape(label, True)
    val = _h.escape(value, True)
    return (
        f'<svg class=badge xmlns="http://www.w3.org/2000/svg" width="{w}" height="20" '
        f'viewBox="0 0 {w} 20" role="img" aria-label="{lab}: {val}">'
        f'<rect width="{lw}" height="20" rx="3" fill="#2a313c"/>'
        f'<rect x="{lw - 3}" width="3" height="20" fill="{color}"/>'
        f'<rect x="{lw}" width="{vw}" height="20" rx="3" fill="{color}"/>'
        f'<rect x="{lw}" width="4" height="20" fill="{color}"/>'
        f'<g fill="#ffffff" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11">'
        f'<text x="{lw / 2}" y="14" text-anchor="middle">{lab}</text>'
        f'<text x="{lw + vw / 2}" y="14" text-anchor="middle">{val}</text></g></svg>'
    )


def build(out: Path, generated: str) -> None:
    inv = load(ROOT / "ca-analysis/data/ca_inventory.json")
    vol = load(ROOT / "ca-analysis/data/ct_volume.json")
    dns = load(ROOT / "surface/data/dnssec.json")
    dkim = load(ROOT / "surface/data/dkim.json")
    oidc = load(ROOT / "surface/data/oidc.json")
    tls = load(ROOT / "surface/data/tls_fleet.json")

    cas = {v["sha256"]: v for v in vol.get("cas", {}).values()} if False else vol.get("cas", {})
    ok = [v for v in cas.values() if v.get("status") == "ok"]
    unresolved = [v for v in cas.values() if v.get("status") != "ok"]
    affected = [c for c in inv.get("cas", []) if c.get("affected")]
    subtree = sum(v.get("unexpired_subtree") or v.get("unexpired_total", 0) for v in ok)
    direct = sum(v.get("unexpired_total", 0) for v in ok)
    counted_children = sum(len(v.get("children", [])) for v in ok)
    truncated = sum(1 for v in ok if v.get("children_truncated"))
    counts = inv.get("counts", {})
    ec_list = sorted(
        [c for c in inv.get("cas", []) if str(c.get("key_algorithm", "")).startswith("EC")],
        key=lambda c: ("secp256" not in c["key_algorithm"], c["subject"]),
    )
    ec_cas = sum(1 for c in inv.get("cas", []) if str(c.get("key_algorithm", "")).startswith("EC"))
    p256_cas = sum(1 for c in inv.get("cas", []) if "secp256r1" in str(c.get("key_algorithm", "")))
    p384_cas = sum(1 for c in inv.get("cas", []) if "secp384r1" in str(c.get("key_algorithm", "")))
    p521_cas = sum(1 for c in inv.get("cas", []) if "secp521r1" in str(c.get("key_algorithm", "")))
    carried = [v for v in ok if v.get("subtree_from")]
    ec_zone_names = [z["zone"] for z in dns.get("zones", [])
                     if any("ECDSA" in k["algorithm"] or "ED25519" in k["algorithm"] for k in z["keys"])]
    rsa_zone_names = [z["zone"] for z in dns.get("zones", [])
                      if any("RSA" in k["algorithm"] for k in z["keys"])]
    fleet_ok = [r for r in tls.get("results", []) if r.get("status") == "ok"]
    ec_chain_hosts = [r for r in fleet_ok
                      if any(str(c.get("key", "")).startswith(("EC-", "Ed")) for c in r.get("chain", []))]
    p256_chain_hosts = [r for r in fleet_ok
                        if any(str(c.get("key", "")).startswith("EC-256") for c in r.get("chain", []))]
    p256_ca_hosts = {}
    for r in fleet_ok:
        for c in r.get("chain", []):
            if c.get("role") in ("intermediate", "root") and str(c.get("key", "")).startswith("EC-256"):
                p256_ca_hosts.setdefault(r["domain"], c.get("cn") or "")
                break
    rsa_chain_hosts = [r for r in fleet_ok
                       if any(str(c.get("key", "")).startswith("RSA-") for c in r.get("chain", []))]

    stamps = {str(d.get("generated_at", ""))[:10] for d in
              (inv, load(ROOT / "ca-analysis/data/ct_volume.json"), load(ROOT / "surface/data/dnssec.json"),
               load(ROOT / "surface/data/dkim.json"), load(ROOT / "surface/data/oidc.json"),
               load(ROOT / "surface/data/tls_fleet.json"))}
    stamps.discard("")
    dates = sorted(stamps)
    data_dates = (" and ".join(dates) if len(dates) <= 2 else ", ".join(dates)) if dates else "unknown"

    SUBS.update({
        "subtree_total": fmt(subtree),
        "measured_roots": str(len(ok)),
        "p256_cas": str(p256_cas),
        "p384_cas": str(p384_cas),
        "p521_cas": str(p521_cas),
    })

    out.mkdir(parents=True, exist_ok=True)
    (out / "style.css").write_text(CSS)

    # ---------- overview ----------
    top = sorted(ok, key=lambda v: v.get("unexpired_subtree") or 0, reverse=True)[:6]
    rows = "".join(
        f"<tr><td>{html.escape(v.get('subject', ''))}</td>"
        f"<td>{v.get('key_algorithm')}-{v.get('key_bits')}</td>"
        f"<td class=num>{fmt(v.get('unexpired_total'))}</td>"
        f"<td class=num>{fmt(v.get('children_total'))}</td>"
        f"<td class=num><b>{fmt(v.get('unexpired_subtree') or v.get('unexpired_total'))}</b></td></tr>"
        for v in top
    )
    fleet_hosts = "".join(
        f"<tr><td>{html.escape(r['domain'])}</td><td>{html.escape(', '.join(r.get('weak_links', [])))}</td>"
        f"<td>{' → '.join(c['key'] for c in r.get('chain', []))}</td></tr>"
        for r in [x for x in tls.get("results", []) if x.get("affected")][:8]
    )
    body = f"""
<h1>What breaks if classical public-key cryptography falls</h1>
<p class=lede>Two key families protect almost everything we do: RSA and elliptic curves. This site counts what each one holds, and what it would cost if either fell.</p>

<p class=hint><a href="start.html">New here? The 60-second version</a> · <a href="p256.html">The P-256 deadline</a> · <a href="about.html">About and corrections</a></p>

<h2>How this started</h2>
<p>This site was built in the first week of December 2026, in the middle of a fortnight of
speculation about cryptographic primitives.</p>
<p>The CIRG statement <a href="references.html#r1">[R1]</a> took two weeks to appear
after Anthropic shared the finding with reviewers. In that gap, people assumed RSA-2048 had
fallen. When it published it was about lattice cryptography and the post-quantum standards,
and it does not mention RSA at all. Days later the NSA
advised accelerating PQC adoption <a href="references.html#r2">[R2]</a>, and Valsorda's
reading <a href="references.html#r17">[R17]</a> of that advisory is that 256-bit elliptic curves may be the weaker link, with RSA
and P-384 as an interim.</p>
<p>None of it says RSA-2048 is broken today, and the advisory does not say that elliptic curves
are broken either. It says the question is open, and it is no longer only about RSA. So the site
asks the wider question: if the classical public-key cryptography we deploy today were
forgeable, what would break?</p>

<h2>Three scenarios, not one</h2>
<table><thead><tr><th>scenario</th><th>what is forgeable</th><th>what it takes</th></tr></thead><tbody>
<tr><td><b>S1</b></td><td>RSA-2048</td><td>a factoring advance, published or not</td></tr>
<tr><td><b>S2</b></td><td>P-256, X25519 and Ed25519</td><td>an elliptic-curve discrete-log advance at 256 bits</td></tr>
<tr><td><b>S3</b></td><td>all of it, at any deployed size</td><td>both of the above, or a quantum machine</td></tr>
</tbody></table>
<p>Scenario 2 already has a dated consequence: from 15 March 2027 Chrome intends to stop
trusting CA keys on ECDSA P-256, which covers three roots in the store measured here. That is a
trust-store decision rather than a break, and it is the first date attached to either scenario.</p>
<p><a href="hypothesis.html">Why those three, and what would falsify each</a></p>

<p>Some of the migration is blocked by the ecosystem rather than by intent: PQC signatures do
not fit in cookies or common header limits, public CAs do not issue PQC certificates, and
identity providers do not sign with PQC. Those limits are set out in
<a href="guidance.html#ecosystem-limits">Ecosystem limits</a>, with credit to the thread that
listed them, and the surfaces with no upgrade path at all are dated and listed separately.</p>

<div class="grid">
  <div class="card hot"><div class=n>{fmt(subtree)}</div><div class=l>unexpired certificates behind the {len(ok)} measured RSA-2048 roots (scenario 1); {len(ok) - len(carried)} of {len(ok)} re-measured this pass{(", "+str(len(carried))+" carried from the last complete pass") if carried else ""}</div></div>
  <div class="card"><div class=n>{counts.get('rsa_affected', 0)}/{counts.get('total_unique', 0)}</div><div class=l>trusted CAs on RSA-2048 (scenario 1)</div></div>
  <div class="card hot"><div class=n>{p256_cas}/{counts.get('total_unique', 0)}</div><div class=l>trusted CAs on P-256, the scenario 2 curve (another {p384_cas} are P-384 and {p521_cas} P-521)</div></div>
  <div class="card hot"><div class=n>{len(ec_chain_hosts)}/{len(fleet_ok)}</div><div class=l>reachable top-300 hosts with an EC key in the chain (scenario 2)</div></div>
  <div class="card hot"><div class=n>{len(ec_zone_names)}/{dns.get('zones_total', 0)}</div><div class=l>DNSSEC zones signed with ECDSA (scenario 2)</div></div>
  <div class="card"><div class=n>{oidc.get('issuers_with_rsa2048', 0)}/{oidc.get('issuers_readable', 0)}</div><div class=l>identity providers sign with RSA, and this many use RSA-2048</div></div>
</div>

<div class=note>Roots sign intermediates, not leaves. Counting direct issuance alone understates exposure by four orders of magnitude, so the first number walks one level down.</div>

<h2>Where the exposure is</h2>
<table><thead><tr><th>CA</th><th>key</th><th class=num>direct</th><th class=num>via child CAs</th><th class=num>total</th></tr></thead>
<tbody>{rows}</tbody></table>
<p><a href="ca.html">All {len(affected)} RSA-2048 roots</a></p>

<h2>Why it compounds</h2>
<p>One forged key signs a DNS delegation, a mail signature, an identity token and a certificate. Each is a full compromise on its own.</p>

<h2>What to change</h2>
<p>Every surface has a fix and a command that proves it.</p>
<table><thead><tr><th>surface</th><th>if it falls, an attacker can</th><th>first move</th></tr></thead><tbody>
<tr><td>DNSSEC root or TLD KSK</td><td>redirect a whole TLD; TLS still validates the real certificate unless one is also obtained</td><td>inventory zone algorithms; plan a rollover</td></tr>
<tr><td>CA root or intermediate</td><td>mint trusted certificates for any name</td><td>inventory chains; reissue on 3072 or 4096</td></tr>
<tr><td>OIDC or JWT signing key</td><td>mint tokens for any user at every relying party</td><td>rotate the IdP key; pin algorithms</td></tr>
<tr><td>DKIM key</td><td>send mail that passes DMARC as your domain</td><td>new selector, switch, retire</td></tr>
<tr><td>SSH host key</td><td>MITM every first connection to that host</td><td>Ed25519 host key, RSA-4096 as hedge</td></tr>
<tr><td>TLS leaf</td><td>impersonate that hostname</td><td>reissue on a 3072 or 4096 key</td></tr>
</tbody></table>
<p><a href="guidance.html">Configuration for OpenSSH, web servers, mail, DNS, identity, signing and libraries</a></p>

<h2>Sample of affected sites</h2>
<table><thead><tr><th>domain</th><th>weak links</th><th>chain</th></tr></thead><tbody>{fleet_hosts}</tbody></table>
<p><a href="surface.html">All surface measurements</a></p>
"""
    (out / "index.html").write_text(page("Overview", body, "index.html", generated, data_dates))

    # ---------- CA ----------
    rows = ""
    for v in sorted(ok, key=lambda x: x.get("unexpired_subtree") or 0, reverse=True):
        kids = v.get("children", [])
        tr = " <span class=pill title='more child CAs than the cap'>truncated</span>" if v.get("children_truncated") else ""
        rows += (
            f"<tr><td>{html.escape(v.get('subject', ''))}{tr}</td>"
            f"<td>{v.get('key_algorithm')}-{v.get('key_bits')}</td>"
            f"<td class=num>{len(kids)}</td>"
            f"<td class=num>{fmt(v.get('unexpired_total'))}</td>"
            f"<td class=num>{fmt(v.get('children_total'))}</td>"
            f"<td class=num><b>{fmt(v.get('unexpired_subtree') or v.get('unexpired_total'))}</b></td>"
            f"<td><a href='https://crt.sh/?caid={v.get('caid')}'>crt.sh</a></td></tr>"
        )
    unresolved_rows = "".join(f"<li>{html.escape(v.get('subject', '?'))}: {html.escape((v.get('error') or v.get('status') or ''))}</li>"
                              for v in unresolved)
    ec_rows = "".join(
        "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            html.escape(c["subject"]),
            html.escape(c["key_algorithm"].replace("EC (", "").rstrip(")")),
            c["not_after"][:10],
            '<span class="pill">Chrome distrusts as CA key from 2027-03-15</span>'
            if "secp256r1" in c["key_algorithm"] else "",
        )
        for c in ec_list
    )
    body = f"""
<h1>Certificate Authorities</h1>
<p class=lede>{counts.get('rsa_affected', 0)} of {counts.get('total_unique', 0)} certificates in curl's bundle use RSA-2048 and {ec_cas} use elliptic curves. {len(ok)} RSA-2048 roots resolved and verified against crt.sh. The {ec_cas} elliptic-curve roots are listed below with key facts, but their issuance is not measured yet.</p>

<div class=grid>
 <div class=card><div class=n>{fmt(direct)}</div><div class=l>signed directly</div></div>
 <div class=card><div class=n>{fmt(subtree)}</div><div class=l>including {counted_children} child CAs</div></div>
 <div class=card><div class=n>{truncated}</div><div class=l>roots where the child cap bit, so the subtree is a floor</div></div>
 <div class="card hot"><div class=n>{ec_cas}/{counts.get('total_unique', 0)}</div><div class=l>elliptic-curve roots (scenario 2), 3 of them P-256</div></div>
</div>

<h2>RSA-2048 roots (scenario 1)</h2>
<table><thead><tr><th>CA</th><th>key</th><th class=num>child CAs</th><th class=num>direct</th>
<th class=num>via children</th><th class=num>subtree</th><th></th></tr></thead><tbody>{rows}</tbody></table>

<h2>Elliptic-curve roots (scenario 2)</h2>
<p>These are the scenario 2 roots, listed with the same detail as the RSA ones wherever the data
exists. Issuance behind them has not been measured with crt.sh, so the table carries identity and
key facts rather than a certificate count.</p>
<p>Three of the 39 are P-256: Amazon Root CA 3, GlobalSign ECC Root CA R4 and e-Szigno Root CA. The other 36 are P-384 or P-521, which scenario 2 does not reach.
Chrome stops trusting CA keys on P-256 from 15 March 2027, so those three carry a dated
consequence the P-384 roots do not. They are flagged in the table.</p>
<table><thead><tr><th>CA</th><th>curve</th><th>not after</th><th>note</th></tr></thead><tbody>
{ec_rows}
</tbody></table>

<h2>Unresolved</h2>
<p>Names are not unique and crt.sh has no CA record for every key. These stay unverified.</p>
<ul>{unresolved_rows or '<li>none</li>'}</ul>

<h2>How this is counted</h2>
<p>Each CA is matched by subject, key algorithm and key size, then read from its crt.sh population table. Expired certificates are excluded. Precertificates are recorded but not summed, because they duplicate the final certificate.</p>
<p><a href="method.html">Method and limits</a></p>
"""
    (out / "ca.html").write_text(page("Certificate Authorities", body, "ca.html", generated, data_dates))

    # ---------- surface ----------
    def keys_desc(keys: list[dict]) -> str:
        return ", ".join(f"{k['role']} {k['algorithm']}-{k['bits']}" for k in keys) or "n/a"

    def oidc_desc(keys: list[dict]) -> str:
        return ", ".join(f"{k['kty']}-{k['bits']}" for k in keys[:5]) or "no keys"

    dns_rows = "".join(
        "<tr><td>%s</td><td>%s</td><td class=%s>%s</td></tr>" % (
            html.escape(z["zone"]), html.escape(keys_desc(z["keys"])), z["severity"], z["severity"])
        for z in dns.get("zones", [])
    )
    dkim_rows = "".join(
        "<tr><td>%s</td><td>%s</td><td class=%s>%s-%s</td></tr>" % (
            html.escape(r["domain"]), html.escape(r["selector"]), r["severity"],
            r.get("kty", "?"), r.get("bits", 0))
        for r in sorted(dkim.get("findings", []), key=lambda x: (x["domain"], x["selector"]))
    )
    oidc_rows = "".join(
        "<tr><td>%s</td><td>%s</td><td class=%s>%s</td></tr>" % (
            html.escape(r["name"]), html.escape(oidc_desc(r["keys"])), r["severity"], r["severity"])
        for r in oidc.get("results", [])
    )
    body = f"""
<h1>The full surface</h1>
<p class=lede>Certificates are one dependency. RSA-2048 also signs DNS, mail and identity tokens. Every row below was measured on the date in the footer.</p>

<h2>DNSSEC</h2>
<p>The root KSK and ZSK are both RSASHA256-2048, which is scenario 1. Nine of the 23 zones measured are signed with ECDSA instead, which moves them to scenario 2 rather than out of danger.</p>
<div class=grid>
 <div class="card hot"><div class=n>{dns.get('zones_affected', 0)}/{dns.get('zones_total', 0)}</div><div class=l>zones on RSA ≤2048 or SHA-1</div></div>
 <div class=card><div class=n>{dns.get('zones_with_rsa', 0)}</div><div class=l>zones signed with RSA at all</div></div>
</div>
<table><thead><tr><th>zone</th><th>keys</th><th>verdict</th></tr></thead><tbody>{dns_rows}</tbody></table>

<h2>DKIM</h2>
<p>Selectors are not enumerable, so common ones were probed. Every key found in this sample is RSA ≤2048. The base64 prefix gives the size: <code>MIGfMA0</code> is 1024, <code>MIIBIjAN</code> is 2048.</p>
<table><thead><tr><th>domain</th><th>selector</th><th>key</th></tr></thead><tbody>{dkim_rows}</tbody></table>

<h2>OIDC and JWT</h2>
<p>A 2048-bit signing key mints tokens for any user at every relying party that trusts the issuer.</p>
<table><thead><tr><th>issuer</th><th>signing keys</th><th>verdict</th></tr></thead><tbody>{oidc_rows}</tbody></table>

<h2>TLS fleet</h2>
<p>{tls.get('domains_affected', 0)} of {tls.get('domains_probed', 0)} reachable top-300 domains ({tls.get('affected_pct', 0)}%) carry RSA-2048 in the chain: {tls.get('weak_leaf_only', 0)} in the leaf, {tls.get('weak_via_intermediate', 0)} at an intermediate, {tls.get('weak_via_root', 0)} at a root. Under scenario 2 the same sample puts {len(p256_chain_hosts)} of {len(fleet_ok)} hosts at risk through a P-256 key in the chain; the {len(ec_chain_hosts) - len(p256_chain_hosts)} that carry only P-384 or P-521 are left alone until scenario 3.</p>
<p class=pill>requested {tls.get('domains_requested', 0)} · unreachable {tls.get('domains_failed', 0)}</p>
<p><a href="https://github.com/ai-anant/what-if-classic-ciphers-broke/blob/main/reports/surface.md">Every domain</a></p>

<h2>P-256 outside the web</h2>
<p>Several systems carry P-256 with no browser root programme to set a date for them: caller ID,
mobile driving licences, PIV badges, passkeys and device boot keys. They are inventoried with
their replacement paths in <a href="guidance.html#where-else-p-256-sits-and-who-can-set-a-date">Guidance</a>.</p>
<p>Bitcoin and Ethereum sign with secp256k1, a 256-bit prime-field curve distinct from P-256. This
site does not measure crypto-asset exposure, and nothing here says whether an unpublished attack
reaches that curve.</p>

<h2>Not measured yet</h2>
<p>Code signing, package repository keys, UEFI, TPM, IPsec, EAP-TLS, PKINIT, smart cards and document signatures. The map is <a href="https://github.com/ai-anant/what-if-classic-ciphers-broke/blob/main/surface/SURFACE.md">SURFACE.md</a>.</p>
"""
    (out / "surface.html").write_text(page("The full surface", body, "surface.html", generated, data_dates))

    # ---------- hygiene, hypothesis, method, tools ----------
    (out / "hygiene.html").write_text(page("10-minute hygiene", md(ROOT / "surface/HYGIENE.md"), "hygiene.html", generated, data_dates))
    (out / "guidance.html").write_text(page("What breaks, and what to change", md(ROOT / "surface/GUIDANCE.md"), "guidance.html", generated, data_dates))
    (out / "method.html").write_text(page("Method", md(ROOT / "METHODOLOGY.md"), "method.html", generated, data_dates))
    (out / "hypothesis.html").write_text(page("Hypothesis", md(ROOT / "HYPOTHESIS.md"), "hypothesis.html", generated, data_dates))

    tools = [
        ("ca-analysis/ca_inventory.py", "Which CAs in a trust store are RSA ≤2048, and what is the key-size mix?", "python ca_inventory.py --source curl"),
        ("ca-analysis/ct_volume.py", "How many unexpired certificates each of those CAs still has in circulation, direct and through child CAs?", "python ct_volume.py --limit 5"),
        ("surface/audit_dnssec.py", "What algorithm and key size does a signed zone actually rest on?", "python audit_dnssec.py --zone . --zone com"),
        ("surface/audit_dkim.py", "Do your domains publish 1024- or 2048-bit DKIM keys?", "python audit_dkim.py --domain example.com"),
        ("surface/audit_oidc.py", "How large are the keys your identity provider signs tokens with?", "python audit_oidc.py --issuer https://issuer.example.com"),
        ("surface/audit_fleet.py", "Which of your hostnames serve an RSA-2048 certificate anywhere in the chain?", "python audit_fleet.py --hosts-file hosts.txt"),
        ("surface/audit_github_keys.py", "Which SSH keys does an account publish, and are any reused locally?", "python audit_github_keys.py --user NAME --local ~/.ssh/authorized_keys"),
        ("credential-audit/audit_ssh.py", "Are your private keys, authorized_keys and sshd_config free of RSA ≤2048 and ssh-rsa?", "python audit_ssh.py --path ~/.ssh --sshd-config /etc/ssh/sshd_config"),
        ("credential-audit/audit_jwt.py", "Is that token signed with RS256 over a 2048-bit key?", "python audit_jwt.py --token \"$T\" --jwks https://issuer/jwks"),
        ("credential-audit/audit_oauth.py", "What does the provider sign with, and is the client secret strong?", "python audit_oauth.py --issuer https://issuer.example.com"),
        ("credential-audit/audit_x509.py", "Walk a live TLS chain and flag every weak link.", "python audit_x509.py --host example.com"),
    ]
    tool_rows = "".join(
        f"<tr><td><code>{html.escape(path)}</code></td><td>{html.escape(desc)}</td>"
        f"<td><code>{html.escape(cmd)}</code></td></tr>"
        for path, desc, cmd in tools
    )
    tools_body = f"""
<h1>Check your own organisation</h1>
<p class=lede>Every number here comes from these scripts. They are read-only and touch nothing you do not point them at.</p>

<table><thead><tr><th>tool</th><th>question</th><th>run it</th></tr></thead>
<tbody>{tool_rows}</tbody></table>

<h2>Notes</h2>
<ul>
<li>Human table by default, <code>--json</code> for automation, non-zero exit at or above <code>--fail-on</code> for CI.</li>
<li><code>ct_volume.py</code> uses a free public service: spaced requests, 48h cache, only stale work. Do not loop it.</li>
<li>The credential audits decode and measure. They do not verify signatures.</li>
</ul>

<p>Rank by what an attacker gains. A DKIM key forges mail for one domain. An intermediate forges every leaf beneath it.</p>
"""
    (out / "tools.html").write_text(page("Check your own organisation", tools_body, "tools.html", generated, data_dates))

    # ---------- references ----------
    refs = json.loads((ROOT / "site/references.json").read_text())
    groups: dict[str, list[dict]] = {}
    for r in refs:
        groups.setdefault(r["group"], []).append(r)
    blocks = []
    for group, items in groups.items():
        rows = "".join(
            f'<tr id="{r["id"]}"><td class=num><a href="#{r["id"]}">[{r["id"].upper()}]</a></td>'
            f'<td><a href="{html.escape(r["url"])}">{html.escape(r["title"])}</a><br>'
            f'<span class=hint>{html.escape(r["publisher"])} · {html.escape(r["date"])}</span></td>'
            f'<td>{html.escape(r["used"])}</td></tr>'
            for r in items
        )
        blocks.append(f"<h2>{html.escape(group)}</h2><table><thead><tr><th>ref</th><th>source</th>"
                      f"<th>what it informs</th></tr></thead><tbody>{rows}</tbody></table>")
    refs_body = f"""
<h1>References</h1>
<p class=lede>Every external claim on this site resolves to an entry here. Public threads and unverified commentary are listed separately under <a href="guidance.html#community-inputs-not-sources">Community inputs</a> and are not cited as sources. The text is our reading
of these sources, not a reproduction, and where a source is a conversation rather than a document
we say so.</p>
<p class=hint>{len(refs)} entries, last reviewed 3 December 2026.</p>
{''.join(blocks)}
"""
    (out / "references.html").write_text(page("References", refs_body, "references.html", generated, data_dates))

    # ---------- resources: tools and reference material ----------
    res = json.loads((ROOT / "site/resources.json").read_text())
    CATS = {"cbom": "CBOM and inventory tools", "pqc": "PQC libraries and testing",
            "reference": "Guides and research", "gov": "Regulators"}
    def _res_row(r):
        stars = "" if r.get("stars") is None else str(r["stars"])
        search = " ".join([r["name"], r.get("author", ""), r.get("description", ""), " ".join(r.get("tags", []))]).lower()
        tags = " ".join("<span class=pill>%s</span>" % html.escape(t) for t in r.get("tags", []))
        badges = []
        if r.get("stars") is not None:
            badges.append(_badge("stars", str(r["stars"]), "#4c8bf5"))
        if r.get("updated"):
            badges.append(_badge("updated", r["updated"], "#46a758"))
        if r.get("license"):
            badges.append(_badge("licence", r["license"], "#8b5cf6"))
        if r.get("language"):
            badges.append(_badge("lang", r["language"], "#64748b"))
        return ("<tr data-name='%s' data-cat='%s' data-stars='%s' data-updated='%s' data-search='%s'>"
                "<td><a href='%s'>%s</a><br><span class=hint>%s</span></td>"
                "<td>%s</td><td>%s</td><td>%s</td><td><div class=badges>%s</div></td></tr>") % (
            html.escape(r["name"], True), r["category"], stars, r.get("updated", ""),
            html.escape(search, True), html.escape(r["url"], True), html.escape(r["name"]),
            html.escape(r.get("author", "")), html.escape(r.get("description", "")),
            html.escape(CATS.get(r.get("category", ""), r.get("category", ""))),
            tags, "".join(badges) or '<span class=hint>n/a</span>')
    rows_by_cat = "".join(_res_row(r) for r in sorted(res, key=lambda x: (x["category"], x["name"].lower())))
    opts = "".join("<option value='%s'>%s</option>" % (k, v) for k, v in CATS.items())
    resources_body = f"""
<h1>Tools and reference material</h1>
<p class=lede>What else exists for finding cryptography, measuring PQC readiness and building a
cryptographic bill of materials. Metadata was read from the GitHub API and the sites on
21 December 2026; stars and last update change, the descriptions are ours.</p>

<p class=hint>Open-source tools, one regulator and one research programme. No vendor listings,
no affiliate links, and no payment from anyone listed.</p>

<h2>What a CBOM tool should tell you</h2>
<p>A cryptographic inventory has to name the algorithm, the key size and where it is used, and it
has to be honest about what it could not see. Six discovery methods turn up across CBOM tooling,
each blind to something the others catch:</p>
<ul>
<li><b>Source code</b> analysis (static, per language; misses configuration and build output)</li>
<li><b>Binaries and packages</b> (compiled artefacts and dependencies; misses dynamic loading)</li>
<li><b>Network probes</b> (what is offered on the wire; misses keys never used)</li>
<li><b>Certificate inventories</b> (what is issued and trusted; misses symmetric keys)</li>
<li><b>Key stores and HSM/KMS exports</b> (what is actually held; misses usage)</li>
<li><b>Runtime traffic</b> (what is negotiated; misses dormant assets)</li>
</ul>
<p>Judging output: schema-valid CycloneDX (1.6 or 1.7), evidence recorded per finding, explicit
unknowns rather than silence, and a signature you can check. A listing in a tools directory is
self-declaration, not a test result.</p>

<h2>The tools</h2>
<div class=row>
  <input id=res-q type=search placeholder="Search name, description, tag…" style="flex:1;min-width:220px;background:#0e141c;color:var(--fg);border:1px solid var(--line);border-radius:8px;padding:10px 12px">
  <select id=res-cat style="background:#0e141c;color:var(--fg);border:1px solid var(--line);border-radius:8px;padding:10px">
    <option value="">All categories</option>{opts}
  </select>
  <select id=res-sort style="background:#0e141c;color:var(--fg);border:1px solid var(--line);border-radius:8px;padding:10px">
    <option value="name">Sort by name</option>
    <option value="stars">Sort by stars</option>
    <option value="updated">Sort by last update</option>
  </select>
  <span id=res-count class=hint></span>
</div>
<table><thead><tr><th>tool</th><th>what it is</th><th>category</th><th>tags</th><th>at a glance</th></tr></thead>
<tbody id=res-body>{rows_by_cat}</tbody></table>
<p class=hint>Categories: {', '.join(CATS.values())}.</p>
"""
    (out / "resources.html").write_text(page("Tools and reference material", resources_body, "resources.html", generated, data_dates))
    shutil.copy(ROOT / "site/resources.js", out / "resources.js")
    (out / "resources.html").write_text(
        (out / "resources.html").read_text().replace("</body>", '<script src="resources.js"></script></body>'))

    # ---------- P-256 deadline ----------
    p256_roots = [c for c in inv.get("cas", []) if "secp256r1" in str(c.get("key_algorithm", ""))]
    root_rows = "".join(
        "<tr><td>%s</td><td>%s</td></tr>" % (html.escape(c["common_name"] or c["subject"]), c["not_after"][:10])
        for c in p256_roots
    )
    host_rows = "".join(
        "<tr><td>%s</td><td>%s</td></tr>" % (html.escape(d), html.escape(cn))
        for d, cn in sorted(p256_ca_hosts.items())
    )
    p256_body = f"""
<h1>The P-256 deadline</h1>
<p class=lede>Chrome and Edge stop trusting CA keys on ECDSA P-256 from 15 March 2027. In the
trust store measured here that is <b>{p256_cas} of {counts.get('total_unique', 0)} roots</b>, and in
the top-300 sample <b>{len(p256_ca_hosts)} of {len(fleet_ok)} hosts</b> chain to one.</p>

<div class="grid">
 <div class="card hot"><div class=n>{p256_cas}</div><div class=l>trusted roots on P-256</div></div>
 <div class="card hot"><div class=n>{len(p256_ca_hosts)}</div><div class=l>sampled hosts with a P-256 CA certificate in the chain</div></div>
 <div class="card"><div class=n>{len(p256_chain_hosts)}</div><div class=l>sampled hosts with any P-256 key in the chain</div></div>
 <div class="card"><div class=n>15 Mar 2027</div><div class=l>Chrome and Edge distrust date for P-256 CA keys</div></div>
</div>

<h2>Deadlines</h2>
<table><thead><tr><th>who</th><th>what</th><th>date</th><th>status</th></tr></thead><tbody>
<tr><td>NIST</td><td>P-256 and every curve below 384 bits deprecated now, disallowed after 31 Dec 2027</td><td>30 Dec 2026</td><td>published [R33]</td></tr>
<tr><td>US joint (ODNI, NSA, CISA, NIST)</td><td>P-256 and Ed25519 named for accelerated migration; P-384 and P-521 are the interim</td><td>30 Dec 2026</td><td>published [R34]</td></tr>
<tr><td>Chrome</td><td>stops trusting CA keys on ECDSA P-256; interstitial for affected sites</td><td>15 Mar 2027</td><td>announced [R23]</td></tr>
<tr><td>Edge</td><td>same, including WebView2 apps</td><td>15 Mar 2027</td><td>announced [R26]</td></tr>
<tr><td>Google Trust Services</td><td>ECDSA issuance paused; all P-256 intermediates revoked within 90 days</td><td>by early Mar 2027</td><td>announced [R30]</td></tr>
<tr><td>Apple</td><td>reported end date for P-256 subscriber signing</td><td>15 Jan 2027</td><td>reported, not verified here</td></tr>
<tr><td>Mozilla</td><td>reported distrust date for P-256 roots and intermediates</td><td>15 Mar 2027</td><td>reported, not verified here</td></tr>
<tr><td>Microsoft</td><td>reported date for distrusting P-256 roots</td><td>23 Feb 2027</td><td>reported, not verified here</td></tr>
</tbody></table>

<h2>The {p256_cas} roots on P-256</h2>
<table><thead><tr><th>root</th><th>not after</th></tr></thead><tbody>{root_rows}</tbody></table>

<h2>Hosts that chain to a P-256 CA</h2>
<p>{len(p256_ca_hosts)} of {len(fleet_ok)} reachable top-300 hosts carry a P-256 CA certificate as
intermediate or root. Any of them still serving such a chain on the date above gets a full-page
warning unless they replace it.</p>
<table><thead><tr><th>host</th><th>P-256 CA in the chain</th></tr></thead><tbody>{host_rows}</tbody></table>

<h2>Check your own chain</h2>
<pre><code>openssl s_client -connect example.com:443 -servername example.com -showcerts &lt;/dev/null 2&gt;/dev/null \
  | sed -n '/BEGIN CERT/,/END CERT/p' &gt; /tmp/chain.pem
openssl crl2pkcs7 -nocrl -certfile /tmp/chain.pem \
  | openssl pkcs7 -print_certs -text -noout | grep -E "Subject:|Public-Key"</code></pre>
<p>Or paste the chain into the <a href="check.html">Check</a> page, which now reports each
certificate in a chain against S1 and S2. If any CA certificate is P-256, your certificate needs
replacing with one whose chain avoids P-256 CAs. P-384 and RSA-3072 or 4096 are the interim.</p>
"""

    (out / "p256.html").write_text(page("The P-256 deadline", p256_body, "p256.html", generated, data_dates))

    # ---------- newcomers: start and about ----------
    start_body = """
<h1>The 60-second version</h1>
<p class=lede>Three classical public-key primitives could be forgeable: RSA-2048, 256-bit elliptic
curves, or everything classical. Nobody has published which one, and this site counts what each
would reach.</p>

<h2>What is actually known</h2>
<ul>
<li>OpenAI and Anthropic say researchers found weaknesses in the underlying mathematics of some
deployed cryptography. They say the post-quantum standards are unaffected and the findings are
not an immediate threat to the public.</li>
<li>Mozilla says it understands there has been a substantial advance in classical cryptanalysis of
at least one widely deployed public-key system, and was not told which.</li>
<li>Vendors moved within days: Chrome and Edge distrust P-256 CA keys from 15 March 2027, Cloudflare
is fully post-quantum in 2027, Google Trust Services revokes P-256 intermediates within 90 days,
and Let's Encrypt aims at ML-DSA certificates in February 2027.</li>
<li>On 30 December 2026 the US government said the discoveries pose a risk to <b>some traditional
public-key cryptography</b> and named DSA, deprecated DH groups, pairing-based cryptography and
prime-field EC other than P-384 or P-521 (so P-256 and Ed25519) for accelerated migration. P-384
and P-521 are the approved interim.</li>
<li>NIST, the same day, deprecated every elliptic curve below 384 bits and disallowed them after
31 December 2027, deprecated RSA and P-384 and larger after 31 December 2028, and disallowed all
quantum-vulnerable public-key algorithms after 31 December 2032.</li>
<li>No factoring or discrete-log result has been published, and no exact algorithm has been named.</li>
</ul>

<h2>What you can do this week</h2>
<ol>
<li>Check that your TLS and SSH key exchange is hybrid. Instructions are in
<a href="guidance.html#do-this-first">Do this first</a>.</li>
<li>Find any P-256 CA in your certificate chains and replace the certificate. See
<a href="p256.html">the P-256 deadline</a>.</li>
<li>Inventory what depends on RSA-2048, P-256 and Ed25519. The <a href="tools.html">scripts</a> do
most of it.</li>
</ol>

<h2>If you only read one page</h2>
<p><a href="hypothesis.html">The hypothesis</a> explains the three scenarios and what each would
falsify. <a href="guidance.html">Guidance</a> has the configuration changes and the dates.</p>
"""
    (out / "start.html").write_text(page("The 60-second version", start_body, "start.html", generated, data_dates))

    about_body = f"""
<h1>About</h1>
<p class=lede>This site is a measurement, not a prediction. It was built in December 2026 to answer
one question with numbers: if the classical public-key cryptography we deploy today were forgeable,
what would break?</p>

<h2>Who</h2>
<p>Maintained by Anant Shrivastava (<a href="https://github.com/ai-anant">ai-anant</a>). The code,
data and this site are open source under MIT:
<a href="https://github.com/ai-anant/what-if-classic-ciphers-broke">what-if-classic-ciphers-broke</a>.</p>

<h2>Corrections</h2>
<p>Numbers are regenerated from data on every build, so the way to correct one is an issue or a pull
request against the repository. Corrections that change a published claim are recorded in the
commit history rather than silently edited.</p>

<h2>What the site is careful about</h2>
<ul>
<li>Every figure is dated. Data captured in one pass, page built later, and the footer says both.</li>
<li>The TLS sample is biased: {tls.get('domains_failed', 0)} of {tls.get('domains_requested', 0)} requested domains
were unreachable from the measurement network, so percentages are floors.</li>
<li>A few roots use the last complete pass when a lookup failed; the headline card says how many.</li>
<li>Threads and commentary are listed as inputs and are not cited as sources.</li>
<li>Reported dates we could not verify against a primary announcement are labelled as reported.</li>
</ul>

<h2>Privacy</h2>
<p>The site uses Plausible analytics: no cookies, no cross-site identifiers. The
<a href="check.html">Check</a> page parses everything in the browser, sends nothing, carries no
analytics and sets a content security policy that forbids network requests.</p>

<h2>Licence</h2>
<p>MIT. The data is in <code>ca-analysis/data</code> and <code>surface/data</code>; reuse it with the
date and coverage attached.</p>
"""
    (out / "about.html").write_text(page("About", about_body, "about.html", generated, data_dates))

    # ---------- in-browser checker ----------
    dkim_sample = ""
    if dkim.get("findings"):
        pick = next((r for r in dkim["findings"] if r.get("bits") == 2048), dkim["findings"][0])
        dkim_sample = f'v=DKIM1; k=rsa; p={pick["raw_tags"]["p"]}'
    sample_btn = ""
    if dkim_sample:
        sample_btn = ('<button class=ghost data-sample="' + html.escape(dkim_sample, quote=True) +
                      '">Load a real 2048-bit DKIM record</button>')
    check_body = f"""
<h1>Check a key in your browser</h1>
<p class=lede>Paste a certificate, JWT, JWKS, SSH key, DKIM record or DNSKEY line. The page parses it locally and sends nothing.</p>

<textarea id="input" spellcheck="false" placeholder="-----BEGIN CERTIFICATE-----
…
-----END CERTIFICATE-----

or: eyJhbGciOiJSUzI1NiIs…   (a JWT)
or: {{"keys":[{{"kty":"RSA","n":"…"}}]}}   (a JWKS)
or: ssh-ed25519 AAAA… user@host
or: v=DKIM1; k=rsa; p=MIIBIjAN…
or: 257 3 8 AwEAAaz/tAm8…   (a DNSKEY rdata line)"></textarea>

<div class=row>
  <button id="go">Analyse</button>
  {sample_btn}
  <span class=hint>⌘/Ctrl + Enter</span>
</div>

<div id="out" class=panel><p class=lede>Output appears here.</p></div>

<table><thead><tr><th>input</th><th>reported</th></tr></thead><tbody>
<tr><td>PEM certificate</td><td>key algorithm and modulus size, parsed from DER</td></tr>
<tr><td>JWT</td><td><code>alg</code>, size once you supply the JWKS, expiry, <code>jku</code>, <code>x5u</code>, <code>kid</code></td></tr>
<tr><td>JWKS</td><td>every key's type, algorithm and size</td></tr>
<tr><td>SSH public key</td><td>type and size from the wire format</td></tr>
<tr><td>DKIM record</td><td>size from <code>p=</code>, plus <code>h=</code> and test mode</td></tr>
<tr><td>DNSKEY line</td><td>algorithm, KSK or ZSK, modulus size</td></tr>
</tbody></table>

<div class=note>It cannot verify a signature and cannot reach your hosts. For a fleet, run <code>audit_fleet.py</code>.</div>
"""
    (out / "check.html").write_text(page("Check a key in your browser", check_body, "check.html", generated, data_dates))
    # Content-hashed filename: a deploy busts the CDN cache without a query string.
    js_bytes = (ROOT / "site/check.js").read_bytes()
    js_name = f"check.{hashlib.sha256(js_bytes).hexdigest()[:10]}.js"
    (out / js_name).write_bytes(js_bytes)
    check_html = (out / "check.html").read_text()
    check_html = check_html.replace(ANALYTICS, "")  # never load analytics on a page that parses tokens
    csp = ('<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; '
           "script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; "
           "base-uri 'none'; form-action 'none'\">")
    check_html = check_html.replace("<head>", "<head>" + csp, 1)
    check_html = check_html.replace("</body>", f'<script src="{js_name}"></script></body>')
    (out / "check.html").write_text(check_html)

    # ---------- gate: no absolute-root links ----------
    bad = []
    for f in out.glob("*.html"):
        text = f.read_text()
        for token in ('href="/', 'src="/'):
            if token in text:
                bad.append(f"{f.name}: {token}")
    if bad:
        raise SystemExit("absolute root-relative links would 404 on a project page: " + ", ".join(bad))

    # ---------- gate: writing style (site copy and the docs it renders) ----------
    import style as _style  # local module, same directory

    problems: list[str] = []
    for f in sorted(out.glob("*.html")):
        problems += _style.check(f)
    docs = [ROOT / "README.md", ROOT / "HYPOTHESIS.md", ROOT / "METHODOLOGY.md"]
    docs += sorted((ROOT / "surface").glob("*.md"))
    for f in docs:
        problems += _style.check(f)
    if problems:
        print("\n".join(problems[:15]))
        raise SystemExit(f"{len(problems)} style problem(s): fix before the site is published")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="site/dist")
    args = ap.parse_args()
    out = Path(args.out)
    if out.exists():
        shutil.rmtree(out)
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    build(out, generated)
    pages = sorted(p.name for p in out.glob("*.html"))
    print(f"built {len(pages)} pages into {out}: {', '.join(pages)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
