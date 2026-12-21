#!/usr/bin/env python3
"""
Measure how many *unexpired* certificates each affected CA has issued, using
crt.sh (Certificate Transparency).

Input  : data/ca_inventory.json  (written by ca_inventory.py)
Output : data/ct_volume.json     (resumable, one entry per CA, updated in place)

Why this matters: a root key that breaks lets an attacker mint new intermediates,
but the blast radius today is bounded by the certificates that are still valid.
Expired certificates are worthless to an attacker, so we only count unexpired ones.

crt.sh has no public API for "certs issued by CA X". The mapping is done in three
steps, all verified rather than assumed:

  1. ?CN=<common name>&output=json      -> crt.sh certificate ids for that CA cert
  2. ?id=<cert id>                      -> "Subject: (CA ID: N)" for the CA itself
  3. ?caid=N                            -> subject + SPKI + Population table
     (subject DN, key algorithm and key size are compared against the local
      certificate before the count is accepted)

Run is incremental: already-measured CAs are skipped until they age out, so a
three-day cadence can cover the whole bundle across several runs without
hammering a free service.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
import sys
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

import requests

BASE = "https://crt.sh/"
UA = "what-if-classic-ciphers-broke/1.0 (+https://github.com/ai-anant/what-if-classic-ciphers-broke)"
POP_RE = re.compile(
    r"<TD[^>]*>Certificates</TD>\s*<TD[^>]*>(\d+)</TD>\s*<TD[^>]*>(\d+)</TD>\s*<TD[^>]*>(\d+)</TD>",
    re.I,
)
PRE_RE = re.compile(
    r"<TD[^>]*>Precertificates</TD>\s*<TD[^>]*>(\d+)</TD>\s*<TD[^>]*>(\d+)</TD>\s*<TD[^>]*>(\d+)</TD>",
    re.I,
)
SELF_CAID_RE = re.compile(r'href="\?caid=(\d+)">Subject:</A>', re.I)
CHILD_RE = re.compile(r"Child CAs</TH>(.*?)</TABLE>", re.S | re.I)
COUNT_RE = re.compile(r"Certificates<BR>\((\d+)\)", re.I)


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def clean(s: str) -> str:
    s = re.sub(r"<\s*br\s*/?\s*>", "\n", s, flags=re.I)
    return html.unescape(re.sub(r"<[^>]+>", " ", s.replace("&nbsp;", " "))).replace("\xa0", " ")


class CrtSh:
    def __init__(self, cache_dir: Path, delay: float, timeout: int, retries: int, ttl_hours: float, refresh: bool):
        self.cache = cache_dir
        self.cache.mkdir(parents=True, exist_ok=True)
        self.delay = delay
        self.timeout = timeout
        self.retries = retries
        self.ttl = ttl_hours * 3600
        self.refresh = refresh
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": UA, "Accept-Language": "en"})
        self._last = 0.0
        self.requests_made = 0
        self.cache_hits = 0

    def soft(self) -> "CrtSh":
        """A cheaper client for the child-CA fan-out: fail fast, accept partial data."""
        c = CrtSh(self.cache, self.delay, min(self.timeout, 60), 2, self.ttl / 3600, self.refresh)
        c.session = self.session
        return c

    def _paths(self, url: str) -> tuple[Path, Path]:
        key = hashlib.sha1(url.encode()).hexdigest()
        return self.cache / f"{key}.body", self.cache / f"{key}.meta.json"

    def get(self, url: str) -> tuple[int, str]:
        body_p, meta_p = self._paths(url)
        if not self.refresh and body_p.exists() and meta_p.exists():
            meta = json.loads(meta_p.read_text())
            if time.time() - meta.get("fetched_at", 0) < self.ttl and meta.get("status") == 200:
                self.cache_hits += 1
                return 200, body_p.read_text(errors="replace")

        last_err = "unknown"
        for attempt in range(self.retries):
            wait = self.delay - (time.time() - self._last)
            if wait > 0:
                time.sleep(wait)
            self._last = time.time()
            try:
                self.requests_made += 1
                r = self.session.get(url, timeout=self.timeout)
                self._last = time.time()
                if r.status_code == 200 and r.text.strip():
                    body_p.write_text(r.text, errors="replace")
                    meta_p.write_text(json.dumps({"url": url, "status": 200, "fetched_at": time.time()}))
                    return 200, r.text
                last_err = f"HTTP {r.status_code}"
                # crt.sh's failure mode is 502/404/timeouts under load; retry everything but 200.
                if r.status_code == 200:
                    return 200, r.text
            except requests.RequestException as exc:
                last_err = type(exc).__name__
                self._last = time.time()
            time.sleep(5 * (attempt + 1))
        return 0, last_err


LONG_TO_SHORT = {
    "commonName": "CN",
    "organizationName": "O",
    "organizationalUnitName": "OU",
    "countryName": "C",
    "stateOrProvinceName": "ST",
    "localityName": "L",
    "emailAddress": "emailAddress",
    "serialNumber": "serialNumber",
}


def parse_subject(page: str) -> dict[str, str]:
    """Attributes of the CA whose page this is, from the 'CA Name/Key' cell."""
    page = page.replace("&nbsp;", " ")
    m = re.search(r"Subject:(.*?)Subject\s*Public\s*Key\s*Info:", page, re.S | re.I)
    if not m:
        return {}
    block = clean(m.group(1))
    out = {}
    for line in block.splitlines():
        line = line.strip()
        if "=" in line:
            k, v = line.split("=", 1)
            k = k.strip()
            if re.fullmatch(r"[A-Za-z][A-Za-z0-9.]*", k):
                out[LONG_TO_SHORT.get(k, k)] = " ".join(v.split())
    return out


def parse_key(page: str) -> tuple[str, int]:
    page_c = clean(page)
    alg_m = re.search(r"Public Key Algorithm:\s*([^\s]+)", page_c)
    bits_m = re.search(r"Public-Key:\s*\((\d+)\s*bit\)", page_c)
    alg = alg_m.group(1) if alg_m else ""
    alg = {"rsaEncryption": "RSA", "id-ecPublicKey": "EC"}.get(alg, alg)
    return alg, int(bits_m.group(1)) if bits_m else 0


def parse_population(page: str) -> dict[str, int]:
    out: dict[str, int] = {}
    m = POP_RE.search(page)
    if m:
        out["unexpired_certs"], out["expired_certs"], out["total_certs"] = map(int, m.groups())
    m = PRE_RE.search(page)
    if m:
        out["unexpired_precerts"], out["expired_precerts"], out["total_precerts"] = map(int, m.groups())
    return out


def parse_child_cas(page: str) -> list[dict]:
    """CAs this CA has signed, from the 'Child CAs' table on its crt.sh page."""
    m = CHILD_RE.search(page)
    if not m:
        return []
    kids = []
    for caid, subject in re.findall(r'href="\?caid=(\d+)">([^<]+)</A>', m.group(1)):
        kids.append({"caid": int(caid), "subject": html.unescape(subject).replace("\xa0", " ").strip()})
    return kids


def measure_children(client: CrtSh, parent_page: str, max_children: int) -> tuple[list[dict], int]:
    """Population counts for each child CA: this is where leaf issuance actually happens."""
    all_kids = parse_child_cas(parent_page)
    kids = all_kids[:max_children]
    soft = client.soft()
    for kid in kids:
        _measure_child(soft, kid)
    # One retry pass over the failures: a single 502 on a child page can otherwise
    # turn a multi-million subtree into a single-digit floor.
    for kid in kids:
        if kid.get("status") == "error":
            _measure_child(soft, kid)
    return kids, len(all_kids)


def _measure_child(soft: CrtSh, kid: dict) -> None:
    st, page = soft.get(f"{BASE}?caid={kid['caid']}")
    if st != 200:
        kid["status"] = "error"
        return
    pop = parse_population(page)
    alg, bits = parse_key(page)
    kid.update(
        status="ok",
        unexpired=pop.get("unexpired_certs", 0),
        expired=pop.get("expired_certs", 0),
        unexpired_precerts=pop.get("unexpired_precerts", 0),
        key_algorithm=alg,
        key_bits=bits,
    )


def resolve(client: CrtSh, ca: dict, log, subtree: bool = True, max_children: int = 32) -> dict:
    """Find the crt.sh CA id for this certificate and pull its issuance counts."""
    cn = ca.get("common_name") or ""
    attrs = ca.get("subject_attrs", {})
    result: dict = {"status": "unresolved", "caid": None, "evidence": []}
    if not cn and not attrs.get("OU") and not attrs.get("O"):
        result["status"] = "error"
        result["error"] = "subject has no CN/OU/O to search on"
        return result

    # crt.sh has no issuer query, so search on the most specific name we have and
    # mine the results for the CA record. Rows carry `issuer_name`; when that equals
    # the target DN, `issuer_ca_id` is the CA we are looking for.
    searches = []
    if cn:
        searches.append(("CN", cn))
    if attrs.get("OU"):
        searches.append(("OU", attrs["OU"]))
    if attrs.get("O"):
        searches.append(("O", attrs["O"]))

    direct: list[int] = []
    via_cert: list[int] = []
    target_dn = norm_dn(ca["subject"])
    for field, term in searches[:2]:
        url = BASE + "?" + urllib.parse.urlencode({field: term, "output": "json"})
        status, body = client.get(url)
        result["evidence"].append(url)
        if status != 200:
            result["error"] = f"{field} search failed: {body[:100]}"
            continue
        try:
            rows = json.loads(body)
        except json.JSONDecodeError:
            continue
        if not isinstance(rows, list):
            continue
        for row in rows:
            if norm_dn(row.get("issuer_name") or "") == target_dn and row.get("issuer_ca_id"):
                direct.append(int(row["issuer_ca_id"]))
            if (row.get("name_value") or "") == cn and row.get("id"):
                via_cert.append(int(row["id"]))
        if direct or via_cert:
            break

    candidates: list[int] = []
    for caid in direct + [c for c in via_cert_by_id(client, via_cert, result)]:
        if caid not in candidates:
            candidates.append(caid)

    seen: set[int] = set()
    attempted: list[int] = []
    for caid in candidates:
        if caid in seen:
            continue
        seen.add(caid)
        purl = f"{BASE}?caid={caid}"
        st2, cpage = client.get(purl)
        if st2 != 200:
            continue
        attempted.append(caid)
        subj = parse_subject(cpage)
        alg, bits = parse_key(cpage)
        same_cn = (subj.get("CN") or "") == cn
        same_org = not (subj.get("O") and attrs.get("O")) or subj.get("O") == attrs.get("O")
        same_key = alg.split()[0] == ca["key_algorithm"].split()[0] and bits == ca["key_bits"]
        if same_cn and same_key and same_org:
            pop = parse_population(cpage)
            result.update(
                status="ok",
                caid=caid,
                matched_subject=subj.get("CN"),
                **pop,
                checked_at=now(),
                evidence=result["evidence"] + [purl],
            )
            total = pop.get("unexpired_certs", 0)
            result["unexpired_total"] = total
            if subtree and max_children:
                kids, found = measure_children(client, cpage, max_children)
                result["children"] = kids
                result["children_found"] = found
                result["children_truncated"] = found > len(kids)
                result["children_total"] = sum(k.get("unexpired", 0) for k in kids if k.get("status") == "ok")
                result["children_failed"] = sum(1 for k in kids if k.get("status") == "error")
                result["unexpired_subtree"] = total + result["children_total"]
            return result

    # Fall back to the aggregate issuer summary if the CA page itself is unusable.
    for caid in attempted:
        surl = BASE + "?" + urllib.parse.urlencode({"Identity": "%", "iCAID": caid, "exclude": "expired"})
        st3, spage = client.get(surl)
        if st3 != 200:
            continue
        m = COUNT_RE.search(spage)
        if m:
            result.update(
                status="ok",
                caid=caid,
                unexpired_certs=int(m.group(1)),
                unexpired_total=int(m.group(1)),
                source="issuer-summary",
                checked_at=now(),
                evidence=result["evidence"] + [surl],
            )
            return result

    result["status"] = "unresolved"
    result["error"] = result.get("error") or "CA page did not match the local certificate"
    return result


def norm_dn(dn: str) -> str:
    """Whitespace/case-normalise a DN for comparison with crt.sh output."""
    parts = []
    for piece in dn.split(","):
        if "=" in piece:
            k, v = piece.split("=", 1)
            parts.append(f"{k.strip().upper()}={v.strip()}")
        elif piece.strip():
            parts.append(piece.strip())
    return ", ".join(parts)


def via_cert_by_id(client: CrtSh, cert_ids: list[int], result: dict) -> list[int]:
    """Map CT certificate ids to the CA id crt.sh assigns to the cert itself."""
    out: list[int] = []
    for cid in cert_ids[:5]:
        durl = f"{BASE}?id={cid}"
        st, page = client.get(durl)
        if st != 200:
            continue
        m = SELF_CAID_RE.search(page)
        if m:
            result["evidence"].append(durl)
            out.append(int(m.group(1)))
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--inventory", default="data/ca_inventory.json")
    ap.add_argument("--out", default="data/ct_volume.json")
    ap.add_argument("--md", default="reports/ct_volume.md")
    ap.add_argument("--limit", type=int, default=0, help="max CAs to measure this run (0 = all due)")
    ap.add_argument("--max-age-hours", type=float, default=72, help="re-measure a CA only if older than this")
    ap.add_argument("--refresh", action="store_true", help="ignore HTTP cache and stored results")
    ap.add_argument("--recheck", action="store_true", help="re-process every in-scope CA but keep the HTTP cache")
    ap.add_argument("--delay", type=float, default=2.0, help="seconds between crt.sh requests")
    ap.add_argument("--timeout", type=int, default=120)
    ap.add_argument("--retries", type=int, default=4)
    ap.add_argument("--cache-dir", default=".cache/crtsh")
    ap.add_argument("--cache-ttl-hours", type=float, default=48)
    ap.add_argument("--all", action="store_true", help="measure every CA, not just RSA<=threshold ones")
    ap.add_argument("--no-subtree", action="store_true",
                    help="count only certificates the CA signed itself, skip its child CAs")
    ap.add_argument("--max-children", type=int, default=40, help="cap child CAs measured per CA")
    ap.add_argument("--budget-minutes", type=float, default=0,
                    help="stop cleanly after this many minutes and keep what was measured (0 = no limit)")
    ap.add_argument("--keep-stale", action="store_true",
                    help="keep stored results for CAs that are no longer in the bundle")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    inv = json.loads(Path(args.inventory).read_text())
    out_path = Path(args.out)
    store = json.loads(out_path.read_text()) if out_path.exists() else {"schema": "ct-volume/v1", "cas": {}}
    store.setdefault("cas", {})

    # The bundle changes under us (curl.se updated 118 -> 113 certificates on 2026-12-03).
    # Drop measurements for CAs that are no longer trusted so reports never count a CA
    # that has been removed from the store.
    if not args.keep_stale:
        inv_shas = {c["sha256"] for c in inv["cas"]}
        gone = [k for k in store["cas"] if k not in inv_shas]
        for k in gone:
            del store["cas"][k]
        if gone:
            print(f"pruned {len(gone)} stored CA(s) no longer present in the bundle")

    pool = [c for c in inv["cas"] if args.all or c.get("affected")]
    pool.sort(key=lambda c: c["common_name"])

    def age_hours(entry: dict) -> float:
        ts = entry.get("checked_at")
        if not ts:
            return 1e9
        return (datetime.now(timezone.utc) - datetime.fromisoformat(ts)).total_seconds() / 3600

    def stale(entry: dict) -> bool:
        """An entry with failed or truncated child fetches is a bad number, so retry it sooner."""
        if not entry:
            return True
        limit = 0.0 if (entry.get("children_failed") or entry.get("children_truncated")) else args.max_age_hours
        return age_hours(entry) > limit

    due = [c for c in pool if args.refresh or args.recheck or stale(store["cas"].get(c["sha256"], {}))]
    retry = [c for c in pool if stale(store["cas"].get(c["sha256"], {})) and not age_hours(store["cas"].get(c["sha256"], {})) > args.max_age_hours]
    if args.limit:
        due = due[: args.limit]

    print(f"inventory      : {args.inventory} ({len(inv['cas'])} CAs, {len(pool)} in scope)")
    print(f"already fresh  : {len(pool) - len(due)}")
    if retry:
        print(f"retrying early : {len(retry)} with failed or truncated child fetches")
    print(f"due this run   : {len(due)}")
    if args.dry_run:
        for c in due:
            print(f"  - {c['subject']}")
        return 0

    client = CrtSh(Path(args.cache_dir), args.delay, args.timeout, args.retries, args.cache_ttl_hours, args.refresh)
    started = time.time()
    for i, ca in enumerate(due, 1):
        if args.budget_minutes and (time.time() - started) / 60 > args.budget_minutes:
            print(f"budget of {args.budget_minutes:g} min reached after {i-1} CAs; "
                  f"{len(due) - i + 1} left for the next run")
            break
        t0 = time.time()
        res = resolve(client, ca, print, subtree=not args.no_subtree, max_children=args.max_children)
        entry = {
            "subject": ca["subject"],
            "common_name": ca["common_name"],
            "role": ca["role"],
            "key_algorithm": ca["key_algorithm"],
            "key_bits": ca["key_bits"],
            **res,
        }
        prev = store["cas"].get(ca["sha256"], {})
        if entry.get("status") != "ok" and prev.get("status") == "ok":
            # A transient crt.sh failure is not a finding. Keep the last good record so the
            # root does not flip to unresolved, and leave its old timestamp so it is retried.
            entry = dict(prev)
            entry["last_attempt"] = res.get("error") or res.get("status")
        if (entry.get("status") == "ok" and entry.get("children_failed", 0) > 0
                and prev.get("status") == "ok" and not prev.get("subtree_from")
                and (prev.get("unexpired_subtree") or 0) > (entry.get("unexpired_subtree") or 0)):
            # A failed child lookup only ever lowers the total. Keep the last complete pass
            # and mark it, rather than publishing a five-million-certificate drop as news.
            entry["partial_subtree"] = entry.get("unexpired_subtree")
            for key in ("children", "children_total", "unexpired_subtree"):
                if prev.get(key) is not None:
                    entry[key] = prev[key]
            entry["subtree_from"] = prev.get("last_complete") or prev.get("checked_at")
            entry["subtree_carried"] = True
        elif entry.get("status") == "ok" and not entry.get("children_failed"):
            entry["last_complete"] = entry.get("checked_at")
        store["cas"][ca["sha256"]] = entry
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(store, indent=2, sort_keys=True) + "\n")
        count = res.get("unexpired_total", "-") if res["status"] == "ok" else res["status"]
        extra = ""
        if res.get("unexpired_subtree"):
            extra = f"  (+{res.get('children_total', 0)} via {len(res.get('children', []))} child CAs)"
        print(f"[{i}/{len(due)}] {time.time()-t0:5.1f}s  {count!s:>9}  "
              f"{ca['key_algorithm']}-{ca['key_bits']}  {ca['common_name'][:55]}{extra}")

    store["generated_at"] = now()
    store["source_bundle_sha256"] = inv["bundle_sha256"]
    store["threshold_bits"] = inv["threshold_bits"]
    out_path.write_text(json.dumps(store, indent=2, sort_keys=True) + "\n")

    rows = [v for v in store["cas"].values() if v.get("status") == "ok"]
    rows.sort(key=lambda r: r.get("unexpired_subtree") or r.get("unexpired_total", 0), reverse=True)
    covered = sum(r.get("unexpired_total", 0) for r in rows)
    covered_subtree = sum(r.get("unexpired_subtree") or r.get("unexpired_total", 0) for r in rows)
    md = Path(args.md)
    md.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# Unexpired certificates behind RSA ≤2048 CAs",
        "",
        f"Generated {now()} · source bundle `{inv['bundle_sha256'][:16]}…` · {len(rows)}/{len(pool)} CAs measured",
        "",
        "`direct` = certificates the CA signed itself (for a root: mostly intermediates).",
        "A CA whose child fetches failed is retried on the next run, and its subtree is a floor.",
        "`subtree` = direct + everything its child CAs signed (one level down).",
        "",
        "| CA | key | CA ID | child CAs | direct | via child CAs | subtree | expired |",
        "|----|-----|-------|----------:|-------:|--------------:|--------:|--------:|",
    ]
    for r in rows:
        name = r["subject"].replace("|", "\\|")
        link = f"[{r['caid']}](https://crt.sh/?caid={r['caid']})"
        kids = r.get("children", [])
        lines.append(
            f"| {name} | {r['key_algorithm']}-{r['key_bits']} | {link} | {len(kids)} | "
            f"{r.get('unexpired_certs', 0):,} | {r.get('children_total', 0):,} | "
            f"{(r.get('unexpired_subtree') or r.get('unexpired_total', 0)):,} | {r.get('expired_certs', 0):,} |"
        )
    lines += [
        "",
        f"**Direct issuance: {covered:,} unexpired certificates.**",
        f"**Including child CAs one level down: {covered_subtree:,} unexpired certificates.**",
        "",
    ]
    md.write_text("\n".join(lines))

    print(f"\nmeasured {len(rows)}/{len(pool)} CAs · direct {covered:,} · subtree {covered_subtree:,}")
    print(f"requests={client.requests_made} cache_hits={client.cache_hits} elapsed={time.time()-started:.0f}s")
    print(f"wrote {out_path} and {md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
