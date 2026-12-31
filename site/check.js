/* Client-side RSA/key-size checker. No network, no server: everything runs on the
   bytes you paste. Mirrors the logic in credential-audit/ and surface/ so the site
   and the scripts agree. */
(function () {
  "use strict";
  const esc = (v) => String(v === undefined || v === null ? "" : v).replace(/[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));


  const OID = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.10045.2.1": "EC",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "1.2.840.10040.4.1": "DSA",
  };
  const CURVE_BITS = { "1.2.840.10045.3.1.7": 256, "1.3.132.0.34": 384, "1.3.132.0.35": 521 };

  const b64ToBytes = (s) => {
    s = String(s).replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  };

  /* ---- minimal DER reader -------------------------------------------------- */
  function tlv(buf, pos) {
    const tag = buf[pos];
    let len = buf[pos + 1];
    let off = pos + 2;
    if (len & 0x80) {
      const n = len & 0x7f;
      len = 0;
      for (let i = 0; i < n; i++) len = (len << 8) | buf[off++];
    }
    return { tag, start: off, end: off + len, next: off + len };
  }
  function children(buf, node) {
    const out = [];
    let p = node.start;
    while (p < node.end) {
      const t = tlv(buf, p);
      if (t.next <= p) break;
      out.push(t);
      p = t.next;
    }
    return out;
  }
  function oidString(buf, node) {
    const b = buf.subarray(node.start, node.end);
    const parts = [Math.floor(b[0] / 40), b[0] % 40];
    let v = 0;
    for (let i = 1; i < b.length; i++) {
      v = (v << 7) | (b[i] & 0x7f);
      if (!(b[i] & 0x80)) { parts.push(v); v = 0; }
    }
    return parts.join(".");
  }
  function intBits(buf, node) {
    let b = buf.subarray(node.start, node.end);
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    const significant = b.length - i;
    const msb = b[i];
    let bits = (significant - 1) * 8;
    let v = msb;
    while (v) { bits++; v >>= 1; }
    return bits;
  }

  /* subjectPublicKeyInfo -> {alg, bits, curve?} */
  function parseSPKI(buf, spki) {
    const kids = children(buf, spki);
    if (kids.length < 2) throw new Error("bad SPKI");
    const algSeq = children(buf, kids[0]);
    const algOid = oidString(buf, algSeq[0]);
    const name = OID[algOid] || algOid;
    const bitStr = kids[1];
    const keyBytes = buf.subarray(bitStr.start + 1, bitStr.end); // skip unused-bits octet
    let bits = 0;
    let curve = "";
    if (name === "RSA") {
      const seq = tlv(keyBytes, 0);
      const parts = children(keyBytes, seq);
      bits = intBits(keyBytes, parts[0]);
    } else if (name === "EC") {
      curve = algSeq[1] ? oidString(buf, algSeq[1]) : "";
      bits = CURVE_BITS[curve] || 0;
    } else if (name === "Ed25519") bits = 256;
    else if (name === "Ed448") bits = 456;
    return { alg: name, bits, curve, oid: algOid };
  }

  /* PEM certificate -> facts */
  function parseCertificate(pem) {
    const body = pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
    const buf = b64ToBytes(body);
    const cert = tlv(buf, 0);
    const tbs = children(buf, cert)[0];
    let parts = children(buf, tbs);
    if (parts[0] && parts[0].tag === 0xa0) parts = parts.slice(1); // version
    // serial, sigAlg, issuer, validity, subject, spki
    const spki = parts[5];
    return parseSPKI(buf, spki);
  }

  /* ---- formats ------------------------------------------------------------- */
  function analyseJwt(t) {
    const parts = t.split(".");
    if (parts.length < 2) throw new Error("not a JWT");
    const header = JSON.parse(new TextDecoder().decode(b64ToBytes(parts[0])));
    const payload = JSON.parse(new TextDecoder().decode(b64ToBytes(parts[1])));
    const alg = header.alg || "";
    const out = {
      kind: "JWT",
      alg,
      key: null,
      notes: [],
      claims: {
        iss: payload.iss, aud: payload.aud, sub: payload.sub,
        exp: payload.exp ? new Date(payload.exp * 1000).toISOString().slice(0, 10) : null,
        iat: payload.iat ? new Date(payload.iat * 1000).toISOString().slice(0, 10) : null,
        scope: payload.scope || payload.scp || null,
      },
    };
    if (alg === "none") out.notes.push(["critical", "alg=none — the token is not signed at all"]);
    else if (alg.startsWith("HS")) out.notes.push(["medium", `${alg} is symmetric; no RSA dependency, but it is the algorithm-confusion target if the verifier also accepts RS*`]);
    else if (alg.startsWith("RS") || alg.startsWith("PS")) out.notes.push(["info", `${alg} means RSA — paste the issuer's JWKS (or a single JWK) to get the actual key size`]);
    else if (alg.startsWith("ES")) out.notes.push(["ok", `${alg} uses ECDSA — not an RSA dependency (see the advisory note)`]);
    else if (alg === "EdDSA") out.notes.push(["ok", "EdDSA — not an RSA dependency"]);
    if (!payload.exp) out.notes.push(["medium", "no exp claim — this token does not expire"]);
    if (header.jku || header.x5u) out.notes.push(["high", "header carries a remote key source (jku/x5u) — the verifier can be pointed at an attacker key"]);
    if (typeof header.kid === "string" && (header.kid.includes("..") || header.kid.includes("/")))
      out.notes.push(["high", "kid looks like a path traversal"]);
    return out;
  }

  function analyseJwks(text) {
    const doc = JSON.parse(text);
    const keys = doc.keys || (Array.isArray(doc) ? doc : [doc]);
    if (!keys.length) throw new Error("no keys in this JWKS");
    const rows = keys.map((k) => {
      let bits = 0;
      if (k.kty === "RSA" && k.n) {
        let b = b64ToBytes(k.n);
        let i = 0;
        while (i < b.length - 1 && b[i] === 0) i++;
        let first = b[i], n = (b.length - i - 1) * 8;
        while (first) { n++; first >>= 1; }
        bits = n;
      } else if (k.kty === "EC") bits = { "P-256": 256, "P-384": 384, "P-521": 521 }[k.crv] || 0;
      else if (k.kty === "OKP") bits = 256;
      return { kid: (k.kid || "—").slice(0, 18), kty: k.kty, alg: k.alg || "", bits };
    });
    return { kind: "JWKS", keys: rows };
  }

  function analyseSsh(text) {
    const m = text.match(/(ssh-rsa|ssh-dss|ssh-ed25519|ssh-ed448|ecdsa-sha2-nistp(?:256|384|521)|ssh-mldsa44-ed25519|sk-[a-z0-9-]+@openssh\.com)\s+([A-Za-z0-9+/=]+)/);
    if (!m) throw new Error("not an SSH public key");
    const type = m[1];
    const buf = b64ToBytes(m[2]);
    const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    const tlen = dv.getUint32(0);
    const ktype = new TextDecoder().decode(buf.subarray(4, 4 + tlen));
    let pos = 4 + tlen, bits = 0;
    if (ktype === "ssh-rsa") {
      const elen = dv.getUint32(pos); pos += 4 + elen;
      const nlen = dv.getUint32(pos); pos += 4;
      const n = buf.subarray(pos, pos + nlen);
      let i = 0;
      while (i < n.length - 1 && n[i] === 0) i++;
      let first = n[i], b = (n.length - i - 1) * 8;
      while (first) { b++; first >>= 1; }
      bits = b;
    } else if (ktype === "ssh-dss") bits = 1024;
    else if (ktype.startsWith("ecdsa-sha2-")) {
      const clen = dv.getUint32(pos);
      const curve = new TextDecoder().decode(buf.subarray(pos + 4, pos + 4 + clen));
      bits = { nistp256: 256, nistp384: 384, nistp521: 521 }[curve] || 0;
    } else bits = 256;
    return { kind: "SSH public key", alg: ktype, bits, key: null, notes: [] };
  }

  function analyseDkim(text) {
    const tags = {};
    text.replace(/\s+/g, " ").split(";").forEach((p) => {
      const i = p.indexOf("=");
      if (i > 0) tags[p.slice(0, i).trim().toLowerCase()] = p.slice(i + 1).trim();
    });
    if (!tags.p) throw new Error("no p= tag — the key is revoked");
    if ((tags.k || "").toLowerCase() === "ed25519")
      return { kind: "DKIM", alg: "Ed25519", bits: 256, key: null,
               notes: [["info", `k= ed25519 · h= ${tags.h || "sha256"}`]] };
    const der = b64ToBytes(tags.p);
    const spki = tlv(der, 0);
    const facts = parseSPKI(der, spki);
    return {
      kind: "DKIM", alg: facts.alg, bits: facts.bits, key: null,
      notes: [
        ["info", `h= ${tags.h || "sha256"} · k= ${tags.k || "rsa"}`],
        ...(tags.t === "y" ? [["medium", "t=y: the domain is in test mode"]] : []),
        ...((tags.h || "").toLowerCase() === "sha1" ? [["high", "the record allows SHA-1 hashing"]] : []),
      ],
    };
  }

  function analyseDnskey(text) {
    const m = text.trim().match(/^(\d+)\s+(\d+)\s+(\d+)\s+([A-Za-z0-9+/=]+)/);
    if (!m) throw new Error("not a DNSKEY rdata line (flags proto alg key)");
    const [, flags, , algId, key64] = m;
    const key = b64ToBytes(key64);
    const alg = Number(algId);
    const names = { 5: "RSASHA1", 7: "RSASHA1-NSEC3", 8: "RSASHA256", 10: "RSASHA512", 13: "ECDSAP256", 14: "ECDSAP384", 15: "ED25519", 16: "ED448", 3: "DSA" };
    let bits = 0;
    if ([5, 7, 8, 10].includes(alg)) {
      const explen = key[0];
      let i = 1 + explen;
      while (i < key.length - 1 && key[i] === 0) i++;
      let first = key[i], n = (key.length - i - 1) * 8;
      while (first) { n++; first >>= 1; }
      bits = n;
    } else bits = { 13: 256, 14: 384, 15: 256, 16: 456 }[alg] || 0;
    return {
      kind: "DNSKEY", alg: names[alg] || ("alg" + alg), bits, key: null,
      notes: [["info", `${Number(flags) & 1 ? "KSK" : "ZSK"} · key tag not computed`]],
    };
  }

  /* ---- verdicts ------------------------------------------------------------ */
  function scenarioVerdict(r) {
    const up = String(r.alg || "").toUpperCase();
    const bits = r.bits || 0;
    // classify by family first; ECDSA contains "DSA", so order matters
    if (up.includes("ML-DSA") || up.includes("MLDSA") || up.includes("ML-KEM") || up.includes("MLKEM") || up.includes("SLH-DSA"))
      return ["ok", `${r.alg}: post-quantum, survives S1, S2 and S3`];
    const isEC = up.includes("ECDSA") || up.startsWith("EC") || up.includes("ED25519") || up.includes("ED448") ||
      up.includes("X25519") || up.includes("SECP") || /P-?256|P-?384|P-?521|PRIME256V1/.test(up);
    if (r.kind === "JWT" && !bits) {
      if (up.startsWith("RS") || up.startsWith("PS")) return ["medium", "RSA signature, size unknown — add the JWKS to place it in S1"];
      if (up.startsWith("HS")) return ["medium", "symmetric signature — no public-key exposure, but algorithm-confusion risk"];
      if (up.startsWith("ES")) return ["medium", "ECDSA signature, curve unknown — add the JWKS to place it in S2"];
      if (up === "EDDSA") return ["info", "EdDSA — Ed25519 is in S2, Ed448 is not; add the JWKS"];
      return ["info", "see notes"];
    }
    if (up.includes("RSA")) {
      if (bits && bits <= 1024) return ["critical", `RSA-${bits}: factorable today`];
      if (bits && bits <= 2048) return ["high", `RSA-${bits}: exposed under S1 (RSA-2048) and S3`];
      if (bits) return ["ok", `RSA-${bits}: survives S1 and S2; exposed under S3`];
      return ["medium", "RSA, size not determined"];
    }
    if (!isEC && (up.includes("DSA") || up === "SSH-DSS")) return ["critical", `${r.alg}: DSA is deprecated and broken today`];
    if (isEC) {
      if (/P-?384|P-?521|NISTP384|NISTP521|ED448/.test(up) || bits === 384 || bits === 456 || bits === 521)
        return ["ok", `${r.alg}: survives S1 and S2; exposed under S3`];
      if (/P-?256|NISTP256|NISTP256|ED25519|X25519|PRIME256V1/.test(up) || bits === 256)
        return ["high", `${r.alg}: exposed under S2 (256-bit elliptic curves) and S3; NIST deprecated this size on 30 Dec 2026 and disallows it after 31 Dec 2027`];
      return ["medium", `${r.alg}: curve not determined`];
    }
    return ["ok", `${r.alg}${bits ? "-" + bits : ""}: no classical public-key exposure measured`];
  }

  function verdict(r) {
    if (r.kind === "JWKS") {
      const weak = r.keys.filter((k) => k.kty === "RSA" && k.bits > 0 && k.bits <= 2048);
      const p256 = r.keys.filter((k) => k.kty === "EC" && k.bits === 256);
      const bits = [];
      if (weak.length) bits.push(`${weak.length} RSA ≤2048 in S1`);
      if (p256.length) bits.push(`${p256.length} P-256 in S2`);
      if (!bits.length) return ["ok", `no RSA ≤2048 or P-256 key among ${r.keys.length} (PQC keys survive all scenarios)`];
      return ["high", bits.join("; ") + " — exposed"];
    }
    if (r.kind === "X.509 chain") {
      const ranked = r.chain.map((c, i) => ({ i, v: scenarioVerdict(c) }));
      const order = { critical: 0, high: 1, medium: 2, info: 3, ok: 4 };
      ranked.sort((a, b) => order[a.v[0]] - order[b.v[0]]);
      const worst = ranked[0];
      const sev = worst.v[0] === "ok" ? "ok" : worst.v[0];
      return [sev, `certificate ${worst.i + 1} of ${r.chain.length}: ${worst.v[1]}`];
    }
    return scenarioVerdict(r);
  }

  const $ = (id) => document.getElementById(id);

  function run() {
    const text = $("input").value.trim();
    const out = $("out");
    if (!text) { out.innerHTML = "<p class=lede>Paste something first.</p>"; return; }
    try {
      let input = text;
      // Tolerate surrounding prose: pull the first PEM block out of whatever was pasted.
      const pem = input.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/);
      if (pem) input = input.slice(input.indexOf(pem[0]));
      else if (input.includes("-----BEGIN CERTIFICATE-----"))
        throw new Error("the PEM block is truncated — paste the whole BEGIN…END block");

      let result;
      const blocks = input.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
      if (input.startsWith("-----BEGIN") && blocks && blocks.length > 1) {
        result = { kind: "X.509 chain", chain: blocks.map(parseCertificate), notes: [] };
      } else if (input.startsWith("-----BEGIN"))
        result = { kind: "X.509 certificate", ...parseCertificate(input), notes: [] };
      else if (input.startsWith("{")) result = analyseJwks(input);
      else if (/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\./.test(input)) result = analyseJwt(input);
      else if (/(?:^|\s)(ssh-rsa|ssh-ed25519|ssh-ed448|ecdsa-sha2-nistp(?:256|384|521)|ssh-mldsa44-ed25519|ssh-dss|sk-[a-z0-9-]+@openssh\.com)\s+[A-Za-z0-9+/=]+/.test(input)) result = analyseSsh(input);
      else if (/v=DKIM1|(^|;)\s*p=/.test(input)) result = analyseDkim(input);
      else if (/^\d+\s+\d+\s+\d+\s+[A-Za-z0-9+/=]+/.test(input)) result = analyseDnskey(input);
      else throw new Error("could not tell what this is — certificate, JWT, JWKS, SSH key, DKIM or DNSKEY");
      render(result);
    } catch (e) {
      out.innerHTML = `<p class="sev critical">Parse error: ${esc(e.message)}</p>`;
    }
  }

  function render(r) {
    const out = $("out");
    const [sev, msg] = verdict(r);
    let html = `<p class="sev ${esc(sev)}"><b>${esc(msg)}</b></p>
      <table><tbody><tr><th>format</th><td>${esc(r.kind)}</td></tr>`;
    if (r.alg) html += `<tr><th>algorithm</th><td><code>${esc(r.alg)}</code></td></tr>`;
    if (r.bits) html += `<tr><th>key size</th><td><b>${esc(r.bits)}</b> bits</td></tr>`;
    if (r.curve) html += `<tr><th>curve</th><td><code>${esc(r.curve)}</code></td></tr>`;
    if (r.claims) html += `<tr><th>claims</th><td><code>${esc(JSON.stringify(r.claims))}</code></td></tr>`;
    html += `</tbody></table>`;
    if (r.keys) {
      html += `<table><thead><tr><th>kid</th><th>kty</th><th>alg</th><th>bits</th></tr></thead><tbody>` +
        r.keys.map((k) => `<tr><td><code>${esc(k.kid)}</code></td><td>${esc(k.kty)}</td><td>${esc(k.alg)}</td><td>${esc(k.bits)}</td></tr>`).join("") +
        `</tbody></table>`;
    }
    if (r.chain) {
      html += `<table><thead><tr><th>#</th><th>algorithm</th><th>curve</th><th>bits</th><th>verdict</th></tr></thead><tbody>` +
        r.chain.map((c, i) => {
          const v = scenarioVerdict(c);
          return `<tr><td>${i + 1}</td><td><code>${esc(c.alg)}</code></td><td>${esc(c.curve || "")}</td>` +
                 `<td>${esc(c.bits)}</td><td class="sev ${esc(v[0])}">${esc(v[0])}</td></tr>`;
        }).join("") + `</tbody></table>`;
    }
    if (r.notes && r.notes.length) {
      html += `<ul class=notes>` + r.notes.map(([sev2, m]) => `<li class="sev ${esc(sev2)}">${esc(m)}</li>`).join("") + `</ul>`;
    }
    out.innerHTML = html;
  }

  document.addEventListener("DOMContentLoaded", () => {
    $("go").addEventListener("click", run);
    $("input").addEventListener("keydown", (e) => { if ((e.metaKey || e.ctrlKey) && e.key === "Enter") run(); });
    document.querySelectorAll("[data-sample]").forEach((b) => b.addEventListener("click", () => {
      $("input").value = b.getAttribute("data-sample");
      run();
    }));
  });
})();
