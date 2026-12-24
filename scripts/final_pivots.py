#!/usr/bin/env python3
"""Final targeted passive pivots (GitHub metadata, new domains RDAP/DNS, xmassupport)."""

from __future__ import annotations

import json
import pathlib
import sys
import time
import urllib.parse

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import passive_collect as pc  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent


def main() -> None:
    print("=== GITHUB ACCOUNT & REPO LIST METADATA ===")
    gh_extra = []
    for user in ["txt-web333", "ime-wq", "fg-50k-cash"]:
        u = pc.fetch_and_archive(f"gh_user_{user}", f"https://api.github.com/users/{user}")
        repos = pc.fetch_and_archive(
            f"gh_repos_{user}", f"https://api.github.com/users/{user}/repos?per_page=100"
        )
        print(f"\nUser: {user} | exists={u is not None}")
        if u:
            print(f"  created_at={u.get('created_at')} | public_repos={u.get('public_repos')} | followers={u.get('followers')}")
        entry = {
            "user": user,
            "exists": u is not None,
            "created_at": u.get("created_at") if u else None,
            "public_repos": u.get("public_repos") if u else None,
            "repos": [],
        }
        if isinstance(repos, list):
            for r in repos:
                rinfo = {
                    "name": r.get("name"),
                    "created_at": r.get("created_at"),
                    "pushed_at": r.get("pushed_at"),
                    "has_pages": r.get("has_pages"),
                    "size_kb": r.get("size"),
                    "description": r.get("description"),
                }
                entry["repos"].append(rinfo)
                print(
                    f"  - {rinfo['name']:24s} | created={rinfo['created_at']} | "
                    f"pushed={rinfo['pushed_at']} | pages={rinfo['has_pages']} | size={rinfo['size_kb']}KB"
                )
        gh_extra.append(entry)
        time.sleep(0.3)

    (ROOT / "evidence" / "github_repos_summary.json").write_text(
        json.dumps(gh_extra, indent=2), encoding="utf-8"
    )

    print("\n=== EXTRA URLSCAN PIVOTS ===")
    pc.summarize_urlscan("pivot_xmassupport", "domain:xmassupport.online", size=25)
    pc.summarize_urlscan("pivot_fg_50k_cash", "domain:fg-50k-cash.github.io", size=25)
    pc.summarize_urlscan("pivot_opayreliefnig", "domain:opayreliefnig.pages.dev", size=25)
    time.sleep(0.4)

    print("\n=== EXTRA RDAP ===")
    for dom in ["xmassupport.online", "nersi-ai.com"]:
        data = pc.fetch_and_archive(f"rdap_domain_{dom}", f"https://rdap.org/domain/{dom}")
        if data:
            events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
            reg = ""
            for ent in data.get("entities", []):
                if "registrar" in ent.get("roles", []):
                    vc = ent.get("vcardArray", [])
                    if len(vc) == 2:
                        for it in vc[1]:
                            if it[0] == "fn":
                                reg = it[3]
                                break
            ns = [n.get("ldhName", "") for n in data.get("nameservers", [])]
            print(f"  {dom} | reg={events.get('registration','')[:10]} | exp={events.get('expiration','')[:10]} | registrar={reg!r} | status={data.get('status')} | ns={ns}")
        time.sleep(1.5)

    print("\n=== EXTRA DNS ===")
    for dom in ["opayreliefnig.pages.dev", "fg-50k-cash.github.io", "end-of-year.xmassupport.online"]:
        d = pc.fetch_and_archive(f"dns_a_{dom}", f"https://dns.google/resolve?name={urllib.parse.quote(dom)}&type=A")
        if d:
            st = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN"}.get(d.get("Status"), str(d.get("Status")))
            ans = [a.get("data") for a in d.get("Answer", []) if a.get("type") == 1]
            print(f"  {dom:35s} | {st:8s} | A={ans}")


if __name__ == "__main__":
    main()
