import sys
import json
import socket
import ssl
import urllib.request
from datetime import datetime, timezone

OFFICIAL = ["steampowered.com", "steamcommunity.com", "steamstatic.com"]
BRAND_WORDS = ["steam", "valve"]


def registrable_domain(domain: str) -> str:
    parts = domain.lower().strip(".").split(".")
    return ".".join(parts[-2:])


def levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[-1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def brand_check(domain: str) -> list:
    flags = []
    base = registrable_domain(domain)
    core = base.rsplit(".", 1)[0]
    sub = domain[: -len(base)].rstrip(".")
    for off in OFFICIAL:
        off_core = off.rsplit(".", 1)[0]
        if core == off_core:
            return []
        dist = levenshtein(core, off_core)
        if 0 < dist <= max(4, len(off_core) // 3):
            flags.append(f"похож на {off} (Левенштейн {dist})")
    if any(w in core for w in BRAND_WORDS):
        flags.append(f"слова бренда Valve, но не их домен: «{core}»")
    if sub:
        flags.append(f"поддомен «{sub}» имитирует официальный сайт")
    return flags


def http_json(url, headers=None, timeout=10):
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def rdap_info(base: str):
    data = http_json(f"https://rdap.org/domain/{base}")
    created, registrar = None, None
    for ev in data.get("events", []):
        if ev.get("eventAction") == "registration":
            created = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
    for ent in data.get("entities", []):
        if "registrar" in ent.get("roles", []):
            for item in ent.get("vcardArray", [None, []])[1]:
                if item[0] == "fn":
                    registrar = item[3]
    return created, registrar


def tls_issuer(host: str):
    ctx = ssl.create_default_context()
    with socket.create_connection((host, 443), timeout=10) as s:
        with ctx.wrap_socket(s, server_hostname=host) as ss:
            cert = ss.getpeercert()
    issuer = dict(x[0] for x in cert["issuer"])
    return issuer.get("organizationName") or issuer.get("commonName")


def dns_a(host: str):
    infos = socket.getaddrinfo(host, None, socket.AF_INET)
    return sorted({i[4][0] for i in infos})


def dns_mx(base: str):
    data = http_json(
        f"https://cloudflare-dns.com/dns-query?name={base}&type=MX",
        headers={"accept": "application/dns-json"},
    )
    return [a["data"] for a in data.get("Answer", []) if a.get("type") == 15]


def main(domain: str):
    base = registrable_domain(domain)
    risk = 0

    try:
        created, registrar = rdap_info(base)
        if created:
            days = (datetime.now(timezone.utc) - created).days
            if days < 30:
                mark, risk = "-> ОПАСНО", risk + 2
            else:
                mark = "-> ок"
            print(f"[ДОМЕН]  зарегистрирован: {created.date()} ({days} дн. назад)  {mark}")
        print(f"[ДОМЕН]  регистратор:    {registrar}")
    except Exception as e:
        print(f"[ДОМЕН]  ошибка RDAP: {e}")

    try:
        print(f"[TLS]    издатель:        {tls_issuer(domain)}")
    except Exception as e:
        print(f"[TLS]    ошибка: {e}")

    try:
        print(f"[DNS]    A:               {', '.join(dns_a(domain))}")
    except Exception as e:
        print(f"[DNS]    A: ошибка: {e}")

    try:
        mx = dns_mx(base)
        if mx:
            print(f"[DNS]    MX:              {', '.join(mx)}")
        else:
            print("[DNS]    MX:              нет (одноразовый домен)")
            risk += 1
    except Exception as e:
        print(f"[DNS]    MX: ошибка: {e}")

    flags = brand_check(domain)
    for f in flags:
        print(f"[БРЕНД]   ! {f}")
    risk += len(flags)

    if risk >= 3:
        print("Вывод: ВЫСОКИЙ РИСК ФИШИНГА")
    elif risk >= 1:
        print("Вывод: есть подозрительные признаки")
    else:
        print("Вывод: признаков подмены не найдено")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Использование: python steam_fish_check.py <домен>")
    main(sys.argv[1].lower().strip())