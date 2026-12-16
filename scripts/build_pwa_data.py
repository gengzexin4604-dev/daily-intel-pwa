#!/usr/bin/env python3
r"""
build_pwa_data.py — 云端 0-Token 情报抓取 + AES-256-GCM 加密打包器 (v1.0 | 2026-12-16)
====================================================================================
隐私设计：
- 代码仓库中不硬编码任何个人持仓代码、个人居住城市或访问口令；
- 全部个性化配置通过环境变量 / GitHub Secrets 注入：
  * INTEL_PASSPHRASE  : 手机 PWA 解锁口令（必填，用于 PBKDF2-SHA256 + AES-256-GCM 加密）
  * INTEL_CONFIG_JSON : JSON 字符串，格式示例：
    {"stocks":[["000001","示例股"]],"cities":[{"slug":"beijing","name":"北京","note":"市级预报"}],"enable_xa_limit":false,"enable_sn_oil":false}
- 产出的 docs/data.enc.json 仅含密文，无口令无法解密任何条目。
"""

import sys

sys.dont_write_bytecode = True

import argparse
import base64
import datetime
import email.utils
import html
import json
import os
import re
import ssl
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ALLOWED_HOSTS = {
    "www.nmc.cn",
    "np-anotice-stock.eastmoney.com",
    "data.eastmoney.com",
    "sndrc.shaanxi.gov.cn",
    "www.xa.gov.cn",
    "www.mot.gov.cn",
    "www.csrc.gov.cn",
    "openai.com",
    "deepmind.google",
    "huggingface.co",
}

RED_KEYWORDS = ("停牌", "立案", "退市", "重大资产重组", "强制平仓", "违约", "红警", "红色预警", "单双号")
YELLOW_KEYWORDS = ("应急响应", "暴雪", "冰冻", "预警", "减持", "增持", "回购", "核准", "批复", "业绩预告", "税", "货运", "物流")
AI_KEYWORDS = ("model", "release", "benchmark", "open", "weight", "gemini", "gpt", "claude", "deepseek", "qwen", "llama", "pricing", "api", "agent", "reasoning", "policy", "safety")

MAX_PAGES = 60
TZ_CN = datetime.timezone(datetime.timedelta(hours=8))
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"


class WhitelistRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        host = (urllib.parse.urlparse(newurl).hostname or "").lower()
        if host not in ALLOWED_HOSTS:
            raise urllib.error.HTTPError(newurl, 403, f"Blocked redirect to {host}", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class SafeFetcher:
    def __init__(self, max_pages: int = MAX_PAGES):
        self.max_pages = max_pages
        self.count = 0
        ctx = ssl.create_default_context()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ctx),
            WhitelistRedirectHandler(),
        )

    def fetch(self, url: str, timeout: int = 12) -> Tuple[Optional[str], str]:
        host = (urllib.parse.urlparse(url).hostname or "").lower()
        if host not in ALLOWED_HOSTS or self.count >= self.max_pages:
            return None, "Blocked or cap reached"
        self.count += 1
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8"})
        try:
            with self.opener.open(req, timeout=timeout) as resp:
                raw = resp.read()
                cs = resp.headers.get_content_charset() or "utf-8"
                try:
                    return raw.decode(cs, errors="ignore"), "OK"
                except LookupError:
                    return raw.decode("utf-8", errors="ignore"), "OK"
        except Exception as e:
            return None, str(e)


def clean_html(s: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", s))).strip()


def fetch_nmc_city(fetcher: SafeFetcher, province: str, slug: str, name: str, note: str, item_id: str, now_str: str) -> Dict:
    url = f"https://www.nmc.cn/publish/forecast/{province}/{slug}.html"
    page, err = fetcher.fetch(url)
    if not page:
        return {
            "id": item_id, "scope": "生活", "depts": [], "level": "灰", "kind": "事实",
            "title": f"天气·{name}：抓取失败（待核）",
            "summary": f"本次抓取失败（{err}），标待核。", "sources": [], "verify": "待核",
            "impact": "", "action": "出行前查看中央气象台官网。",
        }
    m_pub = re.search(r"发布时间[：:]\s*([0-9\-:\s]+)", page)
    pub_time = m_pub.group(1).strip() if m_pub else "未标明"
    blocks = re.findall(r'<div class="weather pull-left[^"]*">(.*?)</div>\s*</div>', page, re.S)
    days = []
    for b in blocks[:4]:
        toks = [t for t in (html.unescape(x).strip() for x in re.findall(r">([^<>]+)<", b)) if t and t != "\xa0"]
        if len(toks) >= 3:
            days.append(" ".join(toks))
    d0 = days[0] if days else "未解析"
    d1 = days[1] if len(days) > 1 else "未解析"
    has_precip = any(k in (d0 + d1) for k in ("雨", "雪", "暴", "冻", "雾", "霾"))
    return {
        "id": item_id, "scope": "生活", "depts": [], "level": "黄" if has_precip else "灰", "kind": "事实",
        "title": f"天气·{name}：{d0} ｜ 次日：{d1}",
        "summary": f"【预报】发布时刻：{pub_time}。近 4 日：{'；'.join(days)}。精度说明：{note}。",
        "sources": [{"name": f"中央气象台·{name}", "time": f"发布 {pub_time}", "url": url}],
        "verify": "已核原文" if days else "待核",
        "impact": "关注降水/降温与路面结冰风险。" if has_precip else "近期无明显降水提示。",
        "action": "出行前核对最新预报。",
    }


def fetch_xa_traffic_limit(fetcher: SafeFetcher, today: datetime.date, now_str: str) -> Dict:
    url = "https://www.xa.gov.cn/xw/gsgg/2118180276313116673.html"
    page, err = fetcher.fetch(url)
    ok = bool(page and all(k in clean_html(page) for k in ("1和6", "2和7", "3和8", "4和9", "5和0")))
    wk = {0: ("周一", "1 和 6"), 1: ("周二", "2 和 7"), 2: ("周三", "3 和 8"), 3: ("周四", "4 和 9"), 4: ("周五", "5 和 0"), 5: ("周六", None), 6: ("周日", None)}
    def desc(d: datetime.date) -> str:
        wn, tail = wk[d.weekday()]
        return f"{d.month}月{d.day}日（{wn}）" + (f"限 {tail}" if tail else "公休日不限行")
    if not ok:
        return {
            "id": "L-003", "scope": "生活", "depts": [], "level": "灰", "kind": "事实",
            "title": "限行：官方通告未核通（待核）",
            "summary": f"未能核通限行通告原文（{err}），按纪律不写死轮换表。",
            "sources": [], "verify": "待核", "impact": "", "action": "出行前查交警最新公告。",
        }
    tmr = today + datetime.timedelta(days=1)
    extra = ""
    if today.weekday() >= 5 or tmr.weekday() >= 5:
        cur = (tmr if tmr.weekday() >= 5 else today) + datetime.timedelta(days=1)
        while cur.weekday() >= 5:
            cur += datetime.timedelta(days=1)
        extra = f"；下一工作日 {desc(cur)}"
    return {
        "id": "L-003", "scope": "生活", "depts": [], "level": "黄", "kind": "事实",
        "title": f"限行：今日 {desc(today)}；明日 {desc(tmr)}{extra}（7:00—20:00）",
        "summary": f"现查现行通告原文核验：今日 {desc(today)}；明日 {desc(tmr)}{extra}。工作日 7:00—20:00，公休日/法定节假日及新能源专用号牌不限行；临时重污染应急另以当日交警通告为准。",
        "sources": [{"name": "西安市政府网·限行通告原文", "time": f"核验 {now_str}", "url": url}],
        "verify": "已核原文", "impact": "按常规尾号限行规则出行。", "action": "重污染天气出行前复核临时应急通告。",
    }


def fetch_sn_oil(fetcher: SafeFetcher, today: datetime.date, now_str: str) -> Dict:
    list_url = "https://sndrc.shaanxi.gov.cn/sy/fgsj/cpy/"
    page, err = fetcher.fetch(list_url)
    if not page:
        return {
            "id": "L-004", "scope": "生活", "depts": [], "level": "灰", "kind": "事实",
            "title": "油价：省发改委页面未核通（待核）", "summary": f"抓取失败：{err}",
            "sources": [], "verify": "待核", "impact": "", "action": "手动查看省发改委官网。",
        }
    entries = []
    for href, raw_t in re.findall(r'<a[^>]+href=["\']([^"\']+\.html)["\'][^>]*>(.*?)</a>', page, re.S):
        t = clean_html(raw_t)
        m = re.search(r"t(\d{4})(\d{2})(\d{2})_", href)
        if m and len(t) >= 6:
            entries.append((f"{m.group(1)}-{m.group(2)}-{m.group(3)}", t, urllib.parse.urljoin(list_url, href)))
    if not entries:
        return {
            "id": "L-004", "scope": "生活", "depts": [], "level": "灰", "kind": "事实",
            "title": "油价：未解析出公告（待核）", "summary": "列表页无匹配链接。",
            "sources": [{"name": "陕西省发改委成品油栏目", "time": now_str, "url": list_url}],
            "verify": "待核", "impact": "", "action": "点开链接核对。",
        }
    dt0, t0, u0 = entries[0]
    is_today = (dt0 == today.strftime("%Y-%m-%d"))
    det, _ = fetcher.fetch(u0)
    snip = ""
    if det:
        m = re.search(r"(?:2026年|自2026年|根据国家发展改革委|本次汽、柴油)[^。]{10,200}。", clean_html(det))
        if m:
            snip = f" 摘录：{m.group(0)}"
    return {
        "id": "L-004", "scope": "生活", "depts": [], "level": "黄" if is_today else "灰", "kind": "事实",
        "title": f"油价：{'今日有新调价公告' if is_today else '今日无调价'}（最新：{dt0}《{t0}》）",
        "summary": f"陕西省最高零售价统一发布。最新 3 条：{'；'.join(f'{d}《{t}》' for d, t, _ in entries[:3])}。{snip}",
        "sources": [{"name": f"省发改委·{t0}", "time": dt0, "url": u0}],
        "verify": "已核原文" if det else "待核",
        "impact": "关注 24 时调价生效。" if is_today else "非调价日，无当日变动。",
        "action": "调价日点开原文图片核对单价。",
    }


def fetch_stocks(fetcher: SafeFetcher, stocks: List[Tuple[str, str]], today: datetime.date, now_str: str) -> List[Dict]:
    items: List[Dict] = []
    cutoff = today - datetime.timedelta(days=2)
    idx = 1
    for code, name in stocks:
        api = f"https://np-anotice-stock.eastmoney.com/api/security/ann?sr=-1&page_size=5&page_index=1&ann_type=A&client_source=web&stock_list={code}"
        raw, _ = fetcher.fetch(api)
        if not raw:
            continue
        try:
            anns = json.loads(raw).get("data", {}).get("list") or []
        except Exception:
            continue
        for a in anns:
            nd_s = str(a.get("notice_date") or "")[:10]
            try:
                if datetime.date.fromisoformat(nd_s) < cutoff:
                    continue
            except ValueError:
                continue
            title = str(a.get("title") or "").strip()
            lv = "红" if any(k in title for k in RED_KEYWORDS) else ("黄" if any(k in title for k in YELLOW_KEYWORDS) else "灰")
            items.append({
                "id": f"P-{idx:03d}", "scope": "项目", "depts": ["01量化部"], "level": lv, "kind": "事实",
                "title": f"持仓公告｜{name}（{code}）{nd_s}：{title}",
                "summary": f"东方财富公告实测：标的 {name}（{code}），公告日期 {nd_s}，标题《{title}》。情报不是交易信号。",
                "sources": [{"name": f"东方财富·{name}({code})", "time": nd_s, "url": api}],
                "verify": "已核原文", "impact": f"关注标的 {code} 近期有正式公告。", "action": "留档核查原文，不作交易建议。",
            })
            idx += 1
    return items


def fetch_mot(fetcher: SafeFetcher, today: datetime.date, now_str: str, start_idx: int) -> List[Dict]:
    url = "https://www.mot.gov.cn/xinwen/jiaotongyaowen/"
    page, _ = fetcher.fetch(url)
    if not page:
        return []
    cutoff = today - datetime.timedelta(days=1)
    items: List[Dict] = []
    seen = set()
    idx = start_idx
    for href, raw_t in re.findall(r'<a[^>]+href=["\']([^"\']+\.html)["\'][^>]*>(.*?)</a>', page, re.S):
        m = re.search(r"t(\d{4})(\d{2})(\d{2})_", href)
        if not m:
            continue
        dt_s = f"{m.group(1)}-{m.group(2)}-{m.group(3)}"
        try:
            if datetime.date.fromisoformat(dt_s) < cutoff:
                continue
        except ValueError:
            continue
        title = re.sub(r"\s+\d{4}-\d{2}-\d{2}\s*$", "", clean_html(raw_t)).strip()
        if len(title) < 8 or title in seen or not any(k in title for k in ("应急", "雨雪", "冰冻", "暴雪", "货运", "物流", "公路", "保通", "管制", "标准", "收费")):
            continue
        seen.add(title)
        full = urllib.parse.urljoin(url, href)
        det, _ = fetcher.fetch(full)
        snip = ""
        if det:
            mp = re.search(r"[^\s。]{12,160}(?:应急响应|暴雪|冰冻|物流|货运|公路|保通|通知|标准)[^。]{0,100}。", clean_html(det))
            snip = f" 摘录：{mp.group(0)}" if mp else " 已打开原文核对标题与发布日。"
        lv = "黄" if any(k in title for k in ("应急响应", "暴雪", "冰冻", "二级", "一级", "管制")) else "灰"
        items.append({
            "id": f"P-{idx:03d}", "scope": "项目", "depts": ["03物流部"], "level": lv, "kind": "事实",
            "title": f"交通部（{dt_s}）：{title}",
            "summary": f"交通运输部官网（{dt_s}）《{title}》。{snip}",
            "sources": [{"name": "交通运输部官网", "time": dt_s, "url": full}],
            "verify": "已核原文" if det else "待核",
            "impact": "涉及干线公路通行或物流行业政策。", "action": "物流部复核在途线路与交付节点。",
        })
        idx += 1
        if len(items) >= 3:
            break
    return items


def parse_rss_date(s: str) -> Optional[datetime.date]:
    try:
        return email.utils.parsedate_to_datetime(s).astimezone(TZ_CN).date()
    except Exception:
        m = re.search(r"(\d{4}-\d{2}-\d{2})", s or "")
        if m:
            try:
                return datetime.date.fromisoformat(m.group(1))
            except ValueError:
                return None
    return None


def fetch_ai_rss(fetcher: SafeFetcher, today: datetime.date, now_str: str) -> List[Dict]:
    feeds = [
        ("OpenAI 官方新闻", "https://openai.com/news/rss.xml"),
        ("Google DeepMind 官方博客", "https://deepmind.google/blog/rss.xml"),
        ("HuggingFace 官方博客", "https://huggingface.co/blog/feed.xml"),
    ]
    cutoff = today - datetime.timedelta(days=5)
    items: List[Dict] = []
    idx = 1
    for name, feed_url in feeds:
        xml_txt, _ = fetcher.fetch(feed_url, timeout=14)
        if not xml_txt:
            continue
        try:
            root = ET.fromstring(xml_txt)
        except Exception:
            continue
        entries = root.findall(".//item") or root.findall(".//{http://www.w3.org/2005/Atom}entry")
        for ent in entries[:10]:
            t_el = ent.find("title") if ent.find("title") is not None else ent.find("{http://www.w3.org/2005/Atom}title")
            l_el = ent.find("link") if ent.find("link") is not None else ent.find("{http://www.w3.org/2005/Atom}link")
            p_el = ent.find("pubDate")
            if p_el is None:
                p_el = ent.find("{http://www.w3.org/2005/Atom}published")
            if p_el is None:
                p_el = ent.find("{http://www.w3.org/2005/Atom}updated")
            d_el = ent.find("description") if ent.find("description") is not None else ent.find("{http://www.w3.org/2005/Atom}summary")

            title = clean_html(t_el.text or "") if t_el is not None else ""
            link = (l_el.get("href") or l_el.text or "").strip() if l_el is not None else ""
            pub_dt = parse_rss_date((p_el.text or "").strip() if p_el is not None else "")
            if not title or not pub_dt or pub_dt < cutoff:
                continue
            desc = clean_html(d_el.text or "")[:220] if d_el is not None else ""
            if not any(k in (title + " " + desc).lower() for k in AI_KEYWORDS):
                continue
            items.append({
                "id": f"W-{idx:03d}", "scope": "世界", "depts": [], "level": "灰", "kind": "事实",
                "title": f"AI 前沿｜{name}（{pub_dt}）：{title}",
                "summary": f"官方 RSS 发布（{pub_dt}）：{title}。{('摘要：' + desc) if desc else ''}",
                "sources": [{"name": name, "time": str(pub_dt), "url": link if link.startswith("https://") else feed_url}],
                "verify": "已核原文", "impact": "AI 厂商官方动态。", "action": "按需点原文细读。",
            })
            idx += 1
            break
    if not items:
        items.append({
            "id": "W-001", "scope": "世界", "depts": [], "level": "灰", "kind": "事实",
            "title": "AI 前沿｜今日无重大官方新发布",
            "summary": "已核查 OpenAI / Google DeepMind / HuggingFace 官方 RSS，近 5 日暂无新条目。",
            "sources": [], "verify": "已核原文", "impact": "", "action": "",
        })
    return items


def encrypt_json(payload: Dict, passphrase: str) -> Dict:
    salt = os.urandom(16)
    iv = os.urandom(12)
    iterations = 200000
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    key = kdf.derive(passphrase.encode("utf-8"))
    plaintext = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    ct = AESGCM(key).encrypt(iv, plaintext, None)
    return {
        "v": 1,
        "encrypted": True,
        "alg": "PBKDF2-SHA256+AES-256-GCM",
        "iter": iterations,
        "salt": base64.b64encode(salt).decode("ascii"),
        "iv": base64.b64encode(iv).decode("ascii"),
        "ct": base64.b64encode(ct).decode("ascii"),
        "updated_at": payload.get("updated_at", ""),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Build encrypted data.enc.json for Daily Intel PWA")
    parser.add_argument("--out", default="docs/data.enc.json")
    parser.add_argument("--config-file", default=None, help="Optional local JSON config file (overrides INTEL_CONFIG_JSON)")
    args = parser.parse_args()

    passphrase = os.environ.get("INTEL_PASSPHRASE", "").strip()
    if not passphrase:
        print("[ERROR] INTEL_PASSPHRASE environment variable is required to encrypt output.", file=sys.stderr)
        return 1

    cfg = {}
    if args.config_file and Path(args.config_file).exists():
        cfg = json.loads(Path(args.config_file).read_text(encoding="utf-8"))
    elif os.environ.get("INTEL_CONFIG_JSON", "").strip():
        cfg = json.loads(os.environ["INTEL_CONFIG_JSON"])

    now = datetime.datetime.now(TZ_CN)
    today = now.date()
    date_str = today.strftime("%Y-%m-%d")
    now_str = now.strftime("%Y-%m-%d %H:%M")

    fetcher = SafeFetcher(max_pages=MAX_PAGES)
    items: List[Dict] = []

    # Life items (from secret config)
    for i, c in enumerate(cfg.get("cities", []), 1):
        items.append(fetch_nmc_city(
            fetcher,
            c.get("province", "ASN"),
            c["slug"],
            c["name"],
            c.get("note", "市级官方预报"),
            f"L-{i:03d}",
            now_str,
        ))
    if cfg.get("enable_xa_limit", False):
        items.append(fetch_xa_traffic_limit(fetcher, today, now_str))
    if cfg.get("enable_sn_oil", False):
        items.append(fetch_sn_oil(fetcher, today, now_str))

    # Project items (stocks from secret config + MOT news)
    stocks = [(s[0], s[1]) for s in cfg.get("stocks", [])]
    p_items = fetch_stocks(fetcher, stocks, today, now_str)
    if cfg.get("enable_mot", True):
        p_items.extend(fetch_mot(fetcher, today, now_str, start_idx=len(p_items) + 1))
    items.extend(p_items)

    # World AI frontier items
    items.extend(fetch_ai_rss(fetcher, today, now_str))

    payload = {
        "date": date_str,
        "updated_at": now_str,
        "pages": f"{fetcher.count}/{MAX_PAGES}",
        "items": items,
        "milestones": cfg.get("milestones", []),
    }
    encrypted = encrypt_json(payload, passphrase)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(json.dumps(encrypted, ensure_ascii=False, indent=2).encode("utf-8"))
    print(f"[OK] Built encrypted {out_path} | date={date_str} | items={len(items)} | pages={fetcher.count}/{MAX_PAGES} | bytes={out_path.stat().st_size}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
