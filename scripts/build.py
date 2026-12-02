#!/usr/bin/env python3
"""Validate, render, summarize and log the list. Python 3.9+, stdlib only."""

import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
import html
import json
from pathlib import Path
import re
import sys
import unicodedata
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parent.parent
YEARS = (2025, 2026, 2027)
REPO = "farewellIamLoser/awesome-graph-security"
STATUSES = {"official", "dagger", "under_review"}
ARXIV_RE = re.compile(r"https://arxiv\.org/abs/\d{4}\.\d{4,5}(?:v[1-9]\d*)?\Z")
CJK_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\U00020000-\U000323af]")
TOPICS = (
    ("adv-attack", "⚔️", "Adversarial Attacks (Evasion & Poisoning)", "对抗攻击（逃逸与投毒）"),
    ("robustness", "🛡️", "Adversarial Robustness & Defenses", "对抗鲁棒性与防御"),
    ("certified", "📐", "Certified Robustness", "认证鲁棒性"),
    ("backdoor", "🚪", "Backdoor Attacks & Defenses", "后门攻击与防御"),
    ("privacy-attack", "🔍", "Privacy Attacks: Membership, Attribute & Link Inference, Reconstruction", "隐私攻击：成员、属性与链接推断及重构"),
    ("model-stealing", "🥷", "Model Extraction & Stealing", "模型窃取"),
    ("private-learning", "🔐", "Differential Privacy, Federated & Private Graph Analytics", "差分隐私、联邦图学习与隐私图分析"),
    ("unlearning", "🧹", "Graph Unlearning", "图遗忘"),
    ("ip-protection", "💧", "Watermarking, Fingerprinting & IP Protection", "水印、指纹与知识产权保护"),
    ("kg-rag", "🕸️", "Knowledge Graph & Graph RAG Security", "知识图谱与 Graph RAG 安全"),
)
TOPIC_KEYS = {topic[0] for topic in TOPICS}
AREAS_ZH = {
    "Machine Learning": "机器学习",
    "Data Mining & Web": "数据挖掘与 Web",
    "Artificial Intelligence": "人工智能",
    "NLP": "自然语言处理",
    "Security & Privacy": "安全与隐私",
    "Databases": "数据库",
}
# All five repo pages returned HTTP 200 via curl on 2026-12-02.
# This is fixed template content: rendering never makes network requests.
RELATED = (
    ("Graph Adversarial Learning Literature", "图对抗学习文献", "safe-graph/graph-adversarial-learning-literature"),
    ("Awesome Graph Attack Papers", "图攻击论文精选", "ChandlerBang/awesome-graph-attack-papers"),
    ("DeepRobust", "DeepRobust 鲁棒性工具库", "DSE-MSU/DeepRobust"),
    ("Backdoor Learning Resources", "后门学习资源", "THUYimingLi/backdoor-learning-resources"),
    ("Awesome Machine Unlearning", "机器遗忘资源精选", "tamlhp/awesome-machine-unlearning"),
)


def is_https_url(value):
    """Syntactic URL validation; acceptance/provenance needs human verification."""
    if not isinstance(value, str) or not value.startswith("https://"):
        return False
    if any(ch.isspace() or ord(ch) < 32 for ch in value) or "\\" in value:
        return False
    try:
        parts = urlsplit(value)
        return bool(parts.hostname and parts.port != 0 and not parts.username
                    and not parts.password)
    except ValueError:
        return False


def normalized_title(title):
    """NFKC + casefold, ignoring punctuation and whitespace (also within a file)."""
    return "".join(ch for ch in unicodedata.normalize("NFKC", title).casefold()
                   if ch.isalnum())


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key: {!r}".format(key))
        result[key] = value
    return result


def read_json(path, errors):
    try:
        return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
    except (OSError, UnicodeError, ValueError) as exc:
        errors.append("{}: {}".format(path, exc))
        return None


def nonempty_string(value):
    return isinstance(value, str) and bool(value.strip())


def check_string(obj, field, location, errors, empty=False):
    value = obj.get(field)
    if not isinstance(value, str) or (not empty and not value.strip()):
        errors.append("{}: '{}' must be {}string".format(
            location, field, "a " if empty else "a non-empty "))
        return False
    return True


def check_url(value, location, errors):
    if not is_https_url(value):
        errors.append("{}: expected an absolute https:// URL".format(location))


def check_date(value, fmt, location, errors):
    try:
        if not isinstance(value, str) or datetime.strptime(value, fmt).strftime(fmt) != value:
            raise ValueError()
    except ValueError:
        errors.append("{}: expected a valid {} date/time".format(location, fmt))


def load_catalog(data_dir):
    """Return (venues, conference records, changelog, errors), without side effects."""
    errors = []
    venues = read_json(data_dir / "venues.json", errors)
    if not isinstance(venues, list):
        if venues is not None:
            errors.append("venues.json: expected an ordered JSON array")
        venues = []
    seen_keys = set()
    for index, venue in enumerate(venues):
        location = "venues.json[{}]".format(index)
        if not isinstance(venue, dict):
            errors.append(location + ": expected an object")
            continue
        for field in ("key", "chip", "name", "area"):
            check_string(venue, field, location, errors)
        key = venue.get("key")
        if isinstance(key, str):
            if not re.fullmatch(r"[A-Za-z][A-Za-z0-9]*", key):
                errors.append(location + ": key must contain only ASCII letters/digits")
            if key in seen_keys:
                errors.append(location + ": duplicate venue key " + key)
            seen_keys.add(key)
    if not venues:
        errors.append("venues.json: registry must not be empty")

    changelog = read_json(data_dir / "changelog.json", errors)
    if not isinstance(changelog, list):
        errors.append("changelog.json: expected a JSON array")
        changelog = []
    for index, entry in enumerate(changelog):
        location = "changelog.json[{}]".format(index)
        if not isinstance(entry, dict):
            errors.append(location + ": expected an object")
            continue
        for field in ("time", "en", "zh"):
            check_string(entry, field, location, errors)
        check_date(entry.get("time"), "%Y-%m-%d %H:%M", location + ".time", errors)

    conferences = []
    seen_titles = {}
    for path in sorted(data_dir.glob("*-*.json")):
        record = read_json(path, errors)
        if not isinstance(record, dict):
            errors.append(path.name + ": expected a conference object")
            continue
        location = path.name
        for field in ("venue", "edition", "checked_on"):
            check_string(record, field, location, errors)
        check_string(record, "notes", location, errors, empty=True)
        venue = record.get("venue")
        year = record.get("year")
        if not isinstance(venue, str) or venue not in seen_keys:
            errors.append(location + ": unknown venue key {!r}".format(venue))
        if type(year) is not int or year not in YEARS:
            errors.append(location + ": year must be one of {}".format(YEARS))
        if path.name != "{}-{}.json".format(venue, year):
            errors.append(location + ": filename must match venue/year: {}-{}.json".format(venue, year))
        check_date(record.get("checked_on"), "%Y-%m-%d", location + ".checked_on", errors)
        sources = record.get("sources")
        if not isinstance(sources, list):
            errors.append(location + ": 'sources' must be an array of https:// URLs")
        else:
            for index, source in enumerate(sources):
                check_url(source, location + ".sources[{}]".format(index), errors)
        papers = record.get("papers")
        if not isinstance(papers, list):
            errors.append(location + ": 'papers' must be an array")
            continue
        conferences.append(record)
        for index, paper in enumerate(papers):
            where = "{}.papers[{}]".format(location, index)
            if not isinstance(paper, dict):
                errors.append(where + ": expected an object")
                continue
            for field in ("title", "status", "topic", "idea_en", "idea_zh", "paper", "evidence"):
                check_string(paper, field, where, errors)
            authors = paper.get("authors")
            if not isinstance(authors, list) or not authors or not all(nonempty_string(a) for a in authors):
                errors.append(where + ": 'authors' must be a non-empty array of non-empty full names")
            for field in ("tag", "track", "arxiv", "code"):
                if field in paper:
                    check_string(paper, field, where, errors)
            if not isinstance(paper.get("status"), str) or paper["status"] not in STATUSES:
                errors.append(where + ": status must be official, dagger or under_review")
            if not isinstance(paper.get("topic"), str) or paper["topic"] not in TOPIC_KEYS:
                errors.append(where + ": unknown topic {!r}".format(paper.get("topic")))
            for field, limit in (("idea_en", 220), ("idea_zh", 110)):
                value = paper.get(field)
                if isinstance(value, str) and len(value) > limit:
                    errors.append(where + ": {} is {} characters; maximum {}".format(field, len(value), limit))
            if isinstance(paper.get("idea_zh"), str) and not CJK_RE.search(paper["idea_zh"]):
                errors.append(where + ": idea_zh must contain CJK characters")
            for field in ("paper", "evidence", "arxiv", "code"):
                if field in paper:
                    check_url(paper[field], where + "." + field, errors)
            if "arxiv" in paper and (not isinstance(paper["arxiv"], str) or not ARXIV_RE.fullmatch(paper["arxiv"])):
                errors.append(where + ": arxiv must be https://arxiv.org/abs/YYMM.NNNN[N] (optional vN)")
            if nonempty_string(paper.get("title")):
                norm = normalized_title(paper["title"])
                if not norm:
                    errors.append(where + ": title must contain letters or digits")
                elif norm in seen_titles:
                    errors.append(where + ": duplicate normalized title; first at " + seen_titles[norm])
                else:
                    seen_titles[norm] = where
    return venues, conferences, changelog, errors


def text(value):
    """Literal, single-line Markdown text, safe inside a GFM table and HTML."""
    value = html.escape(" ".join(value.split()), quote=False).replace("\\", "\\\\")
    for char in ("|", "`", "*", "_", "[", "]"):
        value = value.replace(char, "\\" + char)
    return value


def link_url(url):
    # Keep query strings intact but prevent table/link delimiters from breaking Markdown.
    for old, new in (("|", "%7C"), ("(", "%28"), (")", "%29"), ("<", "%3C"), (">", "%3E")):
        url = url.replace(old, new)
    return url


def paper_row(paper, venue, year, zh):
    chip = text(venue["chip"])
    if venue["key"] in ("ACL", "EMNLP") and paper.get("track") == "Findings":
        chip += " Findings"
    if paper["status"] == "under_review":
        publication = "{}<br><sup>{} {}</sup>".format("在审" if zh else "Under Review", chip, year)
    else:
        publication = "{}{}<br><sup>{}</sup>".format(
            chip, "<sup>†</sup>" if paper["status"] == "dagger" else "", year)
    title = text(paper["title"])
    if paper.get("tag"):
        tag = " ".join(paper["tag"].split()).replace("|", "\\|")
        delimiter = "`" * (1 + max((len(run) for run in re.findall(r"`+", tag)), default=0))
        padding = " " if tag.startswith("`") or tag.endswith("`") else ""
        title += " " + delimiter + padding + tag + padding + delimiter
    authors = ", ".join(text(author) for author in paper["authors"][:6])
    if len(paper["authors"]) > 6:
        authors += ", et al."
    title += " <br> <sup><sub>*{}*</sub></sup>".format(authors)
    labels = (("paper", "论文" if zh else "Paper"), ("arxiv", "arXiv"), ("code", "代码" if zh else "Code"))
    links = "\\|".join("[{}]({})".format(label, link_url(paper[field]))
                        for field, label in labels if paper.get(field))
    return "| {} | {} | {} | {} |".format(
        publication, title, text(paper["idea_zh" if zh else "idea_en"]), links)


def header(total, zh):
    description = ("图学习与图神经网络安全和隐私的论文精选列表" if zh else
                   "A curated list of papers on the security and privacy of graph learning and graph neural networks")
    language = ('<a href="README.md">English</a> · <b>简体中文</b>' if zh else
                '<b>English</b> · <a href="README.zh-CN.md">简体中文</a>')
    subtitle = "\n  <p><b>图学习安全与隐私</b></p>" if zh else ""
    return '''<!-- Generated by scripts/build.py render; edit data/ or the script, not this file. -->
<div align="center">
  <h1>Awesome Graph Security</h1>{subtitle}
  <p>{description}</p>
  <p>{language}</p>
  <p>
    <a href="https://github.com/sindresorhus/awesome"><img src="https://awesome.re/badge.svg" alt="Awesome"></a>
  </p>
  <p>
    <a href="https://github.com/{repo}/stargazers"><img src="https://img.shields.io/github/stars/{repo}?style=flat&color=yellow" alt="Stars"></a>
    <a href="https://github.com/{repo}/commits/main"><img src="https://img.shields.io/github/last-commit/{repo}?style=flat" alt="Last commit"></a>
    <a href="https://github.com/{repo}/pulls"><img src="https://img.shields.io/badge/PRs-welcome-brightgreen?style=flat" alt="PRs welcome"></a>
    <img src="https://img.shields.io/badge/papers-{total}-blue?style=flat" alt="Papers">
  </p>
</div>'''.format(subtitle=subtitle, description=description, language=language, repo=REPO, total=total)


INTRO_EN = """> A curated list of papers on **security and privacy of graph learning / graph neural networks**. Scope:
> - Adversarial attacks (evasion & poisoning) and robustness / defenses
> - Certified robustness
> - GNN backdoor attacks & defenses
> - Membership, attribute and link inference, and reconstruction
> - Model extraction & stealing
> - Differential privacy, federated graph learning and private graph analytics
> - Graph unlearning
> - Watermarking, fingerprinting and IP protection
> - Knowledge graph & Graph RAG poisoning and security
>
> **Out of scope:** using graph learning as a tool for security applications (e.g. GNN-based malware, fraud or intrusion detection), unless the paper attacks or defends that graph model itself.
>
> **Legend:** `†` = venue taken only from the authors' arXiv comment or Semantic Scholar, not yet found in the official proceedings; **Under Review** = under review on OpenReview. **Paper** = official proceedings page (or the attribution / submission page for provisional entries); **arXiv** = preprint; **Code** = official code only. Titles, authors and venues stay in English; a title's optional `Tag` is a short method name.
>
> **Coverage:** 2025, 2026 and announced 2027 editions of the venues below. Accepted venues are verified against official proceedings or official accepted-paper pages; `†` entries are explicitly unverified exceptions. ICLR 2027 decisions are not out yet; its under-review submissions are not tracked systematically. Counts include all three statuses. A missing conference file is not a claim that no matching papers exist.
>
> Missing a paper? Open an issue or PR (see [CONTRIBUTING.md](CONTRIBUTING.md))."""

INTRO_ZH = """> 一份关于**图学习 / 图神经网络安全与隐私**（图的攻防）的论文精选列表，涵盖：
> - 对抗攻击（逃逸与投毒）、鲁棒性与防御
> - 认证鲁棒性
> - GNN 后门攻击与防御
> - 成员、属性与链接推断及重构
> - 模型提取与窃取
> - 差分隐私、联邦图学习与隐私图分析
> - 图遗忘
> - 水印、指纹与知识产权保护
> - 知识图谱与 Graph RAG 投毒及安全
>
> **不在范围内**：仅将图学习用于安全应用（例如基于 GNN 的恶意软件、欺诈或入侵检测），除非论文攻击或防御的对象就是该图模型本身。
>
> **图例**：`†` = 会议信息仅来自作者的 arXiv 备注或 Semantic Scholar，尚未在官方论文集中找到；**在审** = 在 OpenReview 上审稿中。**论文** = 官方论文集页面（暂定条目则为归属来源 / 投稿页面）；**arXiv** = 预印本；**代码** = 仅限官方代码。标题、作者和会议名保留英文；标题后可选的 `Tag` 为简短方法名。
>
> **覆盖范围**：下表所列会议的 2025、2026 及已公布的 2027 届次。录用会议信息以官方论文集或官方录用列表核验；`†` 条目是明确标注的未核验例外。ICLR 2027 尚未公布录用结果，暂不系统收录其在审投稿。计数包含全部三种状态。缺少会议文件并不表示该届没有相关论文。
>
> 发现遗漏？欢迎提交 issue 或 PR，详见 [CONTRIBUTING.md](CONTRIBUTING.md)。"""


def render_document(venues, conferences, changelog, zh=False):
    venue_map = {venue["key"]: venue for venue in venues}
    venue_order = {venue["key"]: index for index, venue in enumerate(venues)}
    counts = {(record["venue"], record["year"]): len(record["papers"]) for record in conferences}
    rows = [(record["year"], record["venue"], paper) for record in conferences for paper in record["papers"]]
    rows.sort(key=lambda row: (-row[0], venue_order[row[1]], row[2]["title"].casefold(), row[2]["title"]))
    chunks = [header(len(rows), zh), INTRO_ZH if zh else INTRO_EN]
    log_title = "📢 更新日志（北京时间）" if zh else "📢 Update Log (Beijing Time, UTC+8)"
    log_lines = ["<details open>", '<summary><h3 id="update-log">{}</h3></summary>'.format(log_title), ""]
    # Reverse insertion order resolves entries with the same minute (newest appended first).
    entries = sorted(enumerate(changelog), key=lambda item: (item[1]["time"], item[0]), reverse=True)
    log_lines.extend("- {} · {}".format(entry["time"], text(entry["zh" if zh else "en"])) for _, entry in entries)
    if not entries:
        log_lines.append("- _暂无更新。_" if zh else "- _No updates yet._")
    log_lines.extend(("", "</details>"))
    chunks.append("\n".join(log_lines))

    toc = ["## 📋 " + ("目录" if zh else "Table of Contents"),
           "- [{}](#coverage)".format("会议覆盖情况" if zh else "Coverage by Venue")]
    toc.extend("- [{}](#{})".format(topic[3] if zh else topic[2], topic[0]) for topic in TOPICS)
    toc.extend(("- [{}](#related-lists)".format("相关 Awesome 列表" if zh else "Related Awesome Lists"),
                "- [{}](#contributing)".format("参与贡献" if zh else "Contributing")))
    chunks.append("\n".join(toc))

    coverage = ['<h2 id="coverage">📊 {}</h2>'.format("会议覆盖情况" if zh else "Coverage by Venue"), "",
                "| {} | {} | 2025 | 2026 | 2027 |".format("领域" if zh else "Area", "会议" if zh else "Venue"),
                "| :--- | :--- | :---: | :---: | :---: |"]
    previous_area = None
    for venue in venues:
        area = venue["area"]
        label = AREAS_ZH.get(area, area) if zh else area
        cells = [str(counts[(venue["key"], year)]) if (venue["key"], year) in counts else "—" for year in YEARS]
        coverage.append("| {} | {} — <sub>{}</sub> | {} |".format(
            text(label) if area != previous_area else "", text(venue["chip"]), text(venue["name"]), " | ".join(cells)))
        previous_area = area
    totals = [str(sum(count for (key, y), count in counts.items() if y == year)) for year in YEARS]
    coverage.append("| **{}** | **{}** | {} |".format("合计" if zh else "Total", len(rows), " | ".join(totals)))
    coverage.extend(("", "`—` = 尚未收录或尚未公布；`0` = 已核查，无相关论文。" if zh else
                     "`—` = not yet included or not yet announced; `0` = checked, no matching papers."))
    chunks.append("\n".join(coverage))

    for key, emoji, en, cn in TOPICS:
        selected = [(year, venue, paper) for year, venue, paper in rows if paper["topic"] == key]
        section = ["<details open>", '<summary><h2 id="{}">{} {} ({})</h2></summary>'.format(
            key, emoji, html.escape(cn if zh else en, quote=False), len(selected)), ""]
        if selected:
            section.extend(("| **发表** | **标题** | **核心思路** | **链接** |" if zh else
                            "| **Pub.** | **Title** | **Key Idea** | **Links** |",
                            "| :------: | :----------------------------------------------------------- | :----------------------------------------- | :------: |"))
            section.extend(paper_row(paper, venue_map[venue], year, zh) for year, venue, paper in selected)
        else:
            section.append("_暂无论文。_" if zh else "_No papers yet._")
        section.extend(("", "</details>"))
        chunks.append("\n".join(section))

    related = ['<h2 id="related-lists">📎 {}</h2>'.format("相关 Awesome 列表" if zh else "Related Awesome Lists"), ""]
    related.extend("- [{}](https://github.com/{})".format(cn if zh else en, repo) for en, cn, repo in RELATED)
    chunks.append("\n".join(related))
    chunks.append('<h2 id="contributing">🤝 {}</h2>\n\n{}'.format(
        "参与贡献" if zh else "Contributing",
        "欢迎贡献！请先阅读 [CONTRIBUTING.md](CONTRIBUTING.md)，修改 JSON 数据后生成两个语言版本，再提交 PR；也可提交包含论文链接的 issue。" if zh else
        "Contributions are welcome! Read [CONTRIBUTING.md](CONTRIBUTING.md), edit the JSON data and regenerate both READMEs, then open a PR; or open an issue with the paper link."))
    chunks.append('<h2 id="star-history">⭐ {}</h2>\n\n[![Star History Chart](https://api.star-history.com/svg?repos={}&type=date&legend=top-left)](https://www.star-history.com/#{}&type=date&legend=top-left)'.format(
        "Star 历史" if zh else "Star History", REPO, REPO))
    return "\n\n\n---\n\n\n".join(chunks) + "\n"


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def add_log(args, venues, conferences, changelog, parser):
    venue_mode = args.venue is not None or args.year is not None
    free_mode = args.en is not None or args.zh is not None
    if venue_mode == free_mode:
        parser.error("log requires either --venue KEY --year YYYY, or --en TEXT --zh TEXT")
    if free_mode:
        if not nonempty_string(args.en) or not nonempty_string(args.zh):
            parser.error("free-form log requires non-empty --en and --zh")
        if args.note_en is not None or args.note_zh is not None:
            parser.error("--note-en/--note-zh are only for venue/year log entries")
        en, zh = args.en.strip(), args.zh.strip()
    else:
        if args.venue is None or args.year is None:
            parser.error("provide both --venue and --year")
        venue_map = {venue["key"]: venue for venue in venues}
        if args.venue not in venue_map or args.year not in YEARS:
            parser.error("unknown venue or untracked year")
        record = next((record for record in conferences if record["venue"] == args.venue and record["year"] == args.year), None)
        if record is None:
            parser.error("conference file does not exist: {}-{}.json".format(args.venue, args.year))
        chip, n = venue_map[args.venue]["chip"], len(record["papers"])
        if n:
            en = "Added {} {} ({} {})".format(chip, args.year, n, "paper" if n == 1 else "papers")
            zh = "新增 {} {}（{} 篇）".format(chip, args.year, n)
        else:
            en = "Checked {} {}: no matching papers".format(chip, args.year)
            zh = "核查 {} {}：无相关论文".format(chip, args.year)
        if args.note_en:
            en += " · " + args.note_en.strip()
        if args.note_zh:
            zh += " · " + args.note_zh.strip()
    now = datetime.now(timezone.utc).astimezone(timezone(timedelta(hours=8)))
    entry = {"time": now.strftime("%Y-%m-%d %H:%M"), "en": en, "zh": zh}
    changelog.append(entry)
    write_json(args.data_dir / "changelog.json", changelog)
    print("{} · {}\n{} · {}".format(entry["time"], en, entry["time"], zh))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=ROOT / "data", help="JSON directory (default: repository data/)")
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("validate", "render", "log", "stats"):
        sub = commands.add_parser(command)
        # Accept the option before OR after the subcommand without overwriting it.
        sub.add_argument("--data-dir", type=Path, default=argparse.SUPPRESS, help="JSON directory")
        if command == "render":
            sub.add_argument("--out-dir", type=Path, default=ROOT, help="README output directory")
        elif command == "log":
            sub.add_argument("--venue")
            sub.add_argument("--year", type=int)
            sub.add_argument("--note-en")
            sub.add_argument("--note-zh")
            sub.add_argument("--en")
            sub.add_argument("--zh")
    args = parser.parse_args(argv)
    venues, conferences, changelog, errors = load_catalog(args.data_dir)
    if errors:
        print("Validation FAILED ({} error{}):".format(len(errors), "" if len(errors) == 1 else "s"), file=sys.stderr)
        for error in errors:
            print("  - " + error, file=sys.stderr)
        return 1
    total = sum(len(record["papers"]) for record in conferences)
    if args.command == "validate":
        print("Validation OK: {} venues, {} conference files, {} papers, {} changelog entries.".format(
            len(venues), len(conferences), total, len(changelog)))
    elif args.command == "render":
        args.out_dir.mkdir(parents=True, exist_ok=True)
        for name, zh in (("README.md", False), ("README.zh-CN.md", True)):
            path = args.out_dir / name
            path.write_text(render_document(venues, conferences, changelog, zh), encoding="utf-8")
            print("Rendered {} ({} papers)".format(path, total))
    elif args.command == "stats":
        counts = {(record["venue"], record["year"]): len(record["papers"]) for record in conferences}
        print("Venue / year (— = no conference file)")
        print("{:<14} {:>6} {:>6} {:>6}".format("Venue", *YEARS))
        for venue in venues:
            print("{:<14} {:>6} {:>6} {:>6}".format(venue["chip"], *(counts.get((venue["key"], year), "—") for year in YEARS)))
        print("{:<14} {:>6} {:>6} {:>6}".format("Total", *(sum(n for (v, y), n in counts.items() if y == year) for year in YEARS)))
        topics = Counter(paper["topic"] for record in conferences for paper in record["papers"])
        print("\nPer topic")
        for key, _, name, _ in TOPICS:
            print("{:<17} {:>4}  {}".format(key, topics[key], name))
        print("\nTotal: {} papers in {} conference files".format(total, len(conferences)))
    else:
        add_log(args, venues, conferences, changelog, parser)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except OSError as exc:
        print("I/O error: {}".format(exc), file=sys.stderr)
        sys.exit(1)
