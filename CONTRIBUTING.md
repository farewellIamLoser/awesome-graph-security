# Contributing

Thanks for helping improve **Awesome Graph Security**! Missing papers, broken links,
better bilingual Key Ideas and updated acceptance evidence are all welcome.

## How to contribute

1. Edit or add `data/<KEY>-<YEAR>.json`, using a venue key from `data/venues.json`.
   Keep one file per conference-year, including all relevant tracks in that file.
2. Put each paper in exactly one topic. Store the complete official title and author
   list; the generator displays at most six authors followed by `et al.`.
3. Write one sentence explaining the mechanism in **both English and Simplified
   Chinese**. Explain what is attacked, protected or measured, not just the task name.
4. Validate and regenerate both READMEs (Python 3.9+, **stdlib only**, no installation):

   ```sh
   python3 scripts/build.py validate && python3 scripts/build.py render
   python3 scripts/build.py stats
   python3 scripts/check_links.py data/KDD-2025.json
   ```

5. When a conference-year has been checked, record the update and render again:

   ```sh
   python3 scripts/build.py log --venue KDD --year 2025
   # Optional bilingual context:
   python3 scripts/build.py log --venue KDD --year 2025 --note-en "Research track" --note-zh "研究轨道"
   # Or a free-form bilingual entry:
   python3 scripts/build.py log --en "Corrected official code links" --zh "修正官方代码链接"
   python3 scripts/build.py render
   ```

6. Open a PR containing the data and regenerated READMEs. **Do not edit generated
   paper tables by hand.** Alternatively, open an issue with the paper link and any
   official acceptance / code links; a maintainer can add the entry.

`log` appends a timestamp computed from UTC in **Beijing time (UTC+8)**, independent
of your system timezone. It counts papers in the existing conference file, including
provisional entries. For an empty file it records “Checked …: no matching papers”,
not “Added …”. It does not render automatically.

## Scope

Include papers that attack, defend or study the security/privacy of **graph
learning or graph neural networks**: evasion and poisoning, robustness and certified
defenses, backdoors, inference/reconstruction, model stealing, private/federated graph
learning and analytics, unlearning, watermarking/fingerprinting, and knowledge graph
or Graph RAG security/poisoning.

**Exclude** papers that merely use graph learning as a security application tool,
such as GNN-based malware, fraud or intrusion detection, unless the paper attacks or
defends that graph model itself. A security-themed dataset alone is not sufficient.

## Data format

All JSON is **UTF-8**, two-space indentation, with literal Unicode (Python:
`json.dumps(value, ensure_ascii=False, indent=2) + "\n"`). Omit unused optional
fields rather than storing `null` or empty URL strings.

### Venue registry and tracked editions

`data/venues.json` is an **ordered array** of objects with `key`, `chip`, `name`
and `area`. Its order controls both the coverage table and within-year sorting.
`key` is case-sensitive and used in filenames, while `chip` is displayed:
for example, `SP` → `S&P`, `USENIXSec` → `USENIX Sec`, `LoG` → `LoG`.
Full names and area groups are stored in the registry.

Tracked years are **2025, 2026 and 2027**. Only add an announced edition; a column
for 2027 does not imply that every venue has announced its 2027 edition. No
conference file means `—` (not yet included or not yet announced); an existing file
with `papers: []` means `0` (checked, no matching papers). Do not manufacture empty
files for unchecked editions. Counts include `official`, `dagger` and `under_review`.

### Conference object: `data/<KEY>-<YEAR>.json`

| Field | Required | Meaning |
| :--- | :---: | :--- |
| `venue` | Yes | Exact registry key, e.g. `KDD`. |
| `year` | Yes | Integer `2025`, `2026` or `2027`; filename must match venue/year. |
| `edition` | Yes | Edition and, if known, location, e.g. `KDD 2025, Toronto`. |
| `checked_on` | Yes | Actual verification date, `YYYY-MM-DD`. |
| `sources` | Yes | Array of official enumeration / verification URLs (`https://`). Record the pages you checked, even if no papers match. |
| `notes` | Yes | Free text; may be empty. Explain unreachable sources, scope/track limitations and provisional venue attribution. |
| `papers` | Yes | Array of paper objects; an empty array is allowed after checking. |

### Paper object

| Field | Required | Meaning |
| :--- | :---: | :--- |
| `title` | Yes | Complete official title; do not translate it. |
| `authors` | Yes | Non-empty array of complete author names, in official order; no pre-truncation or `et al.` in the data. |
| `tag` | No | Short method name, displayed as an inline code tag after the title. |
| `status` | Yes | Exactly `official`, `dagger` or `under_review`; see rules below. |
| `track` | No | Track, e.g. `Research`, `ADS`, `Short`; metadata, not a separate table column. |
| `topic` | Yes | Exactly one key from the topic list below. |
| `idea_en` | Yes | One sentence, at most **220 characters**. |
| `idea_zh` | Yes | One Chinese sentence, at most **110 characters**, containing CJK characters. |
| `paper` | Yes | Official proceedings URL for accepted papers: DOI / OpenReview / PMLR / USENIX / NDSS / IJCAI / ACL Anthology / PVLDB / AAAI, etc. For provisional entries use the attribution/submission page, never invent a proceedings URL. |
| `arxiv` | No | `https://arxiv.org/abs/YYMM.NNNN` or `YYMM.NNNNN`; an optional version suffix such as `v2` is allowed. |
| `code` | No | Official author/project code URL, not a third-party reimplementation. Omit if unreleased or not found. |
| `evidence` | Yes | Official page listing the paper as accepted (may equal `paper`). For provisional entries see the status exceptions below. |

Keep titles, authors, venue names and method tags in English in both READMEs. Only
headings, prose, link labels and the Key Idea are translated. Literal `|` in text is
escaped by the generator; do not manually insert Markdown table rows into JSON.
Length limits count Unicode characters, including punctuation and spaces.

### Topics (display order)

1. `adv-attack` — Adversarial Attacks (Evasion & Poisoning)
2. `robustness` — Adversarial Robustness & Defenses
3. `certified` — Certified Robustness
4. `backdoor` — Backdoor Attacks & Defenses
5. `privacy-attack` — Privacy Attacks: Membership, Attribute & Link Inference, Reconstruction
6. `model-stealing` — Model Extraction & Stealing
7. `private-learning` — Differential Privacy, Federated & Private Graph Analytics
8. `unlearning` — Graph Unlearning
9. `ip-protection` — Watermarking, Fingerprinting & IP Protection
10. `kg-rag` — Knowledge Graph & Graph RAG Security

Choose the most specific main contribution; do not duplicate a paper across topics
or conference files. The validator normalizes Unicode (NFKC), case, punctuation and
whitespace to detect duplicate titles across the entire dataset.

## Venue and status rules

- **Official proceedings first (`official`).** Verify title, author order, venue,
  edition, track and acceptance against official proceedings or an official
  accepted-paper page. Store that evidence URL; a working preprint alone is not
  evidence of acceptance. A DOI that redirects to the official publisher is fine.
- **Provisional attribution (`dagger`, displayed `†`).** Only use this when the venue
  is stated in the **authors' arXiv comment or Semantic Scholar** but the paper has
  not yet been found in official proceedings. Record the attribution URL in
  `sources` and `evidence`, and explain the missing official confirmation in
  `notes`. This is an explicit exception to official acceptance evidence, not a
  confirmed acceptance. Replace it with official evidence and change the status
  when available.
- **Under review (`under_review`).** Only for a submission actually under review
  on **OpenReview**; use its OpenReview forum as `paper` / `evidence` and record the
  venue-year of submission. It is not accepted. The chip reads, for example,
  `Under Review` / `ICLR 2027` (Chinese: `在审` / `ICLR 2027`). ICLR 2027 decisions
  are not out yet and its under-review submissions are **not tracked systematically**.
- Do not infer acceptance from a code repo, an arXiv title or a third-party search
  snippet. An unreachable official page is a verification limitation: record it
  in `notes`, do not silently promote a provisional entry.

Validation checks structure and URL syntax, **not** the truth of acceptance,
official-code provenance, scope or the quality of a Key Idea. These require review.

## Link checker

```sh
python3 scripts/check_links.py data/KDD-2025.json data/ICLR-2026.json
```

The checker deduplicates URLs, follows redirects and uses eight threads and a
30-second request timeout by default (`--workers` and `--timeout` are configurable).
It prints `OK`, `CHALLENGE` or `FAIL` for each unique URL with its reference count.
Known publisher bot-protection responses and challenge markers are reported as
`CHALLENGE`, **never solved or bypassed**. Only failures (including malformed input)
make the exit status nonzero. A challenge is not proof that a link is healthy;
check it manually if necessary. arXiv uses HEAD first to avoid slow downloads,
then the export API to confirm the exact identifier if HEAD fails; challenge
responses stop that check rather than triggering a bypass attempt.

## Isolated fixtures / deterministic generation

All build subcommands accept `--data-dir` before or after the subcommand. `render`
also accepts `--out-dir`. A fixture directory must have its own `venues.json`,
`changelog.json` and conference JSON files:

```sh
python3 scripts/build.py validate --data-dir work/test/data
python3 scripts/build.py render --data-dir work/test/data --out-dir work/test/out
python3 scripts/build.py stats --data-dir work/test/data
```

Keep fake papers in ignored `work/test/`, **never in `data/`**. Rendering performs
no network requests and adds no timestamps. Rows sort by year descending, registry
venue order, then title (case-insensitive, with a literal-title tie break). Update
fixed prose, topic headings or related lists in `scripts/build.py`; verify a new
related GitHub repo page with `curl` (HTTP 200) before adding it.

## Checklist

- [ ] The work studies the security/privacy of the graph model itself, within scope.
- [ ] The conference edition is announced and the file uses a registered key/year.
- [ ] Official title, full author list, track and acceptance evidence are accurate.
- [ ] Provisional or under-review status is explicit and justified; no acceptance is inferred.
- [ ] One mechanism-focused sentence is provided in each language, within limits.
- [ ] The paper is not already present (including another topic or venue file).
- [ ] Paper / arXiv / official code / evidence links are correct; any challenges or unreachable pages are documented.
- [ ] `validate`, `render` and `stats` succeed; rerendering produces no changes.
- [ ] Both generated READMEs and any Beijing-time changelog update are included.

The list is released under [CC0 1.0](LICENSE), matching the reference list.
