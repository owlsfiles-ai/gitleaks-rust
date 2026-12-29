# gitleaks-rust

**English** · [العربية](#العربية)

A complete, ready-to-use secret scanner for files, directories, and stdin —
an original clean-room reimplementation of the Gitleaks core idea, written
from scratch in Rust (std only, zero dependencies). No upstream code was copied. The companion
implementation [gitleaks-blood](https://github.com/owlsfiles-ai/gitleaks-blood) behaves
identically: same rules, same exit codes, same JSON, same fingerprints, so a
baseline written by one suppresses findings in the other.

> Developed by an AI agent (Muse) with human review. Upstream Gitleaks
> (v8.30.1, MIT) was the reference for the problem, not a source of code.

## Install (ready binary, Linux x86_64)

```sh
curl -LO https://github.com/owlsfiles-ai/gitleaks-rust/releases/download/v0.1.0/gitleaks-rust-linux-x86_64.tar.gz
tar xzf gitleaks-rust-linux-x86_64.tar.gz
./gitleaks-rust --help
```

Or build from source:

```sh
cargo build --release
./target/release/gitleaks-rust --help
```

## Use

```sh
./gitleaks-rust .                      # scan current directory
./gitleaks-rust src/ config.txt        # scan paths
./gitleaks-rust --format json .        # JSON report
./gitleaks-rust --lang ar .            # Arabic report with explained severity
cat file.txt | ./gitleaks-rust --stdin # scan standard input
./gitleaks-rust --write-baseline baseline.json .   # accept current findings
./gitleaks-rust --baseline baseline.json .         # suppress accepted findings
./gitleaks-rust --allowlist allow.txt --config scan.cfg .
```

Exit codes: `0` clean · `1` findings · `2` usage/IO/config error (a partial
scan is an error, never silently clean).

Secrets are **never printed in full**: each finding shows a redacted preview
(first/last character + length), an explained severity score (0–100, with the
reason in English or Arabic), and a stable SHA-256 fingerprint
(`rule + path + secret`, so it survives line moves). Treat baseline files as
sensitive: a fingerprint of a low-entropy password can be dictionary-attacked
offline.

## Rules

| Rule | Score | Detects |
|---|---|---|
| private-key | 98 | `BEGIN … PRIVATE KEY` headers |
| stripe-key | 95 | live Stripe keys |
| github-token | 92 | classic and fine-grained GitHub tokens |
| aws-access-key | 90 | AWS access key ids (AKIA/ASIA) |
| gitlab-token | 90 | GitLab personal access tokens |
| slack-token / npm-token / pypi-token | 88 | service tokens |
| google-api-key / url-credentials | 85 | Google API keys; passwords embedded in URLs |
| jwt | 75 | JSON Web Tokens |
| generic-secret | 60 | `password/secret/api_key/token = …` assignments, with placeholder and prose filtering to limit false positives |

Scanning never follows symlinks, skips `.git`, binary files (NUL byte in the
first 8 KiB), and files over `--max-size` (default 5 MiB).

## Configuration

`--config FILE` is plain `key=value` (see `examples/scan.cfg`):

```ini
max_size=5242880
format=text
lang=en
disable=jwt,slack-token
allow_path=fixtures/
```

`--allowlist FILE` lines (see `examples/allow.txt`): `fp:<sha256>`,
`path:<substring>`, `rule:<id>`, or a bare fingerprint. `#` starts a comment.
`--baseline FILE` accepts a previous JSON report or fingerprint lines.
Command-line flags override the config file.

## Tests

```sh
cargo test --release
```

All test secrets are obviously fake and constructed at runtime; this
repository scans clean with the tool itself.

## Honest limits vs upstream Gitleaks

This tool is complete for its declared scope (working-tree files, directories,
stdin). It does **not** yet do what full upstream Gitleaks does: no git-history
scanning, no SARIF/CSV reports, no TOML rule files or custom regex rules, a
smaller built-in rule set (e.g. no AWS *secret* key or Azure/GCP service-account
rules), no UTF-16 decoding, and no entropy-only detection. A secret split
across lines, encoded, or inside a binary file will be missed. There is a
small time-of-check/time-of-use window: a path swapped for a symlink between
the metadata check and the read could be followed.

## License

MIT — see [LICENSE](LICENSE).

---

## العربية

فاحص أسرار مكتمل جاهز للاستخدام المباشر للملفات والمجلدات والإدخال القياسي —
إعادة كتابة أصلية من الصفر لفكرة نواة Gitleaks بلغة Rust (std only, zero dependencies)، دون نسخ أي
كود من المشروع الأصلي. النسخة الشقيقة
[gitleaks-blood](https://github.com/owlsfiles-ai/gitleaks-blood) مطابقة في السلوك: القواعد
نفسها وأكواد الخروج نفسها وJSON والبصمات نفسها، فملف الأساس من إحداهما يكتم
نتائج الأخرى. طوّره وكيل ذكاء اصطناعي (Muse) بمراجعة بشرية.

### التثبيت والاستعمال

```sh
curl -LO https://github.com/owlsfiles-ai/gitleaks-rust/releases/download/v0.1.0/gitleaks-rust-linux-x86_64.tar.gz
tar xzf gitleaks-rust-linux-x86_64.tar.gz
./gitleaks-rust .                 # فحص المجلد الحالي
./gitleaks-rust --lang ar .       # تقرير عربي بدرجة خطورة مفسَّرة
./gitleaks-rust --format json .   # تقرير JSON
```

أكواد الخروج: `0` نظيف · `1` توجد نتائج · `2` خطأ استعمال/قراءة/إعدادات
(الفحص الجزئي خطأ، لا نظافة صامتة). لا يُطبع السر كاملًا أبدًا: معاينة محجوبة
ودرجة خطورة مفسَّرة وبصمة SHA-256 مستقرة. لا يتبع الروابط الرمزية، ويتخطى
`.git` والملفات الثنائية وما تجاوز `--max-size` (الافتراضي 5 MiB).
الإعدادات وقائمة السماح والأساس موثقة بأمثلة في `examples/`.

### الحدود بصدق

الأداة مكتملة لنطاقها المعلن (ملفات شجرة العمل والمجلدات والإدخال القياسي)،
لكنها لا تفعل بعد كل ما يفعله Gitleaks العلوي الكامل: لا فحص لتاريخ git،
ولا تقارير SARIF/CSV، ولا قواعد TOML أو تعبيرات مخصصة، وقواعدها المدمجة أقل
(لا سر AWS ولا حسابات خدمة Azure/GCP مثلًا)، ولا فك UTF-16، ولا كشف
بالإنتروبيا وحدها. السر المقسوم على سطرين أو المشفّر أو داخل ملف ثنائي
سيُفوَّت. الترخيص MIT.
