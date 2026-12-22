# Security 05 — Finding secrets

Written with plan step P2.4. Code: `crates/tameng-secrets`. P4.4 extends it.

## 1. What makes a string a secret?

A computer sees only characters. There are four signs, from certain to vague:

| Sign | Example | Difficulty |
|---|---|---|
| **Fixed shape** | `AKIA` and 16 characters, `ghp_…`, `-----BEGIN PRIVATE KEY-----` | Few mistakes. Providers chose such prefixes so that scanners can find them. |
| **Name** | `DB_PASSWORD=…`, `spring.datasource.password`, `String password = "…"` | Is it a real value, or `${DB_PASSWORD}`, or `changeme`? |
| **Randomness** | A long string without pattern | A Git commit hash is random too, and public |
| **The file** | `.env`, `id_rsa` | Is it in Git, or not ignored? |

P2.4 uses the first sign for one kind. This holds for every language: the detector looks at bytes and never asks whether a file is Java, Python or YAML.

## 2. AWS access keys, exactly

A key has [two parts](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html), like a user name and a password:

- the **access key ID** (`AKIA…`), which we find;
- the **secret access key**, which has no fixed beginning.

The ID alone opens nothing. It is still worth reporting: whoever writes the ID into a file often writes the secret next to it. A good finding says exactly this. Exaggeration teaches people to ignore a scanner.

`ASIA…` belongs to temporary credentials, which also need a session token.

## 3. Two kinds of mistakes

- **False positive:** reported, but harmless. Costs time and trust.
- **False negative:** missed. Nobody notices, and that is the danger.

Tameng prefers false positives (NFR-ACC-001) but says how sure it is. An ID inside a longer code gets *low* confidence and a lower priority. It is not hidden.

## 4. Fixing it: rotation first

Deleting the line feels like a fix. It is not:

1. **Git keeps every version.** The value is still in the history, and in every clone.
2. **You do not know who has already read it.**

So the order is:

1. Create a new key and switch to it.
2. **Deactivate the old key.** Only this makes the leaked value worthless.
3. Check the logs for use by others.
4. Remove it from the code, and load it at run time.

The same is true for a `.env` file that was committed once: adding it to `.gitignore` afterwards does not remove it from the history. A changed `.gitignore` does not even stop Git from tracking a file that it already tracks.

## 5. "Nothing found" is a claim

Four of five checks do not exist yet, and this one has a single rule. "No issues" would be false. So Tameng says "review incomplete" and ends with exit code 3. Only code 0 means "all clear". A CI script that expects 0 is then safe without knowing the details.

## 6. Arguments can come from an attacker

You type `tameng scan *`. The shell replaces `*` with **file names from the project**. A file can be called `\x1b[2J`, which clears the screen. If an error message repeats the argument, the project has written to your terminal.

The question is therefore never "did the user type this?", but "**who could have chosen these characters?**"

## 7. Known limits until P4.4

- Only one kind of secret is reported. Three others are redacted but not reported.
- UTF-16 files, Git history and values split over several strings are not covered.
- The example key from the AWS documentation is reported like a real one.
