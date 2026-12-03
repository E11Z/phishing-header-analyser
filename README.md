# Phishing Header Analyser

Reads the headers of a suspicious `.eml` file and explains, in plain language, whether it looks
legitimate, suspicious or like phishing. Headers show where a message really came from, while the
body only shows what the sender wants you to believe.

## How it works
1. **Parse the file** with Python's `email` module. It uses the lenient `compat32` policy because
   phishing mail often has malformed headers that stricter parsers reject.
2. **Rebuild the Received chain.** Every mail server adds a `Received` header to the *top* of the
   message, so the tool reverses them to show the path from the first hop to your inbox. For each
   hop it shows the sending host, its IP, the receiving host, the protocol, the timestamp and the
   delay since the previous hop. A hop whose time is earlier than the one before is flagged,
   because forged chains often get this wrong.
3. **Compare sender domains.** It takes the domains from `From`, `Reply-To` and `Return-Path` and
   compares their *organisational* domain, so `bounce.example.com` still matches `example.com`.
   It also catches display names that contain a fake address, such as
   `"security@bank.example.com" <x@example.net>`.
4. **Read Authentication-Results.** It reports SPF, DKIM and DMARC results, plus details such as
   the DKIM signing domain. Anyone can add an `Authentication-Results` header to the mail they
   send, so the tool only trusts the **topmost** one, which your own receiving server added last.
   With `--trusted-authserv-id` you can go further and accept only headers from a server you name.
5. **Score and give a verdict.** Each problem adds points and each reason is printed:

   | Finding | Points |
   |---|---|
   | DMARC fail | 3 |
   | SPF fail, DKIM fail | 2 each |
   | Reply-To on a different domain | 2 |
   | Display name hides a different domain | 2 |
   | No Authentication-Results header / no valid From | 2 |
   | SPF softfail/neutral/none, DKIM none, DMARC none, missing result | 1 each |
   | Return-Path on a different domain | 1 |
   | No Received headers, or timestamps go backwards | 1 |

   **0–1 = likely legitimate, 2–4 = suspicious, 5+ = likely phishing.**

### Design choices
- **Standard library only.** `email`, `re`, `argparse` and `json` cover everything, so there is
  nothing extra to install or audit.
- **Scoring lives in one file (`verdict.py`).** The parsers only gather facts and `verdict.py`
  decides what they mean. That keeps the weights easy to read and tune.
- **DMARC weighs most** because it already checks that the visible From domain lines up with a
  passing SPF or DKIM result. That is exactly the thing phishers fake.
- **Return-Path mismatch weighs least.** Newsletters and shops legitimately bounce mail through a
  different domain, so on its own it is weak evidence. A Reply-To mismatch matters more, because
  it sends your *reply* somewhere new.
- **Good results are shown too** (`[ ok ]` lines), so a "legitimate" verdict still has reasons.
- **Samples are generated, not committed.** `make_samples.py` builds them from code using only
  reserved names (`example.com/net/org`, RFC 2606) and documentation IPs (RFC 5737). `samples/` and
  `*.eml` are in `.gitignore`.

## Install
    git clone <repo-url>
    cd phishing-header-analyser
    python3 -m venv .venv
    .venv/bin/pip install -r requirements.txt

`requirements.txt` only lists pytest. The tool itself needs nothing beyond Python 3.10+.

## Usage
    # Build three fake samples in samples/
    .venv/bin/python make_samples.py

    # Analyse one or more files
    .venv/bin/python -m header_analyser samples/phishing.eml
    .venv/bin/python -m header_analyser samples/*.eml

    # Only trust results added by your own mail server
    .venv/bin/python -m header_analyser --trusted-authserv-id mx.example.org samples/suspicious.eml

    # Machine-readable output
    .venv/bin/python -m header_analyser --json samples/legitimate.eml

    .venv/bin/python -m header_analyser --help

To check a real email, save it from your mail client as `.eml` (in Gmail: "Show original" →
"Download original") and pass the file path.

## Example output
Real run on the generated phishing sample:

    File:    samples/phishing.eml
    Subject: URGENT: Your account will be suspended

    Received chain (first hop to last)
    ----------------------------------
      1. unknown.example.net [203.0.113.99] -> relay.example.net
         via ESMTPS at 2026-12-01T09:25:00+00:00
      2. relay.example.net [203.0.113.66] -> mx.example.org
         via ESMTPS at 2026-12-01T09:20:00+00:00  (-300s)

    Sender domains
    --------------
      From:        security@bank.example.com.example.net  [bank.example.com.example.net]
      Display:     security@bank.example.com
      Reply-To:    example.org
      Return-Path: bulk.example.com

    Authentication results
    ----------------------
      Reported by: mx.example.org
      SPF    fail       smtp.mailfrom=example.net
      DKIM   fail       header.d=example.net
      DMARC  fail       header.from=bank.example.com.example.net

    Verdict: LIKELY PHISHING (score 13)
    -----------------------------------
      [+2] SPF result is 'fail'
      [+2] DKIM result is 'fail'
      [+3] DMARC result is 'fail'
      [+2] Reply-To domain example.org differs from From domain bank.example.com.example.net
      [+1] Return-Path domain bulk.example.com differs from From domain bank.example.com.example.net
      [+2] Display name shows bank.example.com but the real address is at bank.example.com.example.net
      [+1] Received timestamps go backwards at hop 2 (forged headers or clock skew)

## Tests
    .venv/bin/python -m pytest

The tests cover each parser, the scoring thresholds and the CLI. They also generate the samples
into a temporary folder and check that every domain and IP in them is reserved.

## What I learned
- `Received` headers read bottom-up: the oldest hop is at the bottom, because each server
  *prepends* its own line.
- `Authentication-Results` can be forged by the sender. Only the copy added by your own server
  means anything, which is why `authserv-id` exists (RFC 8601).
- SPF checks the hidden envelope sender (`Return-Path`), not the `From` you see. DMARC is what
  ties the result back to the visible `From` domain.
- A lookalike such as `bank.example.com.example.net` really belongs to `example.net`. Reading
  domains right to left is what exposes it.
- Decoding RFC 2047 display names *before* splitting the address breaks parsing when the decoded
  name contains `<...>`. You have to split first and decode second.

## Limitations
- The organisational-domain check uses the last two labels plus a short list of suffixes like
  `co.uk`. It does not have the full Public Suffix List, so some country domains will be wrong.
- It trusts whatever the receiving server wrote in Authentication-Results. It does not re-verify
  DKIM signatures or look up SPF/DMARC records in DNS (that needs network access and extra
  libraries).
- It only looks at headers. Links, attachments and lookalike Unicode characters in the body are
  not checked.
- The weights are hand-picked heuristics, not a trained model. Treat the verdict as a starting
  point for a human, not a final answer.

## Disclaimer
For educational use on systems you own or have permission to test. All sample data is fictional
and uses reserved example domains and documentation IP ranges.
