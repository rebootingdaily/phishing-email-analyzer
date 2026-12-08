# Phishing Email Analyzer

A small Python tool that reads a suspicious email and points out warning signs, like a security guard checking a package before you open it.

You upload an `.eml` file in a simple web page. The email is read as plain text, so nothing gets clicked or opened. It then shows each check and an overall verdict.

> Learning project. Use sample or fake emails only. Never click links from real scam emails.

## What it checks

1. **Sender name vs real address.** Does the display name match the domain? (Right now this only knows "PayPal". See limits.)
2. **SPF / DKIM / DMARC.** Pass or fail results from the email's own headers.
3. **Links that lie.** Link text that says one thing while the link goes somewhere else. Links are shown in code boxes so they can't be clicked by accident.
4. **Chat-app requests.** Warns if the email pushes you to Telegram, WhatsApp or WeChat.
5. **Sender domain age.** How old the sender's domain was when the email was sent.
6. **Free-mail sender vs company.** A Gmail-style address talking about a different company's domain.
7. **Age of other domains in the email.** Checks up to 5 domains found in links and addresses.

**Verdict:** 0 warnings = "No warnings found" (this does not prove the email is safe), 1-2 = Suspicious, 3 or more = Likely phishing.

## How to run it

You need Python 3.

```
python3 -m venv venv
source venv/bin/activate
pip install --upgrade pip
pip install streamlit
streamlit run app.py
```

A browser tab opens on your own computer. Upload `test1.eml` (a fake phishing email made for testing) and you should see 5 warnings and "Likely phishing".

## Privacy

The email never leaves your computer. The domain age checks send only domain names (like `example.com`) to a public lookup service.

## Limits

- Tested on a handful of emails: one fake, two real scams from the same campaign, and one normal newsletter. That proves little.
- The sender-name check is hard-coded for "PayPal" and misses other brands.
- The chat-app words and the free-mail provider list are short and written by hand.
- A new domain is a clue, not proof. Real companies register new domains too. An old domain is not proof of safety either.
- Some domain lookups fail (for example `t.me`), and the tool says so instead of guessing.
- The link finder does not follow tracking links to their final destination.
- The scoring (0 / 1-2 / 3+) is a rough rule of thumb, not a real detection method.
- Similar tools already exist (VirusTotal-style scanners, header analyzers). This is a learning project, not a replacement.

## Write-ups

- [I built a robot that reads suspicious emails](https://medium.com/@rebootingdaily/i-built-a-robot-that-reads-suspicious-emails-5475c4e63a95)
- [Hashmeta recruitment scam: my phishing analyzer said "safe" on it. Here's what I fixed.](https://medium.com/@rebootingdaily/entry-5-hashmeta-recruitment-scam-my-phishing-analyzer-said-safe-on-it-heres-what-i-fixed-da88abc62b80)
