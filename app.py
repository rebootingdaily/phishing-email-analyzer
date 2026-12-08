import re
import json
from urllib.parse import urlparse
import urllib.request
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import streamlit as st
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser


class LinkFinder(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self._href = None
        self._text = ""

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._text = ""

    def handle_data(self, data):
        if self._href is not None:
            self._text += data

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, self._text.strip()))
            self._href = None


def friendly_age(days):
    if days < 0:
        return str(days) + " days (registered after the email's date?)"
    years, rest = divmod(days, 365)
    weeks, d = divmod(rest, 7)
    parts = []
    if years:
        parts.append(str(years) + (" year" if years == 1 else " years"))
    if weeks:
        parts.append(str(weeks) + (" week" if weeks == 1 else " weeks"))
    if d or not parts:
        parts.append(str(d) + (" day" if d == 1 else " days"))
    return ", ".join(parts) + " (" + str(days) + " days)"


def registered_domain(name):
    parts = name.lower().split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net", "gov", "edu", "ac") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


st.title("Phishing Email Analyzer")
st.caption("Learning project. Please upload sample or fake emails only.")

uploaded = st.file_uploader("Upload an .eml file", type=["eml"])

if uploaded is not None:
    msg = BytesParser(policy=policy.default).parsebytes(uploaded.read())
    warnings = 0

    st.subheader("Basics")
    st.write("**From:**", str(msg["From"]))
    st.write("**Subject:**", str(msg["Subject"]))
    st.write("**Date:**", str(msg["Date"]))

    st.subheader("Sender name vs real address")
    sender = msg["From"]
    name = sender.addresses[0].display_name
    address = sender.addresses[0].addr_spec
    domain = address.split("@")[1]
    st.write("Display name:", name)
    st.write("Real address:", address)
    if "paypal" in name.lower() and "paypal" not in domain.lower():
        st.warning("Name says PayPal but the domain does not")
        warnings += 1

    st.subheader("Sender checks")
    auth = msg["Authentication-Results"] or ""
    for check in ["spf", "dkim", "dmarc"]:
        m = re.search(check + r"=(\w+)", auth)
        result = m.group(1) if m else "missing"
        st.write(check.upper() + ":", result)
        if result != "pass":
            st.warning(check.upper() + " did not pass")
            warnings += 1

    st.subheader("Links")
    body = msg.get_body(preferencelist=("html", "plain"))
    text = body.get_content() if body else ""
    finder = LinkFinder()
    finder.feed(text)
    links = finder.links
    st.write("Links found:", len(links))
    for real_url, shown_text in links:
        st.code("Shows:   " + shown_text + "\nGoes to: " + str(real_url))
        if "http" in shown_text and shown_text != real_url:
            st.warning("Shown text and real destination are different")
            warnings += 1

    st.subheader("Off-platform contact")
    full_text = (text + " " + str(msg["Subject"])).lower()
    apps = ["telegram", "whatsapp", "wechat", "t.me/"]
    found = [a for a in apps if a in full_text]
    if found:
        st.warning("Asks to move to a chat app: " + ", ".join(found))
        warnings += 1
    else:
        st.write("None found")

    st.subheader("Sender domain age")
    try:
        sent = parsedate_to_datetime(str(msg["Date"]))
        if sent.tzinfo is None:
            sent = sent.replace(tzinfo=timezone.utc)
        url = "https://rdap.org/domain/" + registered_domain(domain)
        req = urllib.request.Request(url, headers={"User-Agent": "phish-lab"})
        with urllib.request.urlopen(req, timeout=10) as r:
            data = json.load(r)
        age = None
        for ev in data.get("events", []):
            if ev.get("eventAction") == "registration":
                reg = datetime.strptime(ev["eventDate"][:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
                age = (sent - reg).days
        if age is None:
            st.write("Couldn't find a registration date")
        else:
            st.write("Domain was", friendly_age(age), "old when the email was sent")
            if age < 60:
                st.warning("Very new domain (under 60 days)")
                warnings += 1
    except Exception as e:
        st.write("Couldn't check the domain age:", str(e))

    st.subheader("Free-mail sender vs company")
    free = ["gmail.com", "outlook.com", "hotmail.com", "yahoo.com",
            "icloud.com", "live.com", "proton.me", "protonmail.com"]
    mentioned = set()
    for real_url, shown_text in links:
        u = str(real_url)
        if u.lower().startswith("mailto:"):
            d = u[7:].split("?")[0].split("@")[-1].lower()
        else:
            d = urlparse(u).netloc.lower()
        if d and d not in free and d != domain.lower():
            mentioned.add(d)
    if domain.lower() in free and mentioned:
        st.warning("Sent from a free mail address, but talks about: " + ", ".join(sorted(mentioned)))
        warnings += 1
    else:
        st.write("Nothing unusual found")

    st.subheader("Age of domains mentioned in the email")
    try:
        sent2 = parsedate_to_datetime(str(msg["Date"]))
        if sent2.tzinfo is None:
            sent2 = sent2.replace(tzinfo=timezone.utc)
    except Exception:
        sent2 = datetime.now(timezone.utc)
    to_check = sorted(mentioned)[:5]
    if not to_check:
        st.write("No other domains to check")
    for d in to_check:
        try:
            req = urllib.request.Request("https://rdap.org/domain/" + registered_domain(d), headers={"User-Agent": "phish-lab"})
            with urllib.request.urlopen(req, timeout=10) as r:
                data = json.load(r)
            age2 = None
            for ev in data.get("events", []):
                if ev.get("eventAction") == "registration":
                    reg = datetime.strptime(ev["eventDate"][:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
                    age2 = (sent2 - reg).days
            if age2 is None:
                st.write(d + ": couldn't find a registration date")
            else:
                st.write(d + ": " + friendly_age(age2) + " old when the email was sent")
                if age2 < 60:
                    st.warning(d + " is a very new domain (under 60 days)")
                    warnings += 1
        except Exception as e:
            st.write(d + ": couldn't check (" + str(e) + ")")

    st.subheader("Verdict")
    st.write("Warnings:", warnings)
    if warnings == 0:
        st.info("No warnings found. This does not prove the email is safe.")
    elif warnings <= 2:
        st.warning("Suspicious")
    else:
        st.error("Likely phishing")
