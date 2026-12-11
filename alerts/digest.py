"""Private, opt-in CISA KEV digests for a single NEXUS customer per run (Linux)."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta, date
from email.message import EmailMessage
import fcntl
import hashlib
from http.client import HTTPSConnection, HTTPConnection, HTTPException
import json
import math
import os
from pathlib import Path
import re
import smtplib
import ssl
import stat
import sys
import tempfile

UTC = timezone.utc
ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT = ROOT / 'data/nexus-priority.json'
WINDOW = {'weekly': 7, 'alert': 2}
CHANNELS = ('email', 'telegram')
EMAIL = re.compile(r"[A-Za-z0-9._+-]{1,64}@[A-Za-z0-9.-]{1,180}\.[A-Za-z]{2,63}")
CVE = re.compile(r'CVE-[0-9]{4}-[0-9]{4,10}')
LIMIT = 5
STATE_LIMIT = 256


class Invalid(Exception):
    """Only messages safe to display in an operator log."""


def require(condition, message):
    if not condition:
        raise Invalid(message)


def timestamp(value):
    instant = datetime.fromisoformat(value.replace('Z', '+00:00'))
    require(instant.tzinfo is not None, 'Supply a UTC offset on timestamps.')
    return instant.astimezone(UTC)


def private_directory():
    path = Path.home() / '.config' / 'nexus-alerts'
    require(path.is_absolute() and path.resolve() == path, 'Use a private, non-symlinked settings directory.')
    for parent in (path, *path.parents):
        require(not (parent / '.git').exists() and parent != ROOT, 'Keep private settings outside source control.')
    private_file(path, directory=True)
    return path


def private_file(path, directory=False):
    mode = path.lstat()
    correct_kind = stat.S_ISDIR(mode.st_mode) if directory else stat.S_ISREG(mode.st_mode) and mode.st_nlink == 1
    require(correct_kind and mode.st_uid == os.getuid() and not mode.st_mode & 0o077,
            'Settings must be private and owner-only. Use 0700 for the directory and 0600 for files.')


def read_private(path):
    private_file(path)
    require(path.stat().st_size <= 65536, 'Private file exceeds the size limit.')
    return json.loads(path.read_text(encoding='utf-8'))


def validate_products(pairs):
    require(isinstance(pairs, list) and 1 <= len(pairs) <= 100, 'Supply 1–100 vendor/product pairs.')
    products = set()
    for pair in pairs:
        require(isinstance(pair, list) and len(pair) == 2 and
                all(isinstance(s, str) and 1 <= len(s) <= 200 and s.isprintable() for s in pair),
                'Each product must be an exact [vendor, product] pair.')
        products.add(tuple(pair))
    return products


def recipient(channels, channel, mode, now):
    item = channels.get(channel)
    require(isinstance(item, dict) and set(item) == {'target', 'consent_at', 'modes'},
            'Explicit channel, target and consent are required.')
    require(isinstance(item['modes'], list) and mode in item['modes'] and set(item['modes']) <= WINDOW.keys(),
            'Recipient has not opted into this delivery mode.')
    require(timestamp(item['consent_at']) <= now, 'Consent cannot be future dated.')
    address = item['target']
    require(isinstance(address, str) and (EMAIL.fullmatch(address) if channel == 'email'
            else re.fullmatch(r'[1-9][0-9]{0,15}', address)), 'Invalid email or private chat ID.')
    return address


def select_records(data, products, mode, now, sending):
    require(data['schema'] == 1 and data['records'], 'Missing or empty priority catalog.')
    created = timestamp(data['generated_at'])
    age = now - created
    score_day = date.fromisoformat(data['epss_date'])
    fresh = (timedelta() <= age <= timedelta(hours=12) and
             timedelta() <= now - datetime.combine(score_day, datetime.min.time(), UTC) <= timedelta(hours=72))
    require(fresh or not sending, 'Refusing delivery. Update the KEV and EPSS snapshot first.')
    as_of = created.date()
    seen = set()
    rows = []
    matched = set()
    for row in data['records']:
        product = row['vendor'], row['product']
        if product not in products:
            continue
        matched.add(product)
        key = row['id']
        require(CVE.fullmatch(key) and key not in seen, 'Invalid or duplicate catalog identifier.')
        seen.add(key)
        days = (as_of - date.fromisoformat(row['added'])).days
        require(days >= 0, 'Catalog addition date is in the future.')
        if days >= WINDOW[mode]:
            continue
        for field, cap in [('epss', 1), ('score', 100)]:
            v = row[field]
            require(v is None or type(v) in (float, int) and math.isfinite(v) and 0 <= v <= cap,
                    'Invalid scoring data.')
        rows.append(row)
    require(matched == products, 'One or more exact product names are absent from this catalog. Check the watchlist.')
    rows.sort(key=lambda r: (-(r['score'] if r['score'] is not None else -1), r['id']))
    return rows, fresh


def local_highlights(facts, model):
    """A local model can only select existing public-source facts, never author claims."""
    require(re.fullmatch(r'[a-zA-Z0-9._:-]{1,90}', model), 'Supply a local model name.')
    payload = {
        'model': model, 'stream': False, 'format': 'json',
        'prompt': 'For an executive patch review, choose the most useful one or two distinct facts. '
                  'Return {"indices":[0,1]} with zero-based indexes only. ' + json.dumps(facts)
    }
    # Numeric loopback, no proxies, redirects, external API or automatic model download.
    conn = HTTPConnection('127.0.0.1', 11434, timeout=15)
    try:
        conn.request('POST', '/api/generate', json.dumps(payload), {'Content-Type': 'application/json'})
        response = conn.getresponse()
        if response.status != 200:
            return []
        answer = json.loads(response.read(16384))['response']
        indices = json.loads(answer)['indices']
        if (isinstance(indices, list) and 1 <= len(indices) <= 2 and
                all(type(i) is int and 0 <= i < len(facts) for i in indices) and
                len(set(indices)) == len(indices)):
            return [facts[i] for i in indices]
    except (OSError, HTTPException, ValueError, TypeError, KeyError):
        pass
    finally:
        conn.close()
    return []


def brief(rows, data, mode, fresh, model=None):
    as_of = timestamp(data['generated_at'])
    first = as_of.date() - timedelta(days=WINDOW[mode]-1)
    label = 'Weekly patch review' if mode == 'weekly' else 'New patch review items'
    lines = [f'NEXUS | {label}', f'KEV additions from {first} through {as_of:%Y-%m-%d %H:%M} UTC.']
    if not fresh:
        lines.append('STALE OR FUTURE DATA. Preview only.')
    count = len(rows)
    lines.append(f'{count} matching additions, ranked by public priority.' if mode == 'weekly'
                 else f'{count} matching additions in this batch.')
    if rows:
        facts = [
            f'CISA reports known ransomware use for {sum(r["ransomware"] == "Known" for r in rows)} of these entries.',
            f'{sum(r["epss"] is not None and r["epss"] >= .5 for r in rows)} have an EPSS estimate of at least 50%.',
            f'{sum(r["epss"] is None for r in rows)} entries lack an EPSS estimate.',
        ]
        highlights = local_highlights(facts, model) if model else []
        if highlights:
            lines.append('Locally AI-selected highlights')
        lines.extend(highlights or facts[:2])
        if count > LIMIT:
            lines.append(f'Only the top {LIMIT} appear below. Check the full watchlist for the rest.')
    else:
        lines.append('No matching additions in this window. Earlier vulnerabilities can still apply.')
    for row in rows[:LIMIT]:
        product = (row['vendor'] + ' / ' + row['product'])[:110]
        score = 'unscored' if row['score'] is None else format(row['score'], '.2f')
        epss = 'missing' if row['epss'] is None else format(row['epss'], '.2%')
        use = 'known' if row['ransomware'] == 'Known' else 'unknown'
        lines.extend(['', f'{row["id"]}  {product}', f'Added {row["added"]} | Priority {score} | EPSS {epss}',
                      f'Ransomware use {use}', 'https://nvd.nist.gov/vuln/detail/' + row['id']])
    lines.extend(['', 'Check installed versions and vendor guidance. Test fixes and verify deployment.',
                  'A product match alone cannot establish exposure.',
                  f'CISA KEV | FIRST EPSS {data["epss_date"]} (30-day estimate)',
                  'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
                  'https://zakadili.github.io/nexus-3d/#watchlist',
                  'To stop delivery, contact your NEXUS service operator.'])
    message = '\n'.join(lines)
    require(len(message.encode('utf-16-le')) <= 8000, 'Message exceeds the delivery limit.')
    return message


def deliver(channel, target, message):
    env = os.environ
    if channel == 'email':
        sender = env['NEXUS_FROM']
        require(EMAIL.fullmatch(sender), 'Invalid sender address.')
        msg = EmailMessage()
        msg['Subject'] = message.splitlines()[0]
        msg['From'] = sender
        msg['To'] = target
        msg.set_content(message)
        with smtplib.SMTP_SSL(env['NEXUS_SMTP_HOST'], 465, timeout=15,
                              context=ssl.create_default_context()) as server:
            server.login(env['NEXUS_SMTP_USER'], env['NEXUS_SMTP_PASSWORD'])
            require(not server.send_message(msg), 'Email was refused.')
    else:
        token = env['NEXUS_TELEGRAM_BOT_TOKEN']
        require(re.fullmatch(r'[0-9]+:[A-Za-z0-9_-]+', token), 'Invalid Telegram configuration.')
        conn = HTTPSConnection('api.telegram.org', timeout=15)
        payload = {'chat_id': target, 'text': message, 'protect_content': True, 'link_preview_options': {'is_disabled': True}}
        try:
            conn.request('POST', f'/bot{token}/sendMessage', json.dumps(payload), {'Content-Type': 'application/json'})
            response = conn.getresponse()
            require(response.status == 200 and json.loads(response.read(32768))['ok'] is True, 'Telegram rejected delivery.')
        finally:
            conn.close()


@contextmanager
def locked_state(path):
    fd = os.open(path.with_suffix('.lock'), os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        state = read_private(path) if path.exists() else []
        require(isinstance(state, list) and len(state) <= STATE_LIMIT and
                all(isinstance(v, str) and re.fullmatch('[a-f0-9]{64}', v) for v in state),
                'Invalid delivery history. Inspect the private state before retrying.')
        yield state
    finally:
        os.close(fd)


def persist(path, state):
    with tempfile.NamedTemporaryFile('w', dir=path.parent, delete=False) as handle:
        json.dump(state[-STATE_LIMIT:], handle)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(handle.name, path)


def send_profile(path, channel, mode, data, now, model):
    state_path = path.with_suffix(f'.{channel}.{mode}.sent')
    with locked_state(state_path) as state:
        profile = read_private(path)
        target = recipient(profile['channels'], channel, mode, now)
        rows, fresh = select_records(data, validate_products(profile['products']), mode, now, True)

        def fingerprint(value):
            return hashlib.sha256((target + '\0' + value).encode()).hexdigest()

        if mode == 'weekly':
            key = fingerprint(now.strftime('%G-W%V'))
            if key in state:
                return False
            sent = [key]
        else:
            rows = [r for r in rows if fingerprint(r['id']) not in state][:LIMIT]
            if not rows:
                return False
            sent = [fingerprint(r['id']) for r in rows]
        message = brief(rows, data, mode, fresh, model)
        deliver(channel, target, message)
        persist(state_path, state + sent)
        return True


def snapshot(latest):
    if not latest:
        return json.loads(SNAPSHOT.read_text(encoding='utf-8'))
    # No identifiers, cookies, credentials, query terms or redirect following.
    conn = HTTPSConnection('zakadili.github.io', timeout=20)
    try:
        conn.request('GET', '/nexus-3d/data/nexus-priority.json', headers={'Accept': 'application/json'})
        response = conn.getresponse()
        require(response.status == 200, 'Unable to load public snapshot.')
        raw = response.read(8_000_001)
        require(len(raw) <= 8_000_000, 'Snapshot exceeds size limit.')
        return json.loads(raw)
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--profile', metavar='NAME', help='Private profile name, without extension')
    source.add_argument('--product', nargs=2, action='append', metavar=('VENDOR', 'PRODUCT'), help='Preview only. Repeatable.')
    parser.add_argument('--latest-public', action='store_true', help='Fetch the current public catalog over HTTPS')
    parser.add_argument('--mode', choices=WINDOW, default='weekly')
    parser.add_argument('--deliver', choices=CHANNELS, help='Explicitly enable one opted-in channel')
    parser.add_argument('--local-model', help='Optional installed offline Ollama model for extracting key facts')
    args = parser.parse_args()
    if args.deliver and not args.profile:
        parser.error('Delivery requires a named private profile.')
    try:
        data = snapshot(args.latest_public)
        now = datetime.now(UTC)
        if args.profile is not None:
            require(re.fullmatch('[a-zA-Z0-9_-]{1,48}', args.profile), 'Invalid profile name.')
            path = private_directory() / (args.profile + '.json')
            if args.deliver:
                accepted = send_profile(path, args.deliver, args.mode, data, now, args.local_model)
                print('Accepted by provider.' if accepted else 'No new delivery due.')
                return
            pairs = read_private(path)['products']
        else:
            pairs = args.product
        rows, fresh = select_records(data, validate_products(pairs), args.mode, now, False)
        print('LOCAL PREVIEW | delivery history excluded')
        print(brief(rows, data, args.mode, fresh, args.local_model))
    except Invalid as exc:
        parser.exit(1, str(exc) + '\n')
    except (KeyError, ValueError, TypeError, AttributeError, OSError, HTTPException, smtplib.SMTPException):
        parser.exit(1, 'Check settings, permissions, lock and snapshot. If sending, verify delivery before retrying.\n')


if __name__ == '__main__':
    main()
