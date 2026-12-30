"""Session helpers for the isolated v2 experiment; no account automation."""
import json
import os
import threading
import time
from contextlib import contextmanager
from pathlib import Path

_WRITE_LOCK = threading.RLock()
_PROFILE_LOCK = threading.RLock()
_TASK = threading.local()
_PATH_LOCKS = {}
_PATH_LOCKS_GUARD = threading.Lock()
_FILE_DEPTH = threading.local()

@contextmanager
def state_file_lock(path, timeout=20):
    """Reentrant thread + OS advisory lock for cooperating v2 processes."""
    path = Path(path).resolve()
    key = str(path).lower()
    with _PATH_LOCKS_GUARD:
        lock = _PATH_LOCKS.setdefault(key, threading.RLock())
    with lock:
        held = getattr(_FILE_DEPTH, 'held', {})
        _FILE_DEPTH.held = held
        if key in held:
            yield
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        handle = path.open('a+b')
        try:
            if path.stat().st_size == 0:
                handle.write(b'0'); handle.flush()
            deadline = time.monotonic() + timeout
            while True:
                handle.seek(0)
                try:
                    if os.name == 'nt':
                        import msvcrt
                        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                    else:
                        import fcntl
                        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError('v2 state/profile is busy; not opening fallback browser')
                    check_cancelled()
                    time.sleep(.05)
            held[key] = True
            try:
                yield
            finally:
                held.pop(key, None)
                handle.seek(0)
                if os.name == 'nt':
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        finally:
            handle.close()

def atomic_json_write(path, data):
    path = Path(path)
    with state_file_lock(path.with_suffix(path.suffix+'.lock')):
        temp = path.with_suffix(path.suffix+'.tmp')
        temp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding='utf-8')
        os.replace(temp, path)

def atomic_text_write(path, text):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with state_file_lock(path.parent/'.v2-cookie-state.lock'), state_file_lock(path.with_suffix(path.suffix+'.lock')):
        if path.name == 'publisher_cookies.txt':
            canonical = path.with_suffix('.json')
            if canonical.exists():
                from .browser_cookies import cookies_to_netscape
                text = cookies_to_netscape(normalize_cookies(json.loads(canonical.read_text(encoding='utf-8'))))
        temp = path.with_suffix(path.suffix+'.tmp')
        temp.write_text(text, encoding='utf-8')
        os.replace(temp, path)

def save_cookie_snapshot(path, cookies):
    path = Path(path)
    cookies = normalize_cookies(cookies)
    if path.name == 'publisher_cookies.json':
        return merge_cookie_file(path, cookies)
    atomic_json_write(path, cookies)
    return cookies

class TaskCancelled(RuntimeError):
    pass

@contextmanager
def cancellation_scope(event):
    previous = getattr(_TASK, 'cancel', None)
    _TASK.cancel = event
    try:
        yield
    finally:
        _TASK.cancel = previous

def check_cancelled():
    event = getattr(_TASK, 'cancel', None)
    if event is not None and event.is_set():
        raise TaskCancelled('v2 source task cancelled')

def cancellable_sleep(seconds):
    check_cancelled()
    event = getattr(_TASK, 'cancel', None)
    if event is None:
        time.sleep(seconds)
    elif event.wait(seconds):
        check_cancelled()

def stop_owned_driver(pw):
    """Stop only this launch's driver; no global Chrome termination."""
    import psutil
    process = None
    try:
        pid = pw._impl_obj._connection._transport._proc.pid
        process = psutil.Process(pid)
    except Exception:
        pass
    try:
        pw.stop()
    finally:
        if process is not None:
            try:
                process.wait(timeout=2)
            except psutil.TimeoutExpired:
                children = process.children(recursive=True)
                for child in reversed(children):
                    try:
                        child.kill()
                    except psutil.NoSuchProcess:
                        pass
                process.kill()
                psutil.wait_procs(children + [process], timeout=3)
            except psutil.NoSuchProcess:
                pass

def cookie_key(c):
    return (c.get('domain', '').lower(), c.get('path', '/'), c.get('name', ''))

def normalize_cookies(cookies):
    result = []
    now = time.time()
    for c in cookies:
        if not isinstance(c, dict) or not c.get('name') or not c.get('domain'):
            continue
        try:
            expires = float(c.get('expires', -1))
        except (TypeError, ValueError):
            continue
        if 0 < expires <= now:
            continue
        item = {k: c[k] for k in ('name', 'value', 'domain', 'path', 'secure', 'httpOnly', 'sameSite') if k in c}
        item.setdefault('path', '/')
        if expires > 0:
            item['expires'] = expires
        result.append(item)
    return result

def restore_cookies(context, cookies):
    # The profile is authoritative for existing keys; imported snapshots are fallback.
    present = {cookie_key(c) for c in normalize_cookies(context.cookies())}
    missing = [c for c in normalize_cookies(cookies) if cookie_key(c) not in present]
    if missing:
        context.add_cookies(missing)
    return len(missing)

def merge_cookie_file(path, incoming):
    path = Path(path)
    with _WRITE_LOCK, state_file_lock(path.parent/'.v2-cookie-state.lock'), state_file_lock(path.with_suffix(path.suffix+'.lock')):
        try:
            previous = json.loads(path.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            previous = []
        merged = {cookie_key(c): c for c in normalize_cookies(previous)}
        merged.update({cookie_key(c): c for c in normalize_cookies(incoming)})
        path.parent.mkdir(parents=True, exist_ok=True)
        temp = path.with_suffix(path.suffix+'.tmp')
        temp.write_text(json.dumps(list(merged.values()), ensure_ascii=False), encoding='utf-8')
        os.replace(temp, path)
        return list(merged.values())

def probe_pdf_access(page, url, details=None):
    """True=PDF available, False=explicit access failure, None=indeterminate.

    A network/challenge failure must not trigger a new institution login.
    Dispose responses to avoid accumulating APIResponse bodies.
    """
    response = None
    try:
        response = page.request.get(url, timeout=15000)
        if details is not None:
            details['http_status'] = response.status
        if response.status == 200:
            body = response.body()
            if body[:5] == b'%PDF-':
                return True
            lower = body[:200000].lower()
            if any(x in lower for x in (b'cloudflare', b'captcha', b'challenge-platform', b'unsupported request')):
                return None
            explicit_denial = any(x in lower for x in (b'sign in to access', b'purchase access', b'access through your institution', b'subscription required', b'login to access'))
            if details is not None:
                details['classification'] = 'explicit_login_required' if explicit_denial else 'non_pdf_response'
            return False if explicit_denial else None
        # 403 can be bot protection, IP policy or insufficient subscription.
        # Only 401 is an unambiguous request for authentication here.
        return False if response.status == 401 else None
    except Exception as exc:
        if details is not None:
            details['error_type'] = type(exc).__name__
        return None
    finally:
        if response is not None:
            response.dispose()

def publisher_pdf_url(cfg, doi, current_url):
    import re
    from urllib.parse import urljoin
    pii = re.search(r'pii/([A-Z0-9]+)', current_url)
    document = re.search(r'/document/(\d+)', current_url)
    pattern = cfg.pdf_pattern
    for key, value in {'doi': doi, 'doi_suffix': doi.split('/', 1)[-1], 'pii': pii.group(1) if pii else '', 'article_id': document.group(1) if document else ''}.items():
        if '{'+key+'}' in pattern and not value:
            return None
        pattern = pattern.replace('{'+key+'}', value)
    if not pattern or '{' in pattern:
        return None
    return urljoin('https://'+cfg.domains[0]+'/', pattern)
