"""Regression tests for atomic session state, profile ownership, and cancellation."""

import json
import tempfile
import time
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

class LifecycleTests(unittest.TestCase):
    def test_race_loser_receives_cancellation_and_finishes(self):
        import threading
        import scansci_pdf.sources as sources
        from scansci_pdf.session_state_v2 import cancellable_sleep, TaskCancelled
        ready, stopped = threading.Event(), threading.Event()
        def winner():
            self.assertTrue(ready.wait(3))
            return {'success':True, 'file':'synthetic-only.pdf'}
        def loser():
            ready.set()
            try:
                cancellable_sleep(30)
            except TaskCancelled:
                stopped.set()
                return None
        def invoke(fn, *args, **kwargs):
            return fn()
        with tempfile.TemporaryDirectory() as temp, patch.object(sources, '_try_source', side_effect=invoke), patch.object(sources, '_finalize_result_file'), patch.object(sources, '_neg_blocked', return_value=False):
            result = sources._run_tiers_parallel([([(winner,'SyntheticA'),(loser,'SyntheticB')],'test',3)],'10.0000/synthetic',Path(temp),Path(temp)/'out.pdf',{'race_mode':'hedge','hedge_delay_seconds':0},False,3)
            self.assertTrue(result['success'])
            self.assertTrue(stopped.wait(3), 'loser outlived completed race')

    def test_login_exception_closes_browser(self):
        import scansci_pdf.browser_login as m
        b = Mock()
        b.new_context.return_value.new_page.return_value.url = 'https://publisher.example/article'
        with patch.object(m, '_HAS_BROWSER', True), patch.object(m, 'launch', return_value=b), patch.object(m.time, 'sleep'), tempfile.TemporaryDirectory() as tmp:
            result = m.open_login_browser('https://publisher.example', {}, cookie_file=Path(tmp)/'cookies.json', detect_login=Mock(side_effect=RuntimeError('synthetic failure')), max_wait=3)
        self.assertFalse(result)
        b.close.assert_called_once()

    def test_failed_close_keeps_browser_tracked(self):
        import scansci_pdf.browser_engine as m
        b = Mock()
        b.close.side_effect = RuntimeError('synthetic close failure')
        m._tls.browser, m._tls.context = b, Mock()
        m._register_browser(b)
        try:
            m.close_shared_browser()
            self.assertIn(b, m._LIVE_BROWSERS)
            self.assertIs(m._tls.browser, b)
        finally:
            m._unregister_browser(b)
            m._tls.browser = m._tls.context = None

class SessionTests(unittest.TestCase):
    def test_login_export_preserves_cookie_expiry_and_security(self):
        from scansci_pdf.browser_login import _save_cookies_json
        item = {'name':'synthetic','value':'test','domain':'.example.org','path':'/','expires':time.time()+1000,'secure':True,'httpOnly':True,'sameSite':'Strict'}
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/'rsc.json'
            _save_cookies_json([item], path)
            saved = json.loads(path.read_text())[0]
            self.assertEqual(saved['expires'],item['expires'])
            self.assertTrue(saved['httpOnly'])
            self.assertEqual(saved['sameSite'],'Strict')
    def test_restore_keeps_flags_and_drops_expired(self):
        from scansci_pdf.session_state_v2 import normalize_cookies
        items = [{'name':'old','value':'synthetic','domain':'.example.org','path':'/','expires':time.time()-1},
                 {'name':'ok','value':'synthetic','domain':'.example.org','path':'/','secure':True,'httpOnly':True,'sameSite':'Lax','expires':time.time()+1000}]
        result = normalize_cookies(items)
        self.assertEqual([x['name'] for x in result], ['ok'])
        self.assertTrue(result[0]['secure'])
        self.assertTrue(result[0]['httpOnly'])
        self.assertEqual(result[0]['sameSite'], 'Lax')

    def test_restore_never_overwrites_live_profile_cookie(self):
        from scansci_pdf.session_state_v2 import restore_cookies
        c = Mock()
        c.cookies.return_value = [{'name':'auth','value':'new','domain':'.example.org','path':'/'}]
        restore_cookies(c, [{'name':'auth','value':'old','domain':'.example.org','path':'/'}])
        c.add_cookies.assert_not_called()

    def test_merge_preserves_other_publishers(self):
        from scansci_pdf.session_state_v2 import merge_cookie_file
        with tempfile.TemporaryDirectory() as t:
            p = Path(t)/'cookies.json'
            a = {'name':'auth','value':'a','domain':'.wiley.com','path':'/'}
            b = {'name':'auth','value':'b','domain':'.rsc.org','path':'/'}
            merge_cookie_file(p, [a]); merge_cookie_file(p, [b])
            self.assertEqual(len(json.loads(p.read_text())), 2)

    def test_rsc_pdf_probe_not_sciencedirect_specific(self):
        from scansci_pdf.session_state_v2 import probe_pdf_access
        page = Mock()
        response = page.request.get.return_value
        response.status = 200
        response.body.return_value = b'%PDF-1.7 synthetic fixture'
        self.assertTrue(probe_pdf_access(page, 'https://pubs.rsc.org/en/content/articlepdf/2027/ee/d6ee06559g'))

    def test_public_html_200_is_not_authorization_or_forced_relogin(self):
        from scansci_pdf.session_state_v2 import probe_pdf_access
        page = Mock(); response = page.request.get.return_value
        response.status = 200; response.body.return_value = b'<html>public abstract</html>'
        self.assertIsNone(probe_pdf_access(page, 'https://publisher.example/paper.pdf'))

    def test_403_is_not_assumed_to_be_session_expiry(self):
        from scansci_pdf.session_state_v2 import probe_pdf_access
        page = Mock(); page.request.get.return_value.status = 403
        self.assertIsNone(probe_pdf_access(page, 'https://publisher.example/paper.pdf'))

    def test_explicit_paywall_requires_auth(self):
        from scansci_pdf.session_state_v2 import probe_pdf_access
        page = Mock(); r = page.request.get.return_value
        r.status = 200; r.body.return_value = b'<html>sign in to access</html>'
        self.assertFalse(probe_pdf_access(page, 'https://publisher.example/paper.pdf'))

    def test_network_error_does_not_request_login(self):
        from scansci_pdf.session_state_v2 import probe_pdf_access
        page = Mock(); page.request.get.side_effect = TimeoutError('synthetic')
        self.assertIsNone(probe_pdf_access(page, 'https://publisher.example/paper.pdf'))

class ConcurrencyTests(unittest.TestCase):
    def test_stale_text_export_cannot_erase_newer_cookie_merge(self):
        from scansci_pdf.session_state_v2 import merge_cookie_file, atomic_text_write
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/'publisher_cookies.json'
            merge_cookie_file(path,[{'name':'first','value':'test','domain':'.rsc.org','path':'/'}])
            merge_cookie_file(path,[{'name':'second','value':'test','domain':'.wiley.com','path':'/'}])
            textpath = path.with_suffix('.txt')
            atomic_text_write(textpath, '# stale first-export-only snapshot')
            text = textpath.read_text()
            self.assertIn('first', text)
            self.assertIn('second', text)
    def test_config_read_modify_write_is_atomic_across_processes(self):
        import os
        with tempfile.TemporaryDirectory() as temp:
            env = dict(os.environ, SCANSCI_PDF_DATA_DIR=temp)
            code = "from scansci_pdf.config import update_config;import sys;update_config('v2_test_'+sys.argv[1],sys.argv[1])"
            children = [subprocess.Popen([sys.executable, '-c', code, str(n)], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) for n in range(6)]
            for child in children:
                _, error = child.communicate(timeout=30)
                self.assertEqual(child.returncode, 0, error.decode(errors='replace'))
            data = json.loads((Path(temp)/'config.json').read_text(encoding='utf-8'))
            self.assertEqual(sum('v2_test_'+str(n) in data for n in range(6)), 6)

    def test_six_processes_do_not_lose_cookie_updates(self):
        with tempfile.TemporaryDirectory() as temp:
            path = str(Path(temp)/'cookies.json')
            code = "from scansci_pdf.session_state_v2 import merge_cookie_file;import sys;merge_cookie_file(sys.argv[1],[{'name':'synthetic_'+sys.argv[2],'value':'test','domain':'.example.org','path':'/'}])"
            children = [subprocess.Popen([sys.executable, '-c', code, path, str(n)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) for n in range(6)]
            for child in children:
                _, error = child.communicate(timeout=30)
                self.assertEqual(child.returncode, 0, error.decode(errors='replace'))
            self.assertEqual(len(json.loads(Path(path).read_text())), 6)

    def test_profile_lock_blocks_another_process_without_fallback(self):
        from scansci_pdf.session_state_v2 import state_file_lock
        with tempfile.TemporaryDirectory() as temp:
            path = str(Path(temp)/'profile.lock')
            code = "from scansci_pdf.session_state_v2 import state_file_lock;import sys,time\nwith state_file_lock(sys.argv[1]):\n print('ready',flush=True)\n time.sleep(3)"
            child = subprocess.Popen([sys.executable, '-c', code, path], stdout=subprocess.PIPE)
            try:
                self.assertEqual(child.stdout.readline().strip(), b'ready')
                with self.assertRaises(TimeoutError):
                    with state_file_lock(path, timeout=.1):
                        self.fail('profile lock was not exclusive')
            finally:
                child.wait(timeout=10)
                child.stdout.close()

    def test_cancelled_source_cannot_launch_browser(self):
        import threading
        from scansci_pdf.session_state_v2 import cancellation_scope, TaskCancelled
        import scansci_pdf.browser_backend as backend
        event = threading.Event(); event.set()
        with cancellation_scope(event), patch.object(backend, '_launch_patchright') as launch:
            with self.assertRaises(TaskCancelled):
                backend.launch(config={'browser_backend':'patchright'})
            launch.assert_not_called()
