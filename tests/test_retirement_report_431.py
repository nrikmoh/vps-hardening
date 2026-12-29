"""Mocked v4.3.1 workflow regression: never mutate real users/PAM or send messages."""
from contextlib import ExitStack, redirect_stdout
import io
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
from unittest import mock
from test_hardening import Base,h
from test_health_retirement_ui import USER, OLD, INFO, PORT, OPTS, result, report


class Retirement431(Base):
    def simulate(self, *, target="personal", exclusive=True, consent=True,
                 typed="REMOVE ubuntu", fail_mfa=False, refuse_recovery=False,
                 refusal=None, busy=False, absent=False, lookup_error=False,
                 delete_error=False, post_failure=False, expiry_failure=False):
        """Mock command effects and identity DB; assert no side effects on refusal."""
        calls=[]
        accounts={"personal":USER}
        if not absent: accounts["ubuntu"]=OLD
        state={"expiry":"","exclusive":exclusive}
        runner=mock.Mock()
        def run(args, **kwargs):
            calls.append(tuple(args))
            if args==["id","-nG","personal"]: return result("personal sudo")
            if args==["sshd","-T"]: return result("usepam yes")
            if args[:3]==["ps","-u","ubuntu"]: return result("123\n" if busy else "",0 if busy else 1)
            if args==["chage","-E","1","ubuntu"]:
                if not expiry_failure: state["expiry"]="1"
                return result()
            if args==["userdel","ubuntu"]:
                if not delete_error: accounts.pop("ubuntu")
                return result(rc=1 if delete_error else 0)
            if args==["getent","passwd","ubuntu"]:
                return result("ubuntu:x:1000" if "ubuntu" in accounts else "",0 if "ubuntu" in accounts else (1 if lookup_error else 2))
            raise AssertionError(args)
        runner.run.side_effect=run
        def finalize(*args,**kwargs):
            self.assertTrue(kwargs["prechecked"])
            state["exclusive"]=True
            calls.append(("restrict",))
            return h.outcome("restricted","VERIFIED")
        def transfer(*args,**kwargs):
            state["exclusive"]=True
            calls.append(("transfer",))
            return h.outcome("transferred","VERIFIED")
        def login(user,port,factor):
            self.assertEqual(user,"personal")
            return not (fail_mfa or (post_failure and "after removal" in factor))
        def yes(q,**kw):
            if "credentials private" in q: return consent
            if "serial-console" in q: return not refuse_recovery
            if "dependencies" in q: return refusal!="dependency"
            return True
        bm=mock.Mock()
        with ExitStack() as stack:
            stack.enter_context(mock.patch.dict(os.environ,{"SUDO_USER":"personal"}))
            for name,kwargs in {
                "local_account":{"side_effect":accounts.get},
                "managed_mfa_user":{"return_value":target},
                "require_managed_totp":{"return_value":None},
                "exclusive_admin_policy":{"side_effect":lambda *x:state["exclusive"]},
                "old_account_expiry":{"side_effect":lambda *x:state["expiry"]},
                "prompt_yes_no":{"side_effect":yes},
                "prompt_input":{"return_value":typed},
                "mfa_login_check":{"side_effect":login},
                "validate_totp_secret":{"return_value":True},
                "finalize_single_admin":{"side_effect":finalize},
                "transfer_default_mfa":{"side_effect":transfer},
                "rotate_managed_totp":{"side_effect":AssertionError("retirement must never rotate an established personal seed")},
                "backup":{"return_value":bm}
            }.items(): stack.enter_context(mock.patch.object(h,name,**kwargs))
            stack.enter_context(redirect_stdout(io.StringIO()))
            try:
                out=h.retirement_wizard(runner,OPTS,INFO,PORT)
            except h.HardeningError:
                out=None
        return out,calls,accounts,bm

    def test_personal_mfa_kept_and_removal_same_run(self):
        out,calls,accounts,bm=self.simulate(exclusive=False)
        self.assertEqual(out.state,"VERIFIED")
        self.assertEqual(calls.count(("restrict",)),1)
        self.assertNotIn(("transfer",),calls)
        self.assertLess(calls.index(("restrict",)),calls.index(("chage","-E","1","ubuntu")))
        self.assertLess(calls.index(("chage","-E","1","ubuntu")),calls.index(("userdel","ubuntu")))
        self.assertNotIn("ubuntu",accounts);self.assertIn("personal",accounts)
        bm.commit.assert_called_once()

    def test_default_mfa_transferred_before_removal(self):
        out,calls,accounts,_=self.simulate(target="ubuntu",exclusive=False)
        self.assertEqual(out.state,"VERIFIED")
        self.assertLess(calls.index(("transfer",)),calls.index(("userdel","ubuntu")))
        self.assertNotIn(("restrict",),calls)
        self.assertNotIn("ubuntu",accounts)

    def test_existing_exclusive_mfa_no_reconfiguration(self):
        out,calls,_,_=self.simulate()
        self.assertEqual(out.state,"VERIFIED")
        self.assertNotIn(("restrict",),calls);self.assertNotIn(("transfer",),calls)

    def test_declined_and_unknown_mfa_do_not_delete(self):
        for args in ({"target":None},{"target":"other"},{"consent":False},{"typed":"remove"},{"refuse_recovery":True},{"refusal":"dependency"},{"fail_mfa":True},{"busy":True},{"expiry_failure":True}):
            with self.subTest(args=args):
                out,calls,accounts,_=self.simulate(**args)
                self.assertIn("ubuntu",accounts)
                self.assertNotIn(("userdel","ubuntu"),calls)

    def test_already_removed_is_preserved(self):
        out,calls,accounts,_=self.simulate(absent=True)
        self.assertEqual(out.state,"PRESERVED");self.assertEqual(calls,[])

    def test_removal_readback_not_verified_on_errors(self):
        for args in ({"lookup_error":True},{"delete_error":True},{"post_failure":True}):
            with self.subTest(args=args):
                out,calls,_,_=self.simulate(**args)
                self.assertEqual(out.state,"REVIEW")
                self.assertIn(("userdel","ubuntu"),calls)

    def test_transfer_decline_before_secret_write(self):
        runner=mock.Mock()
        runner.exists.return_value=True
        with ExitStack() as stack,redirect_stdout(io.StringIO()):
            for name,val in {"require_managed_totp":None,"verify_no_other_allowusers":None,
                "verify_new_admin":True,"mfa_effective":True,"ssh_context_values":{},
                "pam_totp_module_available":True,"validate_totp_secret":False,"prompt_yes_no":False}.items():
                stack.enter_context(mock.patch.object(h,name,return_value=val))
            stack.enter_context(mock.patch.object(h,"single_admin_file",return_value=Path("certainly-absent-test-file")))
            runner.capture.return_value="yes"
            out=h.transfer_default_mfa(runner,USER,OLD,PORT)
            self.assertEqual(out.state,"SKIPPED")
            runner.run.assert_not_called()

    def test_post_result_explanations_are_honest(self):
        for state in ("VERIFIED","PRESERVED","REVIEW","FAILED","SKIPPED"):
            with self.subTest(state=state),redirect_stdout(io.StringIO()) as out:
                h.show_module_result({"module":"totp","state":state,"status":"example","verification":[]},False)
            self.assertIn("time-based code",out.getvalue())
            if state not in ("VERIFIED","PRESERVED"): self.assertIn("Not confirmed as implemented",out.getvalue())


class Report431(Base):
    def test_color_priority_and_counts(self):
        r=report()
        r["rows"] += [h.health_row("Security","Host firewall","REVIEW","Raw rules"),h.health_row("Health","Disk","CRITICAL","99%"),h.health_row("Maintenance","Cached updates","UNKNOWN","Unavailable")]
        text=h.render_health_report(r)
        self.assertIn("🟢 1 OK   🟠 2 attention   🔴 1 critical",text)
        self.assertIn("PRIORITY ACTIONS",text)
        self.assertIn("🔴 Disk —",text)
        self.assertIn("🟠 Host firewall",text)
        self.assertIn("🟢 RAM",text)
        self.assertIn("🟠 Cached updates",text)
        self.assertIn("not a compliance score",text)

    def test_html_escaped_and_balanced(self):
        r=report();r["host"]="<node>&";r["rows"][0]["detail"]="usage < 50% & okay"
        chunk=h.health_report_chunks(r)[0]
        self.assertIn("&lt;node&gt;&amp;",chunk)
        self.assertIn("usage &lt; 50% &amp; okay",chunk)
        self.assertNotIn("<node>",chunk)
        self.assertEqual(chunk.count("<b>"),chunk.count("</b>"))

    def test_no_truncation_of_long_reports(self):
        r=report();r["rows"]=[h.health_row("Security",f"Check {i}","WARN","🟠"*200) for i in range(40)]
        chunks=h.health_report_chunks(r)
        self.assertGreater(len(chunks),1)
        for part in chunks:
            self.assertLessEqual(len(part.encode("utf-16-le"))//2,3500)
            self.assertEqual(part.count("<b>"),part.count("</b>"))
        for i in range(40):
            self.assertIn(f"<b>Check {i}</b>","\n".join(chunks))

    def test_empty_snapshot_is_not_green(self):
        r=report();r["rows"]=[]
        self.assertIn("ATTENTION",h.render_health_report(r).splitlines()[0])

    def test_unknown_group_or_invalid_state_fails_closed(self):
        for row in ({"group":"unexpected","control":"a","detail":"b","status":"OK"},{"group":"Health","control":"a","detail":"b","status":"PASS"}):
            r=report();r["rows"]=[row]
            with self.assertRaises(ValueError):h.health_report_chunks(r)

class Transfer431(Base):
    def transfer_fixture(self, *, existing=True, deny=True, login=True):
        from test_mfa_telegram_recovery import PAM,COMMON,SSH,BASE,MFA
        runner=mock.Mock()
        runner.exists.return_value=True
        runner.capture.return_value="yes"
        runner.run.return_value=result()
        with tempfile.TemporaryDirectory() as td, ExitStack() as stack:
            d=Path(td);pam=d/"sshd.pam";common=d/"common-auth";main=d/"sshd_config";drop=d/"dropins";drop.mkdir()
            pam.write_text(h.build_totp_pam(PAM,COMMON,"ubuntu")[0])
            original_pam=pam.read_text()
            common.write_text(COMMON)
            main.write_text(h.build_totp_sshd(SSH,[],"ubuntu")[0])
            original_ssh=main.read_text()
            stack.enter_context(mock.patch.multiple(h,PAM_SSHD=pam,PAM_COMMON_AUTH=common,SSH_CONFIG_MAIN=main,SSH_CONFIG_DROPIN_DIR=drop))
            guard=mock.Mock();guard.recover.return_value=True
            bm=mock.Mock()
            def write(path,content,mode=None): path.write_text(content)
            def ctx(r,user,port):
                is_personal=h.totp_ssh_block("personal") in main.read_text()
                target="personal" if is_personal else "ubuntu"
                policy=(drop/"01-vps-hardening-sole-admin.conf").exists()
                return dict(MFA if user==target else BASE,allowusers="personal" if policy else "")
            checks={
              "require_managed_totp":None,"verify_root_config":None,"verify_root_ssh_directory":None,
              "verify_new_admin":True,"pam_totp_module_available":True,
              "verify_pam_credential_establishment":None,"backup":bm,"NetworkGuard":guard,
              "ssh_marker":None,"sshd_test":True,"activate_ssh_configuration":None,
              "mfa_login_check":login,
            }
            for name,v in checks.items():stack.enter_context(mock.patch.object(h,name,return_value=v))
            stack.enter_context(mock.patch.object(h,"local_account",side_effect={"personal":USER,"ubuntu":OLD}.get))
            stack.enter_context(mock.patch.object(h,"ssh_context_values",side_effect=ctx))
            stack.enter_context(mock.patch.object(h,"atomic_write",side_effect=write))
            stack.enter_context(mock.patch.object(h,"validate_totp_secret",side_effect=[False,True] if not existing else [True]))
            stack.enter_context(mock.patch.object(h,"prompt_yes_no",side_effect=lambda q,**kw:deny if "old Ubuntu SSH" in q else True))
            stack.enter_context(redirect_stdout(io.StringIO()))
            if not deny or not login:
                with self.assertRaises(h.HardeningError):h.transfer_default_mfa(runner,USER,OLD,PORT)
                guard.recover.assert_called_once();guard.confirm.assert_not_called()
            else:
                out=h.transfer_default_mfa(runner,USER,OLD,PORT)
                self.assertEqual(out.state,"VERIFIED")
                guard.confirm.assert_called_once();guard.recover.assert_not_called()
                self.assertEqual(pam.read_text(),h.build_totp_pam(PAM,COMMON,"personal")[0])
                self.assertEqual(main.read_text(),h.build_totp_sshd(SSH,[],"personal")[0])
                self.assertEqual(h.single_admin_file().read_text(),h.single_admin_content("personal"))
                self.assertNotIn(h.totp_pam_block("ubuntu"),pam.read_text())
                self.assertNotIn(h.totp_ssh_block("ubuntu"),main.read_text())
                self.assertEqual(bm.backup_file.call_args.args[0],pam)
                enroll=[c for c in runner.run.call_args_list if c.args[0][0]=="runuser"]
                self.assertEqual(len(enroll),0 if existing else 1)
                if enroll:
                    self.assertEqual(enroll[0].args[0][:4],["runuser","-u","personal","--"])
                    self.assertFalse(enroll[0].kwargs["capture"])
            self.assertIsNone(h._NETWORK_GUARD)
            self.assertFalse(any(c.args[0][0] in ("userdel","chage") for c in runner.run.call_args_list))
            # Original exact fixture must contain default MFA and generated exact blocks.
            self.assertIn(h.totp_pam_block("ubuntu"),original_pam)
            self.assertIn(h.totp_ssh_block("ubuntu"),original_ssh)

    def test_existing_personal_enrollment_retained_in_default_transfer(self):self.transfer_fixture()
    def test_default_transfer_enrolls_new_personal_seed_once(self):self.transfer_fixture(existing=False)
    def test_default_transfer_recovers_if_old_ssh_denied_test_fails(self):self.transfer_fixture(deny=False)
    def test_default_transfer_recovers_if_personal_login_fails(self):self.transfer_fixture(login=False)

    def test_existing_personal_mfa_without_allowlist_does_not_ask_fallback(self):
        runner=mock.Mock()
        with tempfile.TemporaryDirectory() as td,ExitStack() as stack,redirect_stdout(io.StringIO()):
            stack.enter_context(mock.patch.object(h,"SSH_CONFIG_DROPIN_DIR",Path(td)))
            for name,val in {"ssh_activation_mode":"socket","sshd_test":True,"verified_ssh_ports":({PORT},{PORT}),
             "verify_managed_ssh_listeners":None,"choose_totp_account":USER,"read_totp_configuration":("pam","ssh",True),
             "require_managed_totp":None,"mfa_login_check":True,"prompt_yes_no":True}.items():
                stack.enter_context(mock.patch.object(h,name,return_value=val))
            out=h.setup_totp(runner,h.RunOptions(modules="totp"),INFO,PORT,mock.Mock())
            self.assertEqual(out.state,"PRESERVED")
            h.choose_totp_account.assert_called_once()
            runner.run.assert_not_called()

class ConfirmedPackageIssues431(Base):
    def rootkit(self,*,retry_success):
        with tempfile.TemporaryDirectory() as td,ExitStack() as stack,redirect_stdout(io.StringIO()):
            path=Path(td)/"rkhunter.conf"
            before='WEB_CMD="/bin/false"\nUPDATE_MIRRORS=0\n'
            path.write_text(before)
            runner=mock.Mock();runner.exists.return_value=True
            runner.run.side_effect=[result('Invalid WEB_CMD configuration option: Relative pathname: "/bin/false"',1),result("other error" if not retry_success else "",int(not retry_success))]
            stack.enter_context(mock.patch.object(h,"RKHUNTER_CONF",path))
            stack.enter_context(mock.patch.object(h,"verify_root_config"))
            stack.enter_context(mock.patch.object(h,"prompt_yes_no",return_value=True))
            stack.enter_context(mock.patch.object(h,"install_rootkit_scanners"))
            stack.enter_context(mock.patch.object(h,"atomic_write",side_effect=lambda p,t:p.write_text(t)))
            bm=mock.Mock(session_dir=Path(td))
            stack.enter_context(mock.patch.object(h,"backup",return_value=bm))
            cron=stack.enter_context(mock.patch.object(h,"write_rootkit_cron"))
            stack.enter_context(mock.patch.object(h,"verify_cron_job",return_value=[h.evidence("cron","verified")]))
            out=h.setup_rootkit_scanners(runner,h.RunOptions(),INFO,None)
            if retry_success:
                self.assertEqual(out.state,"VERIFIED")
                self.assertEqual(path.read_text(),"WEB_CMD=/bin/false\nUPDATE_MIRRORS=0\n")
                cron.assert_called_once()
            else:
                self.assertEqual(out.state,"FAILED")
                self.assertEqual(path.read_text(),before)
                cron.assert_not_called()

    def test_exact_rkhunter_fix_preserves_update_restriction(self):self.rootkit(retry_success=True)
    def test_rkhunter_unresolved_error_restores_original(self):self.rootkit(retry_success=False)

    def test_sops_unavailable_skipped_without_install_or_key(self):
        runner=mock.Mock();runner.exists.return_value=False;runner.run.return_value=result(rc=100)
        with mock.patch.object(h,"prompt_yes_no",return_value=True),mock.patch.object(h,"install_age",side_effect=AssertionError("no install")),mock.patch.object(h,"install_sops",side_effect=AssertionError("no install")):
            out=h.setup_secrets(runner,h.RunOptions(),INFO,None)
        self.assertEqual(out.state,"SKIPPED")
        runner.run.assert_called_once_with(["apt-cache","show","sops"],check=False)
