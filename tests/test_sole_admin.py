"""Regression fixtures for the OCI enrollment incident and staged sole-admin policy."""
import contextlib
import io
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
from unittest import mock
from test_hardening import Base,h
from test_mfa_telegram_recovery import PAM,COMMON,SSH,MFA,BASE

PORT="29872"
PERSONAL=SimpleNamespace(pw_name="nrik",pw_uid=1001)
UBUNTU=SimpleNamespace(pw_name="ubuntu",pw_uid=1000)
OPTIONS=h.RunOptions(modules="personalize")
INFO=h.SystemInfo(os_id="ubuntu")
SECRET='ABCDEFGHIJKLMNOP\n" TOTP_AUTH\n'  # synthetic test only

class Enrollment428(Base):
    def test_authenticator_0400_and_0600_preserved_and_reused(self):
        with tempfile.TemporaryDirectory() as td:
            f=Path(td)/".google_authenticator";f.write_text(SECRET)
            account=SimpleNamespace(pw_dir=td,pw_uid=os.getuid())
            for mode in (0o400,0o600,0o400):
                with self.subTest(mode=mode):
                    f.chmod(mode)
                    self.assertTrue(h.validate_totp_secret(account))
                    self.assertEqual(f.stat().st_mode&0o777,mode)
                    self.assertEqual(f.read_text(),SECRET)

    def test_reject_permissive_modes_with_safe_diagnostic(self):
        with tempfile.TemporaryDirectory() as td:
            f=Path(td)/".google_authenticator";f.write_text(SECRET)
            account=SimpleNamespace(pw_dir=td,pw_uid=os.getuid())
            for mode in (0o644,0o444,0o660,0o700,0o4600):
                with self.subTest(mode=mode):
                    f.chmod(mode)
                    with self.assertRaisesRegex(h.HardeningError,"expected 0400 or 0600") as err:
                        h.validate_totp_secret(account)
                    self.assertNotIn("ABCDEFGHIJKLMNOP",str(err.exception))

    def test_symlink_and_multiple_links_refused(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);file=root/".google_authenticator";target=root/"other"
            target.write_text(SECRET);target.chmod(0o400)
            acct=SimpleNamespace(pw_dir=td,pw_uid=os.getuid())
            file.symlink_to(target)
            with self.assertRaises(h.HardeningError):h.validate_totp_secret(acct)
            file.unlink();os.link(target,file)
            with self.assertRaisesRegex(h.HardeningError,"one link"):h.validate_totp_secret(acct)

    def test_group_writable_home_refused(self):
        with tempfile.TemporaryDirectory() as td:
            acct=SimpleNamespace(pw_dir=td,pw_uid=os.getuid())
            Path(td).chmod(0o770)
            with self.assertRaisesRegex(h.HardeningError,"group/other writable"):h.validate_totp_secret(acct)

    def test_blank_lines_around_pam_include_preserved(self):
        before=PAM.replace("@include common-auth","\n\n@include common-auth")
        after,existing=h.build_totp_pam(before,COMMON,"nrik")
        self.assertFalse(existing)
        self.assertEqual(after.replace(h.totp_pam_block("nrik"),""),before)
        self.assertEqual(h.build_totp_pam(after,COMMON,"nrik"),(after,True))

class ExclusivePolicy428(Base):
    def test_allowusers_output_keeps_all_entries(self):
        runner=mock.Mock()
        runner.run.return_value=h.CommandResult([],0,"allowusers nrik\nallowusers ubuntu\n")
        with mock.patch.object(h,"admin_source_cidr",return_value="192.0.2.1/32"):
            self.assertEqual(h.ssh_context_values(runner,"nrik",PORT)["allowusers"],"nrik ubuntu")

    def test_unmanaged_allowusers_refused(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);main=root/"sshd_config";drop=root/"d";drop.mkdir()
            main.write_text(SSH)
            with mock.patch.multiple(h,SSH_CONFIG_MAIN=main,SSH_CONFIG_DROPIN_DIR=drop),mock.patch.object(h,"verify_root_config"),mock.patch.object(h,"verify_root_ssh_directory"):
                h.verify_no_other_allowusers("nrik")
                (drop/"other.conf").write_text("AllowUsers ubuntu\n")
                with self.assertRaisesRegex(h.HardeningError,"unmanaged AllowUsers"):
                    h.verify_no_other_allowusers("nrik")

    def test_exact_policy_excludes_root_and_default_and_rejects_extra_users(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);main=root/"sshd_config";drop=root/"d";drop.mkdir()
            main.write_text(SSH)
            with mock.patch.multiple(h,SSH_CONFIG_MAIN=main,SSH_CONFIG_DROPIN_DIR=drop),mock.patch.object(h,"verify_root_config"),mock.patch.object(h,"verify_root_ssh_directory"),mock.patch.object(h,"local_account",return_value=UBUNTU):
                h.single_admin_file().write_text(h.single_admin_content("nrik"))
                def values(r,user,port):return dict(MFA if user=="nrik" else BASE,allowusers="nrik")
                with mock.patch.object(h,"ssh_context_values",side_effect=values) as contexts:
                    self.assertTrue(h.exclusive_admin_policy(mock.Mock(),"nrik",PORT))
                    self.assertEqual([c.args[1] for c in contexts.call_args_list],["nrik","root","ubuntu"])
                with mock.patch.object(h,"ssh_context_values",return_value=dict(MFA,allowusers="nrik ubuntu")):
                    self.assertFalse(h.exclusive_admin_policy(mock.Mock(),"nrik",PORT))
                with mock.patch.object(h,"ssh_context_values",return_value=dict(BASE,allowusers="nrik")):
                    self.assertFalse(h.exclusive_admin_policy(mock.Mock(),"nrik",PORT))

    def test_default_account_cannot_be_sole_personal_user(self):
        for name in ("ubuntu","root","nrik ubuntu","nrik*"):
            with self.subTest(name=name),self.assertRaises(h.HardeningError):
                h.single_admin_content(name)

    def finalization(self,*,console=True,denied=True,mfa=True):
        r=mock.Mock();r.run.return_value=h.CommandResult([],0,"sudo")
        bm=mock.Mock();guard=mock.Mock();guard.recover.return_value=True
        with tempfile.TemporaryDirectory() as td,contextlib.ExitStack() as stack:
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            stack.enter_context(mock.patch.dict(os.environ,{"SUDO_USER":"nrik"}))
            stack.enter_context(mock.patch.object(h,"SSH_CONFIG_DROPIN_DIR",Path(td)))
            stack.enter_context(mock.patch.object(h,"local_account",side_effect={"nrik":PERSONAL,"ubuntu":UBUNTU}.get))
            for name,val in {"require_managed_totp":None,"verify_no_other_allowusers":None,"exclusive_admin_policy":True,"sshd_test":True,"NetworkGuard":guard,"backup":bm,"atomic_write":None,"ssh_marker":None,"activate_ssh_configuration":None}.items():
                stack.enter_context(mock.patch.object(h,name,return_value=val))
            stack.enter_context(mock.patch.object(h,"mfa_login_check",side_effect=[True,mfa]))
            def confirm(q,**kw):
                if "console login" in q:return console
                if "ubuntu SSH login denied" in q:return denied
                return True
            stack.enter_context(mock.patch.object(h,"prompt_yes_no",side_effect=confirm))
            if not console:
                result=h.finalize_single_admin(r,OPTIONS,INFO,PORT)
                self.assertEqual(result.state,"SKIPPED")
                guard.arm.assert_not_called();h.atomic_write.assert_not_called()
            elif denied and mfa:
                result=h.finalize_single_admin(r,OPTIONS,INFO,PORT)
                self.assertEqual(result.state,"VERIFIED");guard.confirm.assert_called_once()
                h.activate_ssh_configuration.assert_called_once_with(r,{PORT},listener_change=False)
                h.atomic_write.assert_called_once_with(h.single_admin_file(),h.single_admin_content("nrik"),0o644)
            else:
                with self.assertRaises(h.HardeningError):h.finalize_single_admin(r,OPTIONS,INFO,PORT)
                guard.recover.assert_called_once();guard.confirm.assert_not_called()
            self.assertIsNone(h._NETWORK_GUARD)
            self.assertFalse(any(c.args[0][0] in ("chage","userdel","iptables","ufw") for c in r.run.call_args_list))

    def test_finalize_commits_after_both_login_checks(self):self.finalization()
    def test_finalize_refuses_unverified_console(self):self.finalization(console=False)
    def test_finalize_recovers_on_failed_mfa(self):self.finalization(mfa=False)
    def test_finalize_recovers_on_default_login_not_denied(self):self.finalization(denied=False)

    def test_existing_sole_admin_totp_rerun_needs_no_retired_fallback(self):
        runner=mock.Mock()
        with tempfile.TemporaryDirectory() as td,contextlib.ExitStack() as stack:
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            stack.enter_context(mock.patch.object(h,"SSH_CONFIG_DROPIN_DIR",Path(td)))
            h.single_admin_file().write_text(h.single_admin_content("nrik"))
            for name,val in {"ssh_activation_mode":"socket","sshd_test":True,"verified_ssh_ports":({PORT},{PORT}),"verify_managed_ssh_listeners":None,"choose_totp_account":PERSONAL,"read_totp_configuration":("pam","ssh",True),"require_managed_totp":None,"exclusive_admin_policy":True,"mfa_login_check":True,"prompt_yes_no":True}.items():
                stack.enter_context(mock.patch.object(h,name,return_value=val))
            out=h.setup_totp(runner,h.RunOptions(modules="totp"),INFO,PORT,mock.Mock())
            self.assertEqual(out.state,"PRESERVED")
            h.choose_totp_account.assert_called_once();runner.run.assert_not_called()

class Retirement428(Base):
    def init_retirement(self,stack,*,mfa=True,exclusive=True,reboot=True,expiry="1",deleted=False,console=True):
        r=mock.Mock()
        def run(args,**kw):
            if args[0]=="id":return h.CommandResult(args,0,"sudo")
            if args[0]=="sshd":return h.CommandResult(args,0,"usepam yes")
            if args[0]=="ps":return h.CommandResult(args,1,"")
            return h.CommandResult(args,0)
        r.run.side_effect=run
        get=lambda name: None if name=="ubuntu" and deleted and any(c.args[0][0]=="userdel" for c in r.run.call_args_list) else {"ubuntu":UBUNTU,"nrik":PERSONAL}.get(name)
        stack.enter_context(mock.patch.dict(os.environ,{"SUDO_USER":"nrik"}))
        stack.enter_context(mock.patch.object(h,"local_account",side_effect=get))
        stack.enter_context(mock.patch.object(h,"require_managed_totp",side_effect=None if mfa else h.HardeningError("MFA not verified")))
        stack.enter_context(mock.patch.object(h,"exclusive_admin_policy",return_value=exclusive))
        stack.enter_context(mock.patch.object(h,"mfa_login_check",return_value=True))
        stack.enter_context(mock.patch.object(h,"old_account_expiry",return_value=expiry))
        stack.enter_context(mock.patch.object(h,"retirement_reboot_verified",return_value=reboot))
        stack.enter_context(mock.patch.object(h,"prompt_yes_no",side_effect=lambda q,**kw:console if "serial console" in q else True))
        stack.enter_context(mock.patch.object(h,"prompt_input",return_value="REMOVE ubuntu"))
        stack.enter_context(mock.patch.object(h,"record_retirement_expiry"))
        stack.enter_context(mock.patch.object(h,"backup",return_value=mock.Mock()))
        return r

    def test_no_retirement_without_managed_mfa_or_exclusive_allowlist(self):
        for mfa,exclusive in ((False,True),(True,False)):
            with contextlib.ExitStack() as stack:
                r=self.init_retirement(stack,mfa=mfa,exclusive=exclusive)
                with self.assertRaises(h.HardeningError):h.retire_ubuntu(r,OPTIONS,INFO,PORT,delete=True)
                self.assertFalse(any(c.args[0][0]=="userdel" for c in r.run.call_args_list))

    def test_deletion_refuses_same_boot(self):
        with contextlib.ExitStack() as stack:
            r=self.init_retirement(stack,reboot=False)
            with self.assertRaisesRegex(h.HardeningError,"earlier boot"):h.retire_ubuntu(r,OPTIONS,INFO,PORT,delete=True)
            self.assertFalse(any(c.args[0][0]=="userdel" for c in r.run.call_args_list))

    def test_deletion_refuses_unverified_console(self):
        with contextlib.ExitStack() as stack:
            r=self.init_retirement(stack,console=False)
            self.assertEqual(h.retire_ubuntu(r,OPTIONS,INFO,PORT,delete=True).state,"SKIPPED")
            self.assertFalse(any(c.args[0][0]=="userdel" for c in r.run.call_args_list))

    def test_deletion_only_after_expiry_reboot_and_mfa(self):
        with contextlib.ExitStack() as stack:
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            r=self.init_retirement(stack,deleted=True)
            result=h.retire_ubuntu(r,OPTIONS,INFO,PORT,delete=True)
            self.assertEqual(result.state,"VERIFIED")
            self.assertIn(mock.call(["userdel","ubuntu"]),r.run.call_args_list)
            self.assertEqual(h.mfa_login_check.call_count,2)

    def test_already_expired_account_records_checkpoint_without_deleting(self):
        with contextlib.ExitStack() as stack:
            r=self.init_retirement(stack,expiry="1")
            result=h.retire_ubuntu(r,OPTIONS,INFO,PORT)
            self.assertEqual(result.state,"PRESERVED")
            h.record_retirement_expiry.assert_called_once_with(PERSONAL,UBUNTU,"1")
            self.assertFalse(any(c.args[0][0]=="userdel" for c in r.run.call_args_list))

    def test_new_expiration_records_current_boot_and_registers_undo(self):
        with contextlib.ExitStack() as stack:
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            r=self.init_retirement(stack,expiry="")
            h.old_account_expiry.side_effect=["","1"]
            result=h.retire_ubuntu(r,OPTIONS,INFO,PORT)
            self.assertEqual(result.state,"VERIFIED")
            self.assertIn(mock.call(["chage","-E","1","ubuntu"]),r.run.call_args_list)
            h.backup.return_value.register_undo.assert_called_once()
            h.record_retirement_expiry.assert_called_once_with(PERSONAL,UBUNTU,"1",force=True)

    def test_boot_receipt_requires_matching_identity_expiry_and_different_boot(self):
        receipt={"old_uid":1000,"admin_uid":1001,"expiry":"1","boot_id":"old"}
        with mock.patch.object(h,"read_retirement_receipt",return_value=receipt),mock.patch.object(h,"current_boot_id",return_value="old"):
            self.assertFalse(h.retirement_reboot_verified(PERSONAL,UBUNTU,"1"))
        with mock.patch.object(h,"read_retirement_receipt",return_value=receipt),mock.patch.object(h,"current_boot_id",return_value="new"):
            self.assertTrue(h.retirement_reboot_verified(PERSONAL,UBUNTU,"1"))
            self.assertFalse(h.retirement_reboot_verified(PERSONAL,UBUNTU,"2"))
            self.assertFalse(h.retirement_reboot_verified(SimpleNamespace(pw_uid=1002),UBUNTU,"1"))
