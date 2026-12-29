"""Isolated acceptance fixtures: no real bot, SSH reload or package changes."""
import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
from unittest import mock
import urllib.error
from test_hardening import h, Base
import test_ssh_staged

TOKEN="123456:"+("a"*35)  # synthetic fixture, not a usable credential
PAM="# SSH auth\n@include common-auth\naccount required pam_nologin.so\n@include common-account\n@include common-session\n@include common-password\n"
COMMON="auth [success=1 default=ignore] pam_unix.so nullok\nauth requisite pam_deny.so\nauth required pam_permit.so\nauth optional pam_cap.so\n"
SSH="Include /etc/ssh/sshd_config.d/*.conf\nUsePAM yes\n"
BASE={"usepam":"yes","pubkeyauthentication":"yes","passwordauthentication":"no","authorizedkeyscommand":"none","trustedusercakeys":"none","kbdinteractiveauthentication":"no","authenticationmethods":"any"}
MFA=dict(BASE,kbdinteractiveauthentication="yes",authenticationmethods="publickey,keyboard-interactive:pam")

class Telegram427(Base):
    def notifier(self,id="12345"):
        runner=mock.Mock(dry_run=False)
        return h.TelegramNotifier(h.TelegramConfig(TOKEN,id,"test","192.0.2.1"),runner)

    def test_token_ok_does_not_imply_chat_reachable(self):
        n=self.notifier()
        with mock.patch.object(n,"api",side_effect=[h.TelegramAPIResult(True,{"is_bot":True,"username":"TestBot"}),h.TelegramAPIResult(False,category="chat_not_found",status=400)]) as api:
            self.assertTrue(n.verify_token());self.assertFalse(n.test())
            self.assertEqual(api.call_count,2)
            self.assertNotIn("parse_mode",api.call_args.args[1])
            self.assertEqual(n.last_error,"chat_not_found")

    def test_http_error_classified_and_redacted(self):
        n=self.notifier()
        exc=urllib.error.HTTPError("https://api.telegram.org/bot"+TOKEN+"/sendMessage",400,"bad",{},io.BytesIO(json.dumps({"ok":False,"description":"Bad Request: chat not found "+TOKEN}).encode()))
        with mock.patch.object(h.urllib.request,"urlopen",side_effect=exc):
            self.assertFalse(n.test())
        self.assertEqual(n.last_error,"chat_not_found")
        self.assertNotIn(TOKEN,str(h.GLOBAL_LOG.mock_calls))

    def test_nonbot_getme_rejected(self):
        n=self.notifier()
        with mock.patch.object(n,"api",return_value=h.TelegramAPIResult(True,{"is_bot":False})):
            self.assertFalse(n.verify_token())

    def test_api_ok_false_even_with_http_200(self):
        n=self.notifier();response=mock.MagicMock(status=200)
        response.__enter__.return_value=response
        response.read.return_value=b'{"ok":false,"error_code":400,"description":"Bad Request: chat not found"}'
        with mock.patch.object(h.urllib.request,"urlopen",return_value=response):
            obs=n.api("sendMessage")
        self.assertFalse(obs.ok);self.assertEqual(obs.category,"chat_not_found")

    def test_wrong_chat_result_never_accepted(self):
        n=self.notifier()
        with mock.patch.object(n,"api",return_value=h.TelegramAPIResult(True,{"chat":{"id":54321}})):
            self.assertFalse(n.test())

    def test_format_retries_only_plain_text(self):
        n=self.notifier();good=h.TelegramAPIResult(True,{"chat":{"id":12345}})
        calls=[]
        def api(method,payload):
            calls.append((method,dict(payload)))
            return h.TelegramAPIResult(False,category="formatting",status=400) if len(calls)==1 else good
        with mock.patch.object(n,"api",side_effect=api):
            self.assertTrue(n.send("<b>message</b>"))
        self.assertEqual(calls[0][1]["parse_mode"],"HTML")
        self.assertNotIn("parse_mode",calls[1][1])

    def test_private_pairing_matches_exact_challenge_and_sender(self):
        good={"message":{"chat":{"id":12345,"type":"private"},"from":{"id":12345,"is_bot":False},"text":"VPS-A"}}
        others=[{"message":{"chat":{"id":-100,"type":"group"},"from":{"id":12345,"is_bot":False},"text":"VPS-A"}},{"message":{"chat":{"id":23456,"type":"private"},"from":{"id":12345,"is_bot":False},"text":"VPS-A"}},{"message":{"chat":{"id":23456,"type":"private"},"from":{"id":23456,"is_bot":False},"text":"hello"}}]
        self.assertEqual(h.matching_private_chats(others+[good],"VPS-A"),{"12345"})

    def test_pairing_no_webhook_modification_or_offset_ack(self):
        n=self.notifier();n.runner.capture.return_value="inactive"
        good={"message":{"chat":{"id":12345,"type":"private"},"from":{"id":12345,"is_bot":False},"text":"VPS-AAAAAAAAAAAA"}}
        with mock.patch.object(h.uuid,"uuid4",return_value=SimpleNamespace(hex="a"*32)),mock.patch.object(n,"api",side_effect=[h.TelegramAPIResult(True,{"url":""}),h.TelegramAPIResult(True,[good])]) as api,mock.patch.object(h,"prompt_yes_no",return_value=True),contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(n.pair_private_chat(),"12345")
        self.assertEqual(api.call_args_list,[mock.call("getWebhookInfo"),mock.call("getUpdates",{"timeout":0,"limit":100})])
        self.assertNotIn(TOKEN,output.getvalue());self.assertNotIn("12345",output.getvalue())

    def test_existing_webhook_refused_without_polling(self):
        n=self.notifier()
        with mock.patch.object(n,"api",return_value=h.TelegramAPIResult(True,{"url":"https://example.test"})) as api:
            self.assertIsNone(n.pair_private_chat())
            api.assert_called_once_with("getWebhookInfo")

    def test_wrong_chat_then_pair_and_save_without_reentering_token(self):
        with mock.patch.object(h.TelegramConfig,"load",return_value=None),mock.patch.object(h.TelegramConfig,"save",autospec=True) as save,mock.patch.object(h.TelegramNotifier,"verify_token",return_value=True),mock.patch.object(h.TelegramNotifier,"test",side_effect=[False,True]),mock.patch.object(h.TelegramNotifier,"pair_private_chat",return_value="12345"),mock.patch.object(h,"prompt_yes_no",return_value=True),mock.patch.object(h,"telegram_credentials",return_value=(TOKEN,"777")) as credentials,mock.patch.object(h,"selection_prompt",return_value="1"),mock.patch.object(h,"deploy_readonly_bot",return_value=[]),contextlib.redirect_stdout(io.StringIO()):
            out=h.setup_telegram(mock.Mock(),h.RunOptions(),h.SystemInfo(hostname="test",primary_ip="192.0.2.1"))
        credentials.assert_called_once();save.assert_called_once()
        self.assertEqual(save.call_args.args[0].chat_id,"12345");self.assertEqual(out.state,"VERIFIED")

    def test_api_success_but_no_message_observed_does_not_save(self):
        with mock.patch.object(h.TelegramConfig,"load",return_value=None),mock.patch.object(h.TelegramConfig,"save") as save,mock.patch.object(h.TelegramNotifier,"verify_token",return_value=True),mock.patch.object(h.TelegramNotifier,"test",return_value=True),mock.patch.object(h,"prompt_yes_no",side_effect=lambda q,**kw:"appear" not in q),mock.patch.object(h,"telegram_credentials",return_value=(TOKEN,"12345")),mock.patch.object(h,"selection_prompt",return_value="0"),contextlib.redirect_stdout(io.StringIO()):
            out=h.setup_telegram(mock.Mock(),h.RunOptions(),h.SystemInfo(hostname="test",primary_ip="192.0.2.1"))
        self.assertEqual(out.state,"FAILED");save.assert_not_called()

    def test_group_notifications_do_not_deploy_interactive_service(self):
        runner=mock.Mock()
        self.assertIsNone(h.deploy_readonly_bot(runner,self.notifier("-10012345").cfg))
        runner.run.assert_not_called()

    def test_webhook_prevents_bot_deployment_not_notifications(self):
        runner=mock.Mock()
        with mock.patch.object(h,"prompt_yes_no",return_value=True),mock.patch.object(h.TelegramNotifier,"api",return_value=h.TelegramAPIResult(True,{"url":"https://example.test"})):
            checks=h.deploy_readonly_bot(runner,self.notifier().cfg)
        self.assertEqual(checks[0]["status"],"REVIEW");runner.run.assert_not_called()

    def test_readonly_bot_source_compiles(self):
        compile(h.READONLY_BOT_SOURCE,"bot.py","exec")

    def test_insecure_credential_path_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as td:
            f=Path(td)/"secret";f.write_text("existing");f.chmod(0o644)
            with self.assertRaises(h.HardeningError):h.TelegramConfig.load(f)
            with self.assertRaises(h.HardeningError):self.notifier().cfg.save(f)
            self.assertEqual(f.read_text(),"existing")

class MFA427(Base):
    def test_scoped_pam_preserves_standard_stack_and_no_nullok(self):
        new,ex=h.build_totp_pam(PAM,COMMON,"personal")
        self.assertFalse(ex);self.assertIn("quiet user != personal",new)
        self.assertIn("auth [success=done default=die] pam_google_authenticator.so noskewadj",new)
        self.assertNotIn("nullok",new)
        self.assertEqual(new.replace(h.totp_pam_block("personal"),""),PAM)
        self.assertEqual(h.build_totp_pam(new,COMMON,"personal"),(new,True))

    def test_old_pam_block_requires_recovered_baseline(self):
        old=h.totp_pam_block("personal").replace("auth_err=ignore ignore=ignore default=die","auth_err=ignore default=die")
        with self.assertRaisesRegex(h.HardeningError,"Legacy v4.2.7/4.2.8"):
            h.build_totp_pam(PAM.replace("@include common-auth",old+"@include common-auth"),COMMON,"personal")

    def test_pam_probe_validates_both_accounts_without_writing_system_policy(self):
        with tempfile.TemporaryDirectory() as td:
            common=Path(td)/"common-auth";common.write_text(COMMON)
            runner=mock.Mock()
            def inspect(argv,**kw):
                service=Path(argv[-2])/"vps-hardening-credential-probe"
                self.assertEqual(service.read_text(),h.totp_pam_block("personal")+COMMON)
                self.assertEqual(service.stat().st_mode&0o777,0o600)
                return h.CommandResult(argv,0,"PAM_SETCRED_OK\n")
            runner.run.side_effect=inspect
            with mock.patch.object(h,"PAM_COMMON_AUTH",common),mock.patch.object(h,"verify_root_config"):
                h.verify_pam_credential_establishment(runner,"personal",["personal","ubuntu"])
            self.assertEqual([call.args[0][-1] for call in runner.run.call_args_list],["personal","ubuntu"])
            self.assertEqual(common.read_text(),COMMON)

    def test_pam_probe_failed_closed(self):
        with tempfile.TemporaryDirectory() as td:
            common=Path(td)/"common-auth";common.write_text(COMMON)
            runner=mock.Mock()
            runner.run.return_value=h.CommandResult([],1,"PAM_SETCRED_FAILED:6:0")
            with mock.patch.object(h,"PAM_COMMON_AUTH",common),mock.patch.object(h,"verify_root_config"):
                with self.assertRaisesRegex(h.HardeningError,"before configuration changes"):
                    h.verify_pam_credential_establishment(runner,"personal",["personal","ubuntu"])
            runner.run.assert_called_once()

    def test_pam_custom_auth_and_other_mfa_refused(self):
        for orig,common in [(PAM+"auth required pam_exec.so\n",COMMON),(PAM,COMMON+"auth required pam_duo.so\n"),(PAM+"@include custom\n",COMMON)]:
            with self.subTest(orig=orig,common=common),self.assertRaises(h.HardeningError):
                h.build_totp_pam(orig,common,"personal")

    def test_scoped_ssh_match_at_eof_no_password(self):
        new,ex=h.build_totp_sshd(SSH,["Port 29872\n"],"personal")
        self.assertFalse(ex);self.assertTrue(new.endswith(h.totp_ssh_block("personal")))
        self.assertIn("AuthenticationMethods publickey,keyboard-interactive:pam",new)
        self.assertIn("PasswordAuthentication no",new)
        self.assertEqual(h.build_totp_sshd(new,[],"personal"),(new,True))

    def test_custom_match_or_custom_include_refused(self):
        for drop in ("Match User other\n  PasswordAuthentication yes\n","Include /custom.conf\n"):
            with self.assertRaises(h.HardeningError):h.build_totp_sshd(SSH,[drop],"personal")

    def test_other_managed_account_is_not_replaced(self):
        with self.assertRaises(h.HardeningError):h.build_totp_sshd(SSH+h.totp_ssh_block("other"),[],"personal")

    def test_effective_settings_require_both_factors(self):
        self.assertTrue(h.mfa_effective(MFA,True));self.assertTrue(h.mfa_effective(BASE,False))
        for key,val in [("authenticationmethods","any"),("usepam","no"),("passwordauthentication","yes"),("kbdinteractiveauthentication","no"),("authorizedkeyscommand","/cloud/helper")]:
            self.assertFalse(h.mfa_effective(dict(MFA,**{key:val}),True))

    def test_existing_secret_validated_no_regeneration(self):
        with tempfile.TemporaryDirectory() as td:
            f=Path(td)/".google_authenticator";account=SimpleNamespace(pw_dir=td,pw_uid=os.getuid())
            self.assertFalse(h.validate_totp_secret(account))
            f.write_text("ABCDEFGHIJKLMNOP\n\" TOTP_AUTH\n");f.chmod(0o600)
            self.assertTrue(h.validate_totp_secret(account))
            f.chmod(0o644)
            with self.assertRaises(h.HardeningError):h.validate_totp_secret(account)

    def run_mfa(self,key_only_denied):
        runner=mock.Mock();runner.exists.return_value=True;runner.capture.return_value="yes"
        target=SimpleNamespace(pw_name="personal");fallback=SimpleNamespace(pw_name="ubuntu")
        bm=mock.Mock();guard=mock.Mock();guard.recover.return_value=True
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);pam=root/"pam";common=root/"common";ssh=root/"ssh";drop=root/"drop";drop.mkdir()
            pam.write_text(PAM);common.write_text(COMMON);ssh.write_text(SSH)
            with contextlib.ExitStack() as stack:
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                stack.enter_context(mock.patch.multiple(h,PAM_SSHD=pam,PAM_COMMON_AUTH=common,SSH_CONFIG_MAIN=ssh,SSH_CONFIG_DROPIN_DIR=drop))
                for name,val in {"verify_root_config":None,"ssh_activation_mode":"socket","sshd_test":True,"verified_ssh_ports":({"29872"},{"29872"}),"verify_managed_ssh_listeners":None,"mfa_login_check":True,"pam_totp_module_available":True,"verify_pam_credential_establishment":None,"validate_totp_secret":True,"backup":bm,"NetworkGuard":guard,"atomic_write":None,"activate_ssh_configuration":None,"ssh_marker":None}.items():
                    stack.enter_context(mock.patch.object(h,name,return_value=val))
                stack.enter_context(mock.patch.object(h,"choose_totp_account",side_effect=[target,fallback]))
                stack.enter_context(mock.patch.object(h,"ssh_context_values",side_effect=[BASE,BASE,MFA,BASE]))
                stack.enter_context(mock.patch.object(h,"prompt_yes_no",side_effect=lambda q,**kw:key_only_denied if "key-only login refused" in q else True))
                if key_only_denied:
                    out=h.setup_totp(runner,h.RunOptions(),h.SystemInfo(),"29872",mock.Mock())
                    self.assertEqual(out.state,"VERIFIED")
                    guard.confirm.assert_called_once();guard.recover.assert_not_called()
                    h.activate_ssh_configuration.assert_called_once_with(runner,{"29872"},listener_change=False)
                    self.assertFalse(any("google-authenticator" in c.args[0] for c in runner.run.call_args_list))
                else:
                    with self.assertRaisesRegex(h.HardeningError,"Key-only bypass"):
                        h.setup_totp(runner,h.RunOptions(),h.SystemInfo(),"29872",mock.Mock())
                    guard.recover.assert_called_once();guard.confirm.assert_not_called()
                self.assertIsNone(h._NETWORK_GUARD)

    def test_activation_commits_only_after_confirmations(self):
        self.run_mfa(True)

    def test_key_only_bypass_triggers_recovery(self):
        self.run_mfa(False)

    def test_auth_only_recovery_does_not_stop_network(self):
        with tempfile.TemporaryDirectory() as td:
            base=Path(td)
            (base/"manifest.json").write_text("{}")
            (base/"network.json").write_text(json.dumps({"auth_only":True,"ufw_present":True,"ufw_active":False,"ssh_socket":True,"ssh_service":True,"ssh_ports":["22"]}))
            (base/"ssh-config.changed").touch();(base/"ssh-auth-reload.started").touch()
            (base/"iptables.save").write_text("unused")
            code,commands,receipt=test_ssh_staged.Recovery426.run_helper(self,base)
        self.assertEqual(code,0)
        self.assertNotIn(["systemctl","stop","ssh.service","ssh.socket"],commands)
        self.assertFalse(any(c[0] in ("ufw","iptables-restore","ip6tables-restore") for c in commands))

class Scanner427(Base):
    def test_rkhunter_invalid_config_does_not_install_schedule(self):
        with tempfile.TemporaryDirectory() as td:
            runner=mock.Mock();runner.exists.return_value=True
            runner.run.return_value=h.CommandResult(["rkhunter"],1,"invalid option","error")
            bm=mock.Mock(session_dir=Path(td))
            with mock.patch.object(h,"prompt_yes_no",return_value=True),mock.patch.object(h,"backup",return_value=bm),mock.patch.object(h,"install_rootkit_scanners"),mock.patch.object(h,"write_rootkit_cron") as schedule:
                out=h.setup_rootkit_scanners(runner,h.RunOptions(),h.SystemInfo(),mock.Mock())
            self.assertEqual(out.state,"FAILED");schedule.assert_not_called()
            f=Path(td)/"rkhunter-config-check.txt";self.assertIn("invalid option",f.read_text());self.assertEqual(f.stat().st_mode & 0o777,0o600)

    def test_continue_only_after_safe_optional_failure(self):
        self.assertTrue(h.optional_failure_can_continue("rootkit",h.HardeningError("scanner failed"),[]))
        self.assertFalse(h.optional_failure_can_continue("rootkit",h.HardeningError("Command apt-get failed"),[]))
        self.assertFalse(h.optional_failure_can_continue("rootkit",h.HardeningError("scanner failed"),["rollback error"]))
        self.assertFalse(h.optional_failure_can_continue("totp",h.HardeningError("auth failed"),[]))
        self.assertFalse(h.optional_failure_can_continue("rootkit",KeyboardInterrupt(),[]))
