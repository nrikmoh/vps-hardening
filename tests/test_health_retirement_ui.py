"""v4.3.0 tests: no real Telegram requests, user deletion, or systemd changes."""
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from types import SimpleNamespace
from unittest import mock
from test_hardening import Base,h

PORT="29872"
USER=SimpleNamespace(pw_name="personal",pw_uid=1001)
OLD=SimpleNamespace(pw_name="ubuntu",pw_uid=1000)
INFO=h.SystemInfo(os_id="ubuntu",provider=h.Provider.ORACLE)
OPTS=h.RunOptions(modules="personalize",retirement_wizard=True)
CFG=h.TelegramConfig("123456:"+"A"*35,"1234567","vps","unknown") # nonfunctional synthetic fixture

def result(stdout="",rc=0):
    return h.CommandResult([],rc,stdout)

def report():
    return {"host":"test-vps","provider":"oracle","timestamp":"2026-12-29 08:00 UTC","rows":[h.health_row("Health","RAM","OK","40% used")]}

class Health430(Base):
    def test_health_is_opt_in_and_aide_last(self):
        self.assertIn("health",h.MODULES)
        for profile in h.PROFILES:
            self.assertNotIn("health",h.selected_modules(h.RunOptions(profile=profile)))
        self.assertEqual(h.selected_modules(h.RunOptions(modules="health,telegram,aide")),["telegram","health","aide"])
        self.assertEqual(h.selected_modules(h.RunOptions(modules="health,telegram,aide",skip_telegram=True)),["aide"])

    def test_health_cli_options_isolated(self):
        self.assertTrue(h.parse_args(["--health-report","--report-format","json"]).health_report)
        self.assertTrue(h.parse_args(["--health-send"]).health_send)
        for args in (["--health-report","--modules","ssh"],["--health-send","--audit-only"],["--health-send","--report-format","json"]):
            with self.subTest(args=args),contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
                h.parse_args(args)

    def test_preview_has_no_apply_or_send(self):
        with mock.patch.object(h.os,"geteuid",return_value=0),mock.patch.object(h,"collect_health_report",return_value=report()),mock.patch.object(h,"health_private_send",side_effect=AssertionError("network send")),mock.patch.object(h,"Logger",side_effect=AssertionError("logger")),mock.patch.object(h,"save_run_state",side_effect=AssertionError("write")),contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(h.main(["--health-report","--report-format","json"]),0)
            self.assertEqual(json.loads(out.getvalue())["rows"][0]["control"],"RAM")

    def test_send_cli_requires_destination_pin_and_defer_lock(self):
        with tempfile.TemporaryDirectory() as td,contextlib.ExitStack() as stack:
            lock=Path(td)/"apply.lock"
            stack.enter_context(mock.patch.object(h,"HEALTH_LOCK",lock))
            stack.enter_context(mock.patch.object(h.os,"geteuid",return_value=0))
            stack.enter_context(mock.patch.object(h.os,"fstat",return_value=SimpleNamespace(st_uid=0,st_mode=0o100600)))
            stack.enter_context(mock.patch.object(h.TelegramConfig,"load",return_value=CFG))
            stack.enter_context(mock.patch.object(h,"health_destination_matches",return_value=False))
            stack.enter_context(mock.patch.object(h,"health_private_send",side_effect=AssertionError("unexpected send")))
            stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
            self.assertEqual(h.health_cli(h.RunOptions(health_send=True)),h.EXIT_PARTIAL)
            with mock.patch.object(h.fcntl,"flock",side_effect=BlockingIOError):
                self.assertEqual(h.health_cli(h.RunOptions(health_send=True)),75)

    def test_send_cli_returns_success_only_for_verified_delivery(self):
        with tempfile.TemporaryDirectory() as td,contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(h,"HEALTH_LOCK",Path(td)/"apply.lock"))
            stack.enter_context(mock.patch.object(h.os,"geteuid",return_value=0))
            stack.enter_context(mock.patch.object(h.os,"fstat",return_value=SimpleNamespace(st_uid=0,st_mode=0o100600)))
            stack.enter_context(mock.patch.object(h.TelegramConfig,"load",return_value=CFG))
            stack.enter_context(mock.patch.object(h,"health_destination_matches",return_value=True))
            stack.enter_context(mock.patch.object(h,"collect_health_report",return_value=report()))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
            with mock.patch.object(h,"health_private_send",return_value=(False,"network")):
                self.assertEqual(h.health_cli(h.RunOptions(health_send=True)),h.EXIT_PARTIAL)
            with mock.patch.object(h,"health_private_send",return_value=(True,"delivered")):
                self.assertEqual(h.health_cli(h.RunOptions(health_send=True)),h.EXIT_OK)

    def test_preview_unknown_is_review_exit(self):
        r=report();r["rows"][0]["status"]="UNKNOWN"
        with mock.patch.object(h.os,"geteuid",return_value=0),mock.patch.object(h,"collect_health_report",return_value=r),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(h.main(["--health-report"]),h.EXIT_FINDINGS)

    def test_allowlist_and_timeout(self):
        runner=h.HealthRunner()
        with mock.patch.object(runner,"exists",return_value=True),mock.patch.object(h.CommandRunner,"run",return_value=result()) as cmd:
            runner.run(h.HEALTH_DF,timeout=300)
            self.assertEqual(cmd.call_args.kwargs["timeout"],5)
            for unsafe in (["apt-get","update"],["systemctl","restart","ssh"],["journalctl","--vacuum-time=1d"],["sshd","-T","-C","user=x,host=bad,addr=127.0.0.1,lport=22"]):
                with self.subTest(unsafe=unsafe),self.assertRaises(h.HardeningError): runner.run(unsafe)
            cmd.assert_called_once()

    def test_df_worst_not_names_and_unknown(self):
        data=result("Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/a 100 4 96 4% /\n/dev/secret 100 92 8 92% /private\n")
        self.assertEqual(h.health_df(data),(2,92))
        self.assertEqual(h.health_percent(92),"WARN")
        self.assertEqual(h.health_percent(99),"CRITICAL")
        self.assertIsNone(h.health_df(result("error",1)))
        self.assertIsNone(h.health_df(result("Filesystem 1024-blocks Used Available Capacity Mounted on\ninvalid")))

    def test_event_counts_do_not_transmit_messages_or_ip(self):
        runner=mock.Mock()
        secret="PRIVATE_TOKEN test 192.0.2.99"
        def cmd(args,**kw):
            if args==h.HEALTH_SSH_JOURNAL: return result(json.dumps({"MESSAGE":"Failed publickey for "+secret})+"\n"+json.dumps({"MESSAGE":"Accepted publickey for "+secret}))
            if args==h.HEALTH_ERROR_JOURNAL: return result(json.dumps({"MESSAGE":"service error "+secret}))
            if args==["fail2ban-client","status","sshd"]: return result("Currently failed: 1\nTotal failed: 5\nCurrently banned: 2\nTotal banned: 3\nBanned IP list: "+secret)
            return result("tcp LISTEN 0 100 192.0.2.99:22\n")
        runner.run.side_effect=cmd
        rows=h.health_events(runner)
        serialized=json.dumps(rows)
        self.assertIn("1 matched in 2",serialized)
        self.assertIn("2 banned now",serialized)
        self.assertNotIn("192.0.2.99",serialized)
        self.assertNotIn("PRIVATE_TOKEN",serialized)

    def test_journal_parse_failure_unknown_not_zero(self):
        self.assertIsNone(h.health_journal(result("malformed")))
        self.assertIsNone(h.health_journal(result("",1)))

    def test_capped_journal_explicit(self):
        runner=mock.Mock()
        runner.run.side_effect=lambda *args,**kw:result("\n".join(json.dumps({"MESSAGE":"Accepted publickey"}) for _ in range(h.HEALTH_JOURNAL_LIMIT))) if args[0]==h.HEALTH_SSH_JOURNAL else result("",1)
        rows=h.health_events(runner)
        row=next(x for x in rows if x["control"].startswith("SSH failures"))
        self.assertEqual(row["status"],"REVIEW")
        self.assertIn("capped",row["detail"])

    def test_alert_state_priority(self):
        r=report();r["rows"].append(h.health_row("Security","Default account","WARN","present"))
        self.assertIn("ATTENTION",h.render_health_report(r))
        r["rows"].append(h.health_row("Health","Disk","CRITICAL","99%"))
        self.assertIn("CRITICAL",h.render_health_report(r).splitlines()[0])

    def test_group_chat_rejected_before_api(self):
        runner=mock.Mock(dry_run=False)
        with mock.patch.object(h.TelegramNotifier,"api",side_effect=AssertionError("must not contact API")):
            self.assertFalse(h.health_private_send(h.TelegramConfig(CFG.token,"-1001","vps","unknown"),report(),runner)[0])

    def test_private_chat_kind_and_id_required(self):
        runner=mock.Mock(dry_run=False)
        for chat in ({"type":"group","id":int(CFG.chat_id)},{"type":"private","id":42}):
            with self.subTest(chat=chat),mock.patch.object(h.TelegramNotifier,"api",return_value=h.TelegramAPIResult(True,chat)) as api:
                self.assertFalse(h.health_private_send(CFG,report(),runner)[0]);api.assert_called_once()

    def test_send_checks_recipient_response(self):
        runner=mock.Mock(dry_run=False)
        private={"type":"private","id":int(CFG.chat_id)}
        responses=[h.TelegramAPIResult(True,private),h.TelegramAPIResult(True,{"chat":private})]
        with mock.patch.object(h.TelegramNotifier,"api",side_effect=responses) as api:
            self.assertTrue(h.health_private_send(CFG,report(),runner)[0])
            self.assertEqual(api.call_args_list[0].args[0],"getChat")
            payload=api.call_args_list[1].args[1]
            self.assertNotIn("parse_mode",payload)
            self.assertNotIn(CFG.token,payload["text"])
        with mock.patch.object(h.TelegramNotifier,"api",side_effect=[responses[0],h.TelegramAPIResult(True,{"chat":{"type":"private","id":42}})]):
            self.assertFalse(h.health_private_send(CFG,report(),runner)[0])

    def test_report_split_keeps_all_findings(self):
        runner=mock.Mock(dry_run=False);private={"type":"private","id":int(CFG.chat_id)}
        r=report();r["rows"]=[h.health_row("Security",f"Check {i}","WARN","x"*350) for i in range(30)]
        with mock.patch.object(h.TelegramNotifier,"api",side_effect=lambda method,payload:h.TelegramAPIResult(True,private if method=="getChat" else {"chat":private})) as api:
            self.assertTrue(h.health_private_send(CFG,r,runner)[0])
            payloads=[c.args[1]["text"] for c in api.call_args_list[1:]]
            self.assertGreater(len(payloads),1);self.assertTrue(all(len(x)<3900 for x in payloads))
            self.assertIn("Check 29",payloads[-1])

    def test_destination_pin_refuses_changed_token_or_chat(self):
        with tempfile.TemporaryDirectory() as td,mock.patch.object(h,"secure_health_dir"),mock.patch.object(h,"verify_root_config"):
            p=Path(td)/"consent";p.write_text(h.health_destination_content(CFG));p.chmod(0o600)
            with mock.patch.object(h,"HEALTH_DESTINATION",p):
                self.assertTrue(h.health_destination_matches(CFG))
                self.assertFalse(h.health_destination_matches(h.TelegramConfig(CFG.token,"42","vps","unknown")))
                self.assertFalse(h.health_destination_matches(h.TelegramConfig("123456:"+"B"*35,CFG.chat_id,"vps","unknown")))
                self.assertNotIn(CFG.token,p.read_text())
                p.chmod(0o644);self.assertFalse(h.health_destination_matches(CFG))

    def test_schedule_strict_and_persistent(self):
        for value in ("24:00","8:00","08:30\nExecStart=/bin/sh","08:60"):
            with self.subTest(value=value),self.assertRaises(h.HardeningError):h.health_units(value)
        service,timer=h.health_units("08:30")
        self.assertIn("OnCalendar=*-*-* 08:30:00",timer)
        self.assertIn("Persistent=true",timer)
        self.assertIn("ProtectSystem=strict",service)
        self.assertIn("Type=exec",service)
        self.assertIn("RuntimeMaxSec=300",service)
        self.assertNotIn("Type=oneshot",service)
        self.assertIn("RestartForceExitStatus=75",service)
        self.assertNotIn(CFG.token,service+timer)
        self.assertNotIn("PrivateTmp=true",service)

    def test_native_systemd_unit_validation(self):
        if not shutil.which("systemd-analyze"):
            if os.getenv("VPS_HARDEN_REQUIRE_SYSTEMD_VERIFY")=="1": self.fail("systemd-analyze required")
            self.skipTest("systemd-analyze absent")
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)
            service,timer=h.health_units("08:30")
            svc=p/h.HEALTH_SERVICE_NAME;tmr=p/h.HEALTH_TIMER_NAME
            # Avoid requiring a deployed root-owned agent to validate generated file syntax.
            svc.write_text(service.replace(str(h.HEALTH_AGENT),str(Path(h.__file__).resolve())))
            tmr.write_text(timer)
            calendar=subprocess.run(["systemd-analyze","calendar","*-*-* 08:30:00"],capture_output=True,text=True,timeout=20)
            self.assertEqual(calendar.returncode,0,calendar.stderr)
            check=subprocess.run(["systemd-analyze","verify",str(svc),str(tmr)],capture_output=True,text=True,timeout=30)
            if check.returncode and not Path("/run/systemd/system").exists() and os.getenv("VPS_HARDEN_REQUIRE_SYSTEMD_VERIFY")!="1":
                self.skipTest("local environment does not run systemd; unit verify requires CI")
            self.assertEqual(check.returncode,0,check.stderr)

    def installer(self,*,confirm=True,deliver=True,timer_active=True,verify_error=False):
        with tempfile.TemporaryDirectory() as td,contextlib.ExitStack() as stack:
            root=Path(td);directory=root/"agent";pin=root/"destination"
            service=root/h.HEALTH_SERVICE_NAME;timer=root/h.HEALTH_TIMER_NAME;agent=directory/"health-agent.py"
            runner=mock.Mock(dry_run=False)
            runner.run.side_effect=lambda argv,**kw: (_ for _ in ()).throw(h.HardeningError("verify error")) if verify_error and argv[:2]==["systemd-analyze","verify"] else result("inactive" if argv[:2]==["systemctl","is-active"] else "disabled" if argv[:2]==["systemctl","is-enabled"] else "")
            runner.capture.side_effect=lambda argv,**kw: "UTC" if argv[0]=="timedatectl" else "enabled" if argv[:2]==["systemctl","is-enabled"] else "active" if argv[:2]==["systemctl","is-active"] and timer_active else "inactive" if argv[:2]==["systemctl","is-active"] else "Tue 08:00 UTC"
            stack.enter_context(mock.patch.multiple(h,HEALTH_DIR=directory,HEALTH_AGENT=agent,HEALTH_SERVICE=service,HEALTH_TIMER=timer,HEALTH_DESTINATION=pin,TELEGRAM_CONF_DIR=root))
            stack.enter_context(mock.patch.object(h,"secure_health_dir"))
            stack.enter_context(mock.patch.object(h,"verify_root_config"))
            stack.enter_context(mock.patch.object(h.TelegramConfig,"load",return_value=CFG))
            stack.enter_context(mock.patch.object(h,"collect_health_report",return_value=report()))
            stack.enter_context(mock.patch.object(h,"health_private_send",return_value=(deliver,"test")))
            stack.enter_context(mock.patch.object(h,"prompt_yes_no",side_effect=[True,confirm]))
            stack.enter_context(mock.patch.object(h,"prompt_input",return_value="08:30"))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            bm=h.BackupManager(root/"backups",runner);h.BACKUP=bm
            if not deliver or not confirm:
                out=h.setup_health(runner,h.RunOptions(modules="health"),INFO,None)
                self.assertEqual(out.state,"FAILED" if not deliver else "REVIEW")
                self.assertFalse(timer.exists());self.assertFalse(agent.exists());self.assertFalse(pin.exists())
            elif verify_error or not timer_active:
                with self.assertRaises(h.HardeningError):
                    h.setup_health(runner,h.RunOptions(modules="health"),INFO,None)
                bm.rollback()
                self.assertFalse(timer.exists());self.assertFalse(agent.exists());self.assertFalse(pin.exists())
                self.assertFalse(bm.rollback_errors)
            else:
                out=h.setup_health(runner,h.RunOptions(modules="health"),INFO,None)
                self.assertEqual(out.state,"REVIEW") # actual timer-triggered process not yet tested
                self.assertTrue(timer.is_file());self.assertTrue(agent.is_file());self.assertTrue(pin.is_file())
                self.assertEqual(agent.stat().st_mode&0o777,0o600)
                self.assertIn("OnCalendar=*-*-* 08:30:00",timer.read_text())
                self.assertTrue(h.health_destination_matches(CFG))
                self.assertIn(mock.call(["systemctl","enable","--now",h.HEALTH_TIMER_NAME]),runner.run.call_args_list)

    def test_install_requires_delivery(self): self.installer(deliver=False)
    def test_install_requires_operator_confirmation(self): self.installer(confirm=False)
    def test_install_reads_back_timer_and_agent(self): self.installer()
    def test_install_rolls_back_invalid_unit(self): self.installer(verify_error=True)
    def test_install_rolls_back_inactive_timer(self): self.installer(timer_active=False)


class Retirement430(Base):
    def test_retire_cli_and_rotation_modes(self):
        a=h.parse_args(["--retire-default-account"])
        self.assertTrue(a.retirement_wizard);self.assertEqual(a.modules,"personalize");self.assertFalse(a.interactive_menu)
        a=h.parse_args(["--rotate-totp"])
        self.assertTrue(a.rotate_totp);self.assertEqual(a.modules,"totp")
        with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
            h.parse_args(["--retire-default-account","--modules","ssh"])

    def stage(self,*,caller="personal",target="personal",exclusive=True,expiry="",reboot=False,receipt=None,old=OLD):
        runner=mock.Mock()
        with mock.patch.dict(os.environ,{"SUDO_USER":caller}),mock.patch.object(h,"managed_mfa_user",return_value=target),mock.patch.object(h,"local_account",side_effect={"personal":USER,"ubuntu":old}.get),mock.patch.object(h,"require_managed_totp"),mock.patch.object(h,"exclusive_admin_policy",return_value=exclusive),mock.patch.object(h,"old_account_expiry",return_value=expiry),mock.patch.object(h,"retirement_reboot_verified",return_value=reboot),mock.patch.object(h,"read_retirement_receipt",return_value=receipt):
            return h.retirement_stage(runner,INFO,PORT)

    def test_retirement_stage_guards(self):
        self.assertEqual(self.stage(old=None),"done")
        self.assertEqual(self.stage(target=None),"mfa-needed")
        self.assertEqual(self.stage(caller="ubuntu"),"switch-user")
        self.assertEqual(self.stage(exclusive=False),"restrict")
        self.assertEqual(self.stage(),"expire")
        receipt={"admin_uid":1001,"old_uid":1000,"expiry":"1"}
        self.assertEqual(self.stage(expiry="1"),"expire")
        self.assertEqual(self.stage(expiry="1",receipt=receipt),"reboot")
        self.assertEqual(self.stage(expiry="1",reboot=True,receipt=receipt),"remove")

    def test_wizard_never_advances_two_stages(self):
        with mock.patch.object(h,"retirement_stage",return_value="restrict"),mock.patch.object(h,"prompt_yes_no",return_value=True),mock.patch.object(h,"finalize_single_admin",return_value=h.outcome("done","VERIFIED")) as finalize,mock.patch.object(h,"retire_ubuntu",side_effect=AssertionError("must not expire or delete in restriction step")),contextlib.redirect_stdout(io.StringIO()):
            h.retirement_wizard(mock.Mock(),OPTS,INFO,PORT)
            finalize.assert_called_once()

    def test_wizard_blocks_retirement_if_enrollment_shared(self):
        with mock.patch.object(h,"retirement_stage",return_value="restrict"),mock.patch.object(h,"prompt_yes_no",side_effect=[True,False]),mock.patch.object(h,"finalize_single_admin",side_effect=AssertionError("do not restrict")),contextlib.redirect_stdout(io.StringIO()) as out:
            result=h.retirement_wizard(mock.Mock(),OPTS,INFO,PORT)
            self.assertEqual(result.state,"SKIPPED")
            self.assertIn("--rotate-totp",out.getvalue())

    def test_wizard_reboot_requires_no_mutations(self):
        with mock.patch.object(h,"retirement_stage",return_value="reboot"),mock.patch.object(h,"retire_ubuntu",side_effect=AssertionError("premature removal")),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(h.retirement_wizard(mock.Mock(),OPTS,INFO,PORT).state,"REVIEW")

    def test_menu_maintenance_actions(self):
        for option,module,flag in (("13","personalize","retirement_wizard"),("14","health",None),("15",None,"health_report"),("16","totp","rotate_totp"),("17","personalize",None)):
            opts=h.RunOptions()
            with self.subTest(option=option),mock.patch.object(h,"gather_system_info",return_value=INFO),mock.patch.object(h,"retirement_menu_task"),mock.patch("builtins.input",return_value=option),contextlib.redirect_stdout(io.StringIO()):
                self.assertTrue(h.interactive_plan(opts))
                self.assertEqual(opts.modules,module)
                if flag:self.assertTrue(getattr(opts,flag))

    def test_rotation_refuses_sole_admin(self):
        with tempfile.TemporaryDirectory() as td, mock.patch.object(h,"managed_mfa_user",return_value="personal"),mock.patch.object(h,"single_admin_file",return_value=Path(td)/"policy"):
            (Path(td)/"policy").write_text("policy")
            with self.assertRaisesRegex(h.HardeningError,"unaffected recovery"):
                h.rotate_managed_totp(mock.Mock(),h.RunOptions(modules="totp",rotate_totp=True),INFO,PORT)

    def test_rotation_switches_seed_and_requires_two_logins(self):
        with tempfile.TemporaryDirectory() as td,contextlib.ExitStack() as stack:
            secret=Path(td)/".google_authenticator";secret.write_text("SYNTHETICOLDSEED\n");secret.chmod(0o600)
            runner=mock.Mock()
            def enrollment(argv,**kwargs):
                self.assertEqual(argv[:4],["runuser","-u","personal","--"])
                self.assertFalse(kwargs["capture"])
                secret.write_text("SYNTHETICNEWSEED\n")
                return result()
            runner.run.side_effect=enrollment
            for name,value in {"managed_mfa_user":"personal","single_admin_file":Path(td)/"absent","local_account":USER,"require_managed_totp":None,"choose_totp_account":OLD,"mfa_effective":True,"ssh_context_values":{},"prompt_yes_no":True,"totp_secret_file":secret,"validate_totp_secret":True}.items():
                stack.enter_context(mock.patch.object(h,name,return_value=value))
            login=stack.enter_context(mock.patch.object(h,"mfa_login_check",return_value=True))
            output=stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            out=h.rotate_managed_totp(runner,h.RunOptions(modules="totp",rotate_totp=True),INFO,PORT)
            self.assertEqual(out.state,"VERIFIED")
            self.assertEqual(login.call_count,3)
            self.assertNotIn("SYNTHETICNEWSEED",output.getvalue())
            self.assertNotIn("SYNTHETICOLDSEED",str(out.checks))

    def test_compact_summary_and_verbose_preserved(self):
        item=h.checked_result("health",h.outcome("schedule verified","VERIFIED",h.evidence("Timer","Detailed verification")),0.5)
        r={"mode":"last apply","results":[item],"checks":[]}
        with contextlib.redirect_stdout(io.StringIO()) as out: h.emit_report(r,h.RunOptions())
        self.assertIn("RUN SUMMARY",out.getvalue());self.assertNotIn("Detailed verification",out.getvalue())
        with contextlib.redirect_stdout(io.StringIO()) as out: h.emit_report(r,h.RunOptions(status=True))
        self.assertIn("Detailed verification",out.getvalue())
