"""Network and SSH terminal regression tests. No real firewall mutations."""
import contextlib
import io
import os
import pathlib
import pty
import select
import tempfile
import threading
import time
from unittest import mock

from test_hardening import h, Base


def result(args, text="", rc=0):
    return h.CommandResult(args, rc, text)


class NetworkUX(Base):
    def test_ss_parser_both_formats_and_peer_not_counted(self):
        self.assertEqual(h.listening_ports("LISTEN 0 128 0.0.0.0:29872 0.0.0.0:*\n0 128 [::]:22 [::]:*\nESTAB 0 0 1.2.3.4:99 1.2.3.4:22"), {"22","29872"})

    def test_active_port_never_retired(self):
        with mock.patch.object(h,"verified_ssh_ports",side_effect=AssertionError("unexpected inspection")),contextlib.redirect_stdout(io.StringIO()):
            out,record=h.retire_ssh_port(mock.Mock(),h.SystemInfo(),"22","00022")
        self.assertEqual(out.state,"SKIPPED")
        self.assertIsNone(record)

    def test_decline_remains_no_mutation(self):
        with mock.patch.object(h,"verified_ssh_ports",return_value=({"29872"},{"29872","22"})),mock.patch.object(h,"prompt_yes_no",return_value=False),mock.patch.object(h,"repair_old_ssh_listener") as repair,contextlib.redirect_stdout(io.StringIO()):
            out,record=h.retire_ssh_port(mock.Mock(),h.SystemInfo(),"29872","22")
        repair.assert_not_called()
        self.assertEqual(out.state,"SKIPPED");self.assertIsNone(record)

    def test_fresh_login_required_before_mutation(self):
        with mock.patch.object(h,"verified_ssh_ports",return_value=({"29872"},{"29872","22"})),mock.patch.object(h,"prompt_yes_no",return_value=True),mock.patch.object(h,"fresh_admin_login",return_value=False),mock.patch.object(h,"repair_old_ssh_listener") as repair,contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(h.HardeningError):
                h.retire_ssh_port(mock.Mock(),h.SystemInfo(),"29872","22")
        repair.assert_not_called()

    def test_retirement_requires_post_change_login(self):
        with mock.patch.object(h,"verified_ssh_ports",return_value=({"29872"},{"29872"})),mock.patch.object(h,"prompt_yes_no",return_value=True),mock.patch.object(h,"fresh_admin_login",side_effect=[True,False]),mock.patch.object(h,"repair_old_ssh_listener",return_value=True),mock.patch.object(h,"firewall_kind",return_value="iptables"),mock.patch.object(h,"raw_input_rule",return_value=h.evidence("rule","test")),contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(h.HardeningError):
                h.retire_ssh_port(mock.Mock(),h.SystemInfo(),"29872","22")

    def test_missing_ipv6_or_external_test_is_review(self):
        with mock.patch.object(h,"verified_ssh_ports",return_value=({"29872"},{"29872"})),mock.patch.object(h,"prompt_yes_no",return_value=True),mock.patch.object(h,"fresh_admin_login",return_value=True),mock.patch.object(h,"repair_old_ssh_listener",return_value=True),mock.patch.object(h,"firewall_kind",return_value="iptables"),mock.patch.object(h,"raw_input_rule",side_effect=[h.evidence("IPv4","test"),h.evidence("IPv6","unknown","REVIEW")]),mock.patch.object(h,"external_port_observation",return_value="not tested"),contextlib.redirect_stdout(io.StringIO()):
            out,record=h.retire_ssh_port(mock.Mock(),h.SystemInfo(),"29872","22")
        self.assertEqual(out.state,"REVIEW");self.assertTrue(record["local_closed"])

    def test_success_only_scoped_and_external(self):
        with mock.patch.object(h,"verified_ssh_ports",return_value=({"29872"},{"29872"})),mock.patch.object(h,"prompt_yes_no",return_value=True),mock.patch.object(h,"fresh_admin_login",return_value=True),mock.patch.object(h,"repair_old_ssh_listener",return_value=True),mock.patch.object(h,"firewall_kind",return_value="iptables"),mock.patch.object(h,"raw_input_rule",return_value=h.evidence("family","test")) as apply,mock.patch.object(h,"external_port_observation",return_value="old unreachable / new reachable from tested client"),contextlib.redirect_stdout(io.StringIO()):
            out,record=h.retire_ssh_port(mock.Mock(),h.SystemInfo(),"29872","22")
        self.assertEqual(out.state,"VERIFIED");self.assertEqual(apply.call_count,2);self.assertEqual(record["cloud"],"manual review")

    def test_unknown_listener_retained(self):
        runner=mock.Mock()
        runner.run.return_value=result([], 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("nginx",pid=12,fd=3))')
        with mock.patch.object(h,"verified_ssh_ports",return_value=({"29872"},{"29872","22"})),contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(h.repair_old_ssh_listener(runner,"22","29872"))
        self.assertFalse(any(call.args[0][:2]==["systemctl","restart"] for call in runner.run.call_args_list))

    def test_unresolved_listener_never_claimed_closed(self):
        with mock.patch.object(h,"verified_ssh_ports",return_value=({"29872"},{"29872","22"})),mock.patch.object(h,"prompt_yes_no",return_value=True),mock.patch.object(h,"fresh_admin_login",return_value=True),mock.patch.object(h,"repair_old_ssh_listener",return_value=False),mock.patch.object(h,"firewall_kind",return_value="iptables"),mock.patch.object(h,"raw_input_rule",return_value=h.evidence("family","test")),mock.patch.object(h,"external_port_observation",return_value="old unreachable / new reachable from tested client"),contextlib.redirect_stdout(io.StringIO()):
            out,record=h.retire_ssh_port(mock.Mock(),h.SystemInfo(),"29872","22")
        self.assertFalse(record["local_closed"]);self.assertEqual(out.state,"REVIEW")

    def test_ssh_socket_repair_requires_ownership_and_rechecks(self):
        runner=mock.Mock()
        runner.run.return_value=result([], 'LISTEN 0 128 [::]:22 [::]:* users:(("systemd",pid=1,fd=64))')
        runner.capture.return_value="[::]:22 (Stream)"
        with mock.patch.object(h,"verified_ssh_ports",side_effect=[({"29872"},{"22","29872"}),({"29872"},{"29872"})]),mock.patch.object(h,"ssh_socket_active",return_value=True),mock.patch.object(h,"sshd_test",return_value=True),mock.patch.object(h,"switch_ssh_to_service_activation") as switch:
            self.assertTrue(h.repair_old_ssh_listener(runner,"22","29872"))
        switch.assert_called_once_with(runner)
        runner.run.assert_any_call(["systemctl","restart","ssh.service"])

    def test_raw_rule_top_and_check(self):
        runner=mock.Mock()
        runner.exists.return_value=True
        rule="-A INPUT -p tcp -m tcp --dport 22 -m conntrack --ctstate NEW -j DROP"
        old="-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT"
        calls=[]
        def run(args,**kw):
            calls.append(args)
            if args[3:]==["-S","INPUT"]:
                return result(args,(rule+"\n" if any("-I" in c for c in calls) else "")+old+"\n")
            return result(args)
        runner.run.side_effect=run
        with mock.patch.object(h,"persist_input_rule",return_value=True) as persist:
            check=h.raw_input_rule(runner,"iptables","22","tcp",None,deny=True)
        self.assertEqual(check["status"],"VERIFIED")
        self.assertTrue(any(c[3:6]==["-I","INPUT","1"] for c in calls))
        persist.assert_called_once_with(runner,"iptables",h.IPTABLES_RULES_V4,rule,deny=True)
        self.assertTrue(h.first_old_port_drop(rule+"\n"+old,"22"))
        self.assertFalse(h.first_old_port_drop(old+"\n"+rule,"22"))

    def test_raw_public_allow_normalized_and_missing_persistence_review(self):
        runner=mock.Mock();runner.exists.return_value=True
        rule="-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT"
        runner.run.return_value=result([],rule)
        with mock.patch.object(h,"persist_input_rule",return_value=False):
            check=h.raw_input_rule(runner,"iptables","443","tcp","0.0.0.0/0")
        self.assertEqual(check["status"],"REVIEW")
        self.assertFalse(any("-I" in c.args[0] for c in runner.run.call_args_list))

    def test_persistence_changes_only_input_and_validates(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=pathlib.Path(tmp)/"rules.v4"
            old="*filter\n:INPUT ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -j ACCEPT\n-A OUTPUT -j ACCEPT\nCOMMIT\n"
            path.write_text(old)
            runner=mock.Mock();runner.exists.return_value=True
            runner.run.return_value=result([]);runner.capture.return_value="enabled"
            rule="-A INPUT -p tcp -m tcp --dport 22 -m conntrack --ctstate NEW -j DROP"
            self.assertTrue(h.persist_input_rule(runner,"iptables",path,rule))
            self.assertEqual(path.read_text(),old.replace("-A INPUT -j ACCEPT",rule+"\n-A INPUT -j ACCEPT"))
            runner.run.assert_called_once_with(["iptables-restore","--test"],input_text=path.read_text(),check=False)

    def test_persistence_failed_parse_preserves_original(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=pathlib.Path(tmp)/"rules.v4";path.write_text("*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n")
            runner=mock.Mock();runner.exists.return_value=True;runner.run.return_value=result([],rc=1)
            previous=path.read_text()
            self.assertFalse(h.persist_input_rule(runner,"iptables",path,"-A INPUT -j DROP"))
            self.assertEqual(path.read_text(),previous)

    def test_ufw_deny_checks_both_families(self):
        runner=mock.Mock()
        report="Status: active\n[ 1] 22/tcp                     DENY IN     Anywhere\n[ 2] 22/tcp (v6)                DENY IN     Anywhere (v6)\n"
        runner.run.return_value=result([],report)
        checks=h.ufw_family_rule(runner,"22","tcp",None,deny=True)
        self.assertEqual([x["status"] for x in checks],["VERIFIED","VERIFIED"])

    def test_ufw_missing_ipv6_is_explicit_review(self):
        runner=mock.Mock()
        runner.run.return_value=result([],"Status: active\n[ 1] 22/tcp   DENY IN   Anywhere\n")
        checks=h.ufw_family_rule(runner,"22","tcp",None,deny=True)
        self.assertIn("REVIEW",[x["status"] for x in checks])

    def test_ufw_precedence_failure_is_not_success(self):
        runner=mock.Mock()
        runner.run.return_value=result([],"Status: active\n[ 1] 22/tcp   ALLOW IN   Anywhere\n[ 2] 22/tcp   DENY IN   Anywhere\n")
        with self.assertRaises(h.HardeningError):
            h.ufw_family_rule(runner,"22","tcp",None,deny=True)

    def test_menu_targeted_network(self):
        opts=h.RunOptions()
        with mock.patch.object(h,"gather_system_info",return_value=h.SystemInfo()),mock.patch("builtins.input",side_effect=["9","3"]),contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(h.interactive_plan(opts))
        self.assertEqual(opts.modules,"firewall,ssh-cleanup")

    def test_menu_targeted_telegram(self):
        opts=h.RunOptions()
        with mock.patch.object(h,"gather_system_info",return_value=h.SystemInfo()),mock.patch("builtins.input",return_value="10"),contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(h.interactive_plan(opts))
        self.assertEqual(opts.modules,"telegram")


class CredentialUX(Base):
    def test_format_failures_bounded_then_skip(self):
        with mock.patch.object(h,"selection_prompt",return_value="1"),mock.patch.object(h,"masked_terminal_input",return_value="invalid") as read,contextlib.redirect_stdout(io.StringIO()):
            self.assertIsNone(h.telegram_credentials())
        self.assertEqual(read.call_count,3)

    def test_cancel_does_not_save_or_abort_module(self):
        with mock.patch.object(h.TelegramConfig,"load",return_value=None),mock.patch.object(h.TelegramConfig,"save") as save,mock.patch.object(h,"prompt_yes_no",return_value=True),mock.patch.object(h,"telegram_credentials",return_value=None),contextlib.redirect_stdout(io.StringIO()):
            out=h.setup_telegram(mock.Mock(),h.RunOptions(),h.SystemInfo())
        self.assertEqual(out.state,"SKIPPED");save.assert_not_called()

    def test_private_file_rejects_symlink_and_shared_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=pathlib.Path(tmp)/"credentials";path.write_text("test\n123\n");path.chmod(0o644)
            with self.assertRaises(h.HardeningError): h.read_telegram_credentials_file(path)
            link=pathlib.Path(tmp)/"link";link.symlink_to(path)
            with self.assertRaises(OSError): h.read_telegram_credentials_file(link)

    def test_masked_bracketed_paste_in_real_pty(self):
        master,slave=pty.openpty()
        original=h.termios.tcgetattr(slave)
        received=[];errors=[];output=b""
        worker_fd=os.dup(slave)
        token=b"123456789:"+b"x"*35
        def run():
            try:
                received.append(h.masked_terminal_input("Token: "))
            except BaseException as exc:
                errors.append(exc)
        def until(marker):
            nonlocal output
            deadline=time.monotonic()+3
            while marker not in output and time.monotonic()<deadline:
                if select.select([master],[],[],0.1)[0]:
                    output+=os.read(master,4096)
            self.assertIn(marker,output)
        try:
            with mock.patch.object(h.os,"open",return_value=worker_fd):
                worker=threading.Thread(target=run,daemon=True);worker.start()
                until(b"\x1b[?2004h")
                os.write(master,b"\x1b[200~"+token+b"\x1b[201~")
                until(b"*"*len(token))
                self.assertTrue(worker.is_alive(),"paste itself must not submit")
                os.write(master,b"\r")
                worker.join(3)
                self.assertFalse(worker.is_alive())
                until(b"\x1b[?2004l")
            self.assertFalse(errors)
            self.assertEqual(received,[token.decode()])
            self.assertNotIn(token,output)
            self.assertEqual(h.termios.tcgetattr(slave),original)
        finally:
            os.close(master);os.close(slave)


class FirewallOrder(Base):
    def test_allow_after_protective_rules_before_terminal_reject(self):
        runner=mock.Mock();runner.exists.return_value=True
        deny="-A INPUT -j f2b-sshd"
        terminal="-A INPUT -j REJECT --reject-with icmp-host-prohibited"
        allow="-A INPUT -s 203.0.113.8/32 -p tcp -m tcp --dport 443 -j ACCEPT"
        lines=[deny,terminal]
        def run(args,**kw):
            if "-S" in args:return result(args,"\n".join(lines))
            if "-I" in args:
                self.assertEqual(args[3:6],["-I","INPUT","2"])
                lines.insert(1,allow)
            return result(args)
        runner.run.side_effect=run
        with mock.patch.object(h,"persist_input_rule",return_value=True):
            self.assertEqual(h.raw_input_rule(runner,"iptables","443","tcp","203.0.113.8/32")["status"],"VERIFIED")
        self.assertEqual(lines,[deny,allow,terminal])

    def test_ufw_allow_append_does_not_override_protective_rules(self):
        runner=mock.Mock()
        report="Status: active\n[ 1] 443/tcp   DENY IN   198.51.100.8\n"
        new=report+"[ 2] 443/tcp   ALLOW IN   203.0.113.8\n"
        runner.run.side_effect=lambda args,**kw:result(args,new if any(c.args[0][:2]==["ufw","allow"] for c in runner.run.call_args_list) else report)
        checks=h.ufw_family_rule(runner,"443","tcp","203.0.113.8/32")
        self.assertEqual(checks[0]["status"],"VERIFIED")
        runner.run.assert_any_call(["ufw","allow","from","203.0.113.8/32","to","any","port","443","proto","tcp"])
