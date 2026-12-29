"""Staged SSH/systemd recovery regression tests; no real network changes."""
import contextlib
import io
import json
import os
import subprocess
import tempfile
from pathlib import Path
from unittest import mock
from test_hardening import h, Base


def result(args,text="",rc=0):
    return h.CommandResult(args,rc,text)


class SSHStaged(Base):
    def test_reported_failed_socket_inactive_service_refused(self):
        runner=mock.Mock()
        def value(r,unit,prop):
            return {("ssh.socket","ActiveState"):"failed",("ssh.service","ActiveState"):"inactive",
                    ("ssh.service","KillMode"):"process"}[unit,prop]
        with mock.patch.object(h,"ssh_unit_value",side_effect=value):
            with self.assertRaisesRegex(h.HardeningError,"Unhealthy SSH units"):
                h.ssh_activation_mode(runner)
        runner.run.assert_not_called()

    def test_unmanaged_listener_refused_even_if_socket_active(self):
        runner=mock.Mock()
        runner.run.return_value=result([], 'LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1623,fd=3))')
        with mock.patch.object(h,"ssh_unit_value",side_effect=lambda r,u,p:"[::]:22 (Stream)" if p=="Listen" else "0"):
            with self.assertRaisesRegex(h.HardeningError,"unmanaged/unverified"):
                h.verify_managed_ssh_listeners(runner,{"22"},"socket")

    def test_managed_systemd_and_sshd_shared_listener(self):
        runner=mock.Mock()
        runner.run.return_value=result([], 'LISTEN 0 4096 [::]:22 [::]:* users:(("sshd",pid=1234,fd=3),("systemd",pid=1,fd=77))')
        with mock.patch.object(h,"ssh_unit_value",side_effect=lambda r,u,p:"[::]:22 (Stream)" if p=="Listen" else "1234"):
            h.verify_managed_ssh_listeners(runner,{"22"},"socket")

    def test_nonstandard_killmode_is_refused(self):
        with mock.patch.object(h,"ssh_unit_value",side_effect=["active","active","control-group"]):
            with self.assertRaisesRegex(h.HardeningError,"KillMode"):
                h.ssh_activation_mode(mock.Mock())

    def test_socket_config_parser(self):
        self.assertEqual(h.socket_configured_ports("0.0.0.0:22 (Stream)\n[::]:29872 (Stream)"),{"22","29872"})

    def test_dual_port_dropin_has_both_ports(self):
        with tempfile.TemporaryDirectory() as td:
            base=Path(td);main=base/"sshd_config";main.write_text("Include /etc/ssh/sshd_config.d/*.conf\n")
            drop=base/"managed.conf"
            with mock.patch.object(h,"SSH_CONFIG_MAIN",main),mock.patch.object(h,"SSH_DROPIN_FILE",drop):
                h.apply_sshd_dropin("29872",password_auth=False,allow_root=False,keep_port="22")
            self.assertEqual([line for line in drop.read_text().splitlines() if line.startswith("Port ")],["Port 22","Port 29872"])

    def test_socket_reload_verifies_declaration_before_stopping_units(self):
        runner=mock.Mock()
        with mock.patch.object(h,"ssh_activation_mode",return_value="socket"),mock.patch.object(h,"sshd_test",return_value=True),mock.patch.object(h,"ssh_unit_value",return_value="[::]:22 (Stream)"),mock.patch.object(h,"ssh_marker") as marker:
            with self.assertRaisesRegex(h.HardeningError,"Socket declaration mismatch"):
                h.activate_ssh_configuration(runner,{"22","29872"})
        runner.run.assert_called_once_with(["systemctl","daemon-reload"])
        marker.assert_not_called()

    def test_socket_mode_stops_both_then_recreates_runtime_then_starts_socket(self):
        runner=mock.Mock()
        runner.run.return_value=result([])
        with mock.patch.object(h,"ssh_activation_mode",return_value="socket"),mock.patch.object(h,"sshd_test",return_value=True),mock.patch.object(h,"ssh_unit_value",return_value="[::]:22 (Stream)\n[::]:29872 (Stream)"),mock.patch.object(h,"ssh_socket_active",return_value=True),mock.patch.object(h,"ensure_ssh_runtime") as runtime,mock.patch.object(h,"verified_ssh_ports",return_value=({"22","29872"},{"22","29872"})),mock.patch.object(h,"verify_managed_ssh_listeners") as owners:
            h.activate_ssh_configuration(runner,{"22","29872"})
        commands=[x.args[0] for x in runner.run.call_args_list]
        self.assertEqual(commands,[["systemctl","daemon-reload"],["systemctl","stop","ssh.service","ssh.socket"],["ss","-H","-ltn"],["sshd","-t"],["systemctl","start","ssh.socket"]])
        self.assertEqual(runtime.call_count,2)
        owners.assert_called_once_with(runner,{"22","29872"},"socket")
        self.assertFalse(any("disable" in x or "enable" in x for x in commands))

    def test_orphan_after_stop_prevents_bind_and_no_process_is_killed(self):
        runner=mock.Mock();runner.run.return_value=result([],"LISTEN 0 128 0.0.0.0:22 0.0.0.0:*")
        with mock.patch.object(h,"ssh_activation_mode",return_value="socket"),mock.patch.object(h,"sshd_test",return_value=True),mock.patch.object(h,"ssh_unit_value",return_value="[::]:22 (Stream)\n[::]:29872 (Stream)"):
            with self.assertRaisesRegex(h.HardeningError,"listeners remained"):
                h.activate_ssh_configuration(runner,{"22","29872"})
        self.assertFalse(any("start" in x.args[0] or x.args[0][0]=="kill" for x in runner.run.call_args_list))

    def test_hardening_stages_before_new_login(self):
        runner=mock.Mock();runner.exists.return_value=True
        runner.run.return_value=result([],"port 22\nport 29872\npermitemptypasswords no\nx11forwarding no\npasswordauthentication no\nkbdinteractiveauthentication no\npermitrootlogin no\n")
        opts=h.RunOptions();events=[]
        def confirm(question,**kw):
            if "independent SSH connection and required" in question:events.append("new_login")
            return True
        with mock.patch.dict(os.environ,{"SUDO_USER":"ubuntu"}),mock.patch.object(h.pwd,"getpwnam",return_value=mock.Mock()),mock.patch.object(h,"ssh_activation_mode",return_value="socket"),mock.patch.object(h,"sshd_test",return_value=True),mock.patch.object(h,"current_ssh_port",return_value="22"),mock.patch.object(h,"verified_ssh_ports",return_value=({"22"},{"22"})),mock.patch.object(h,"prompt_ssh_port",return_value="29872"),mock.patch.object(h,"port_listening",return_value=False),mock.patch.object(h,"provider_open_port_instructions"),mock.patch.object(h,"prompt_yes_no",side_effect=confirm),mock.patch.object(h,"choose_admin_source",return_value="203.0.113.4/32"),mock.patch.object(h,"firewall_kind",return_value="iptables"),mock.patch.object(h,"raw_input_rule",return_value=h.evidence("IPv4","verified")),mock.patch.object(h,"apply_sshd_dropin") as drop,mock.patch.object(h,"activate_ssh_configuration",side_effect=lambda *a,**kw:events.append("dual_active")) as activate,mock.patch.object(h,"require_local_port_closure",side_effect=AssertionError("old retired prematurely")),contextlib.redirect_stdout(io.StringIO()):
            out=h.harden_ssh(runner,opts,h.SystemInfo(),mock.Mock())
        self.assertEqual(events,["dual_active","new_login"])
        self.assertEqual(opts._ssh_previous_port,"22");self.assertEqual(opts._ssh_port,"29872")
        self.assertEqual(drop.call_args.kwargs["keep_port"],"22");activate.assert_called_once_with(runner,{"22","29872"},listener_change=True)
        self.assertEqual(out.state,"VERIFIED")

    def test_declined_retirement_does_not_invent_listener_absence(self):
        runner=mock.Mock();runner.exists.return_value=True;opts=h.RunOptions(modules="ssh")
        def staged(r,o,i,n):
            o._ssh_port="29872";o._ssh_previous_port="22"
            return h.outcome("staged","VERIFIED",h.evidence("SSH","staged"))
        guard=mock.Mock()
        with mock.patch.object(h,"ssh_activation_mode",return_value="socket"),mock.patch.object(h,"sshd_test",return_value=True),mock.patch.object(h,"verify_managed_ssh_listeners"),mock.patch.object(h,"verified_ssh_ports",side_effect=[({"22"},{"22"}),({"22","29872"},{"22","29872"}),({"22","29872"},{"22","29872"})]),mock.patch.object(h,"current_ssh_port",return_value="22"),mock.patch.object(h,"init_backup",return_value=mock.Mock()),mock.patch.object(h,"NetworkGuard",return_value=guard),mock.patch.object(h,"harden_ssh",side_effect=staged),mock.patch.object(h,"retire_ssh_port",return_value=(h.outcome("declined","SKIPPED"),None)),mock.patch.object(h,"require_local_port_closure",side_effect=AssertionError("closure invented")),mock.patch.object(h,"record_ssh_migration") as save,contextlib.redirect_stdout(io.StringIO()):
            port,results=h._run_network(runner,opts,h.SystemInfo(),["ssh"],mock.Mock())
        self.assertEqual(port,"29872");self.assertFalse(save.call_args.args[0]["local_closed"])
        guard.confirm.assert_called_once();self.assertEqual(results[0]["state"],"REVIEW")


class Recovery426(Base):
    def make_fixture(self,td):
        base=Path(td);(base/"manifest.json").write_text("{}")
        (base/"network.json").write_text(json.dumps({"ufw_present":False,"ufw_active":False,"ssh_socket":True,"ssh_service":True,"ssh_ports":["22"]}))
        (base/"ssh-config.changed").touch();(base/"ssh-activation.started").touch()
        (base/"ssh-intended.json").write_text('{"new_port":"29872"}')
        return base

    def run_helper(self,base,fail=False,unexpected=False):
        commands=[]
        def run(args,**kw):
            commands.append(args)
            output=""
            rc=0;err=""
            if args[:2]==["systemctl","show"]:output="process\n"
            if args==["systemctl","start","ssh.socket"] and fail:rc=1;err="Address already in use"
            if args==["systemctl","is-active","ssh.socket"]:output="failed\n" if fail else "active\n"
            if args==["sshd","-T"]:output="port 22\n"
            if args==["ss","-H","-ltn"]:
                output="LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"
                if unexpected:output+="LISTEN 0 128 0.0.0.0:29872 0.0.0.0:*\n"
            return subprocess.CompletedProcess(args,rc,output,err)
        with mock.patch.object(subprocess,"run",side_effect=run):
            with self.assertRaises(SystemExit) as exc:
                exec(compile(h.NETWORK_RECOVERY_SOURCE,str(base/"network-recover.py"),"exec"),{"__file__":str(base/"network-recover.py")})
        return exc.exception.code,commands,json.loads((base/"recovery.result.json").read_text())

    def test_recovery_restarts_original_socket_mode_no_enable_disable(self):
        with tempfile.TemporaryDirectory() as td:
            code,commands,receipt=self.run_helper(self.make_fixture(td))
        self.assertEqual(code,0);self.assertEqual(receipt["errors"],[])
        stop=commands.index(["systemctl","stop","ssh.service","ssh.socket"])
        install=commands.index(["install","-d","-o","root","-g","root","-m","0755","/run/sshd"])
        start=commands.index(["systemctl","start","ssh.socket"])
        self.assertLess(stop,install);self.assertLess(install,start)
        self.assertFalse(any("enable" in x or "disable" in x for x in commands))

    def test_recovery_records_exact_failure_and_does_not_start_daemon(self):
        with tempfile.TemporaryDirectory() as td:
            code,commands,receipt=self.run_helper(self.make_fixture(td),fail=True)
        self.assertEqual(code,1)
        self.assertIn({"command":["systemctl","start","ssh.socket"],"returncode":1,"stderr":"Address already in use"},receipt["errors"])
        self.assertNotIn(["systemctl","start","ssh.service"],commands)

    def test_recovery_verifies_unexpected_candidate_listener(self):
        with tempfile.TemporaryDirectory() as td:
            code,commands,receipt=self.run_helper(self.make_fixture(td),unexpected=True)
        self.assertEqual(code,1)
        self.assertTrue(any(item.get("unexpected_candidate_listener") for item in receipt["errors"] if isinstance(item,dict)))


class PersistenceGate(Base):
    def test_unverified_new_ingress_persistence_retains_old_path(self):
        runner=mock.Mock();runner.exists.return_value=True;opts=h.RunOptions(modules="ssh")
        def staged(r,o,i,n):
            o._ssh_port="29872";o._ssh_previous_port="22";o._ssh_new_ingress_persisted=False
            return h.outcome("staged live-only","REVIEW",h.evidence("Firewall","persistence unverified","REVIEW"))
        guard=mock.Mock()
        with mock.patch.object(h,"ssh_activation_mode",return_value="socket"),mock.patch.object(h,"sshd_test",return_value=True),mock.patch.object(h,"verify_managed_ssh_listeners"),mock.patch.object(h,"verified_ssh_ports",side_effect=[({"22"},{"22"}),({"22","29872"},{"22","29872"}),({"22","29872"},{"22","29872"})]),mock.patch.object(h,"current_ssh_port",return_value="22"),mock.patch.object(h,"init_backup",return_value=mock.Mock()),mock.patch.object(h,"NetworkGuard",return_value=guard),mock.patch.object(h,"harden_ssh",side_effect=staged),mock.patch.object(h,"retire_ssh_port",side_effect=AssertionError("unsafe retirement")),mock.patch.object(h,"record_ssh_migration") as save,contextlib.redirect_stdout(io.StringIO()):
            port,results=h._run_network(runner,opts,h.SystemInfo(),["ssh"],mock.Mock())
        self.assertEqual(port,"29872");self.assertFalse(save.call_args.args[0]["local_closed"])
        self.assertTrue(any("persistence unverified" in row["status"] for row in results))
        guard.confirm.assert_called_once()
