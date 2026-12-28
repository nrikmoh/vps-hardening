"""Regression tests: no root, real firewall, package installation or live cloud needed."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "v4.2-harden.py"
SPEC = importlib.util.spec_from_file_location("vps_harden", SCRIPT)
h = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = h
SPEC.loader.exec_module(h)


class Base(unittest.TestCase):
    def setUp(self):
        self.old = (h.GLOBAL_LOG, h.BACKUP, h._DRY_RUN, h._NETWORK_GUARD)
        h.GLOBAL_LOG = mock.Mock()
        h.BACKUP = None
        h._DRY_RUN = False
        h._NETWORK_GUARD = None

    def tearDown(self):
        h.GLOBAL_LOG, h.BACKUP, h._DRY_RUN, h._NETWORK_GUARD = self.old


class ProviderTests(Base):
    def test_oci_dmi(self):
        self.assertEqual(h.classify_provider("OracleCloud.com AARCH64")[0], h.Provider.ORACLE)

    def test_aws_dmi(self):
        self.assertEqual(h.classify_provider("Amazon EC2")[0], h.Provider.AWS)

    def test_gcp_dmi(self):
        self.assertEqual(h.classify_provider("Google Google Compute Engine")[0], h.Provider.GCP)

    def test_azure_cloud_init(self):
        self.assertEqual(h.classify_provider("Microsoft Corporation Virtual Machine", "azure")[0], h.Provider.AZURE)

    def test_generic_hyperv_is_not_azure(self):
        self.assertEqual(h.classify_provider("Microsoft Corporation Virtual Machine")[0], h.Provider.OTHER)

    def test_generic_kvm(self):
        self.assertEqual(h.classify_provider("QEMU KVM")[0], h.Provider.KVM)

    def test_cloud_init_overrides_generic_dmi(self):
        for cloud, provider in [("oracle",h.Provider.ORACLE),("aws",h.Provider.AWS),
                                ("gce",h.Provider.GCP),("azure",h.Provider.AZURE),
                                ("digitalocean",h.Provider.DIGITALOCEAN),("linode",h.Provider.LINODE),
                                ("vultr",h.Provider.VULTR),("hetzner",h.Provider.HETZNER)]:
            with self.subTest(cloud=cloud):
                self.assertEqual(h.classify_provider("KVM", cloud)[0], provider)

    def test_override_updates_oracle_flag(self):
        info = h.SystemInfo(provider=h.Provider.AWS)
        h.select_provider(info,h.RunOptions(provider="oracle"))
        self.assertTrue(info.is_oracle)
        self.assertEqual(info.provider_evidence,"operator override")

    def test_guidance_matches_provider(self):
        for provider, keyword in [(h.Provider.ORACLE,"VNIC"),(h.Provider.AWS,"ENI"),
                                  (h.Provider.GCP,"VPC"),(h.Provider.AZURE,"NIC"),
                                  (h.Provider.HETZNER,"attached")]:
            self.assertIn(keyword,h.provider_guide(h.SystemInfo(provider=provider))[2])

    def test_unknown_not_guessed(self):
        self.assertEqual(h.classify_provider("")[0],h.Provider.OTHER)


class PlanningTests(Base):
    def test_balanced_excludes_experimental(self):
        self.assertFalse(set(h.selected_modules(h.RunOptions())) & h.EXPERIMENTAL)

    def test_custom_selection_and_order(self):
        self.assertEqual(h.selected_modules(h.RunOptions(modules="aide,ssh,sysctl,ssh")),["ssh","sysctl","aide"])

    def test_skip_flags(self):
        self.assertEqual(h.selected_modules(h.RunOptions(modules="docker,ssh",skip_docker=True)),["ssh"])

    def test_unknown_module_fails(self):
        with self.assertRaises(h.HardeningError): h.selected_modules(h.RunOptions(modules="unknown"))

    def test_overlapping_intrusion_engines_rejected(self):
        with self.assertRaises(h.HardeningError): h.selected_modules(h.RunOptions(modules="fail2ban,crowdsec"))

    def test_assume_yes_apply_rejected(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as err:
            h.parse_args(["--assume-yes"])
        self.assertEqual(err.exception.code,2)

    def test_read_only_runner_rejects_mutation(self):
        for command in (["apt-get","install","ufw"],["systemctl","restart","ssh"],["sysctl","-w","foo=1"]):
            with self.assertRaises(h.HardeningError):
                h.ReadOnlyRunner().run(command)

    def test_dry_run_does_not_enter_apply(self):
        with mock.patch.object(h,"gather_system_info",return_value=h.SystemInfo()), \
             mock.patch.object(h,"Logger",side_effect=AssertionError("log creation")), \
             mock.patch.object(h,"BackupManager",side_effect=AssertionError("backup creation")), \
             mock.patch.object(h,"atomic_write",side_effect=AssertionError("write")), \
             mock.patch.object(h,"run_module",side_effect=AssertionError("module apply")), \
             contextlib.redirect_stdout(io.StringIO()) as output:
            rc=h.main(["--dry-run","--provider","oracle","--report-format","json"])
        self.assertEqual(rc,0)
        self.assertEqual(json.loads(output.getvalue())["provider"],"oracle")

    def test_non_root_apply_denied_before_logger(self):
        with mock.patch.object(h.os,"geteuid",return_value=1000), \
             mock.patch.object(h,"Logger",side_effect=AssertionError("log creation")), \
             contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(h.main([]),h.EXIT_PREREQ)

    def test_cli_dry_run_json(self):
        for provider in ("oracle","aws","azure","gcp","hetzner","other"):
            with self.subTest(provider=provider):
                proc=subprocess.run([sys.executable,str(SCRIPT),"--dry-run","--report-format","json","--provider",provider],
                                    capture_output=True,text=True,timeout=15)
                self.assertEqual(proc.returncode,0,proc.stderr)
                self.assertEqual(json.loads(proc.stdout)["provider"],provider)

    def test_audit_unknown_is_not_pass(self):
        runner=mock.Mock()
        runner.exists.return_value=False
        runner.capture.return_value=""
        result=h.audit_posture(runner,h.SystemInfo())
        self.assertTrue(any(x["status"]=="UNKNOWN" for x in result))
        self.assertEqual(result[0]["status"],"UNKNOWN")


class GuidedMenuTests(Base):
    def test_no_args_opens_menu_but_read_only_and_explicit_bypass(self):
        self.assertTrue(h.parse_args([]).interactive_menu)
        self.assertTrue(h.parse_args(["--provider", "oracle"]).interactive_menu)
        for argv in (["--dry-run"], ["--audit-only"], ["--status"], ["--list-modules"],
                     ["--beginner-guide"], ["--profile", "balanced"], ["--modules", "sysctl"]):
            with self.subTest(argv=argv):
                self.assertFalse(h.parse_args(argv).interactive_menu)
        self.assertTrue(h.parse_args(["--profile", "guided"]).guided)
        self.assertEqual(h.parse_args(["--dry-run"]).profile, "balanced")

    def test_guided_rejects_conflicting_read_only_and_module_flags(self):
        for argv in (["--profile", "guided", "--dry-run"], ["--profile", "guided", "--modules", "ssh"]):
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                h.parse_args(argv)

    def test_every_module_has_beginner_explanation(self):
        self.assertEqual(set(h.BEGINNER_MODULES), set(h.MODULES))
        self.assertEqual(h.GUIDANCE_ONLY, {"livepatch", "fwknop", "totp", "remote-syslog"})

    def test_enter_defaults_to_balanced_without_experimental_modules(self):
        opts=h.RunOptions()
        with mock.patch("builtins.input", return_value=""), contextlib.redirect_stdout(io.StringIO()):
            chosen=h.guided_modules(opts,h.SystemInfo(provider=h.Provider.ORACLE,is_oracle=True))
        self.assertEqual(chosen,list(h.PROFILES["balanced"]))
        self.assertFalse(set(chosen)&h.EXPERIMENTAL)

    def test_custom_defaults_to_no_modules(self):
        with mock.patch("builtins.input", return_value=""), contextlib.redirect_stdout(io.StringIO()):
            chosen=h.guided_modules(h.RunOptions(),h.SystemInfo(),recommended=False)
        self.assertEqual(chosen,[])

    def test_full_selection_excludes_conflicting_intrusion_engine_and_aide_last(self):
        with mock.patch.object(h,"prompt_yes_no",return_value=True),              mock.patch.object(h,"selection_prompt",return_value="2"), contextlib.redirect_stdout(io.StringIO()):
            chosen=h.guided_modules(h.RunOptions(),h.SystemInfo())
        self.assertEqual(set(chosen),set(h.MODULES)-{"fail2ban"})
        self.assertEqual(chosen[-1],"aide")

    def test_respects_cli_skip_flags(self):
        opts=h.RunOptions(skip_wireguard=True,skip_luks=True,skip_telegram=True,skip_docker=True,skip_geoip=True)
        with mock.patch.object(h,"prompt_yes_no",return_value=True),              mock.patch.object(h,"selection_prompt",return_value="1"), contextlib.redirect_stdout(io.StringIO()):
            chosen=h.guided_modules(opts,h.SystemInfo())
        self.assertFalse(set(chosen)&h.SKIP_FLAGS)

    def test_menu_exit_never_creates_logger_lock_or_apply_state(self):
        with mock.patch.object(h.os,"geteuid",return_value=0), mock.patch.object(h.sys.stdin,"isatty",return_value=True),              mock.patch.object(h,"gather_system_info",return_value=h.SystemInfo()), mock.patch("builtins.input",return_value="0"),              mock.patch.object(h,"Logger",side_effect=AssertionError("logger created")),              mock.patch.object(h,"save_run_state",side_effect=AssertionError("state written")),              mock.patch.object(h,"run_module",side_effect=AssertionError("module invoked")), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(h.main([]),0)

    def test_menu_eof_aborts_before_apply(self):
        with mock.patch.object(h.os,"geteuid",return_value=0), mock.patch.object(h.sys.stdin,"isatty",return_value=True),              mock.patch.object(h,"gather_system_info",return_value=h.SystemInfo()), mock.patch("builtins.input",side_effect=EOFError),              mock.patch.object(h,"Logger",side_effect=AssertionError("logger created")),              contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(h.main([]),h.EXIT_USER_ABORT)

    def test_menu_audit_remains_read_only(self):
        with mock.patch.object(h.os,"geteuid",return_value=0), mock.patch.object(h.sys.stdin,"isatty",return_value=True),              mock.patch.object(h,"gather_system_info",return_value=h.SystemInfo()), mock.patch("builtins.input",return_value="7"),              mock.patch.object(h,"Logger",side_effect=AssertionError("logger created")),              mock.patch.object(h,"audit_posture",return_value=[]), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(h.main([]),0)
        self.assertIn("Read-only observations",out.getvalue())

    def test_profiles_remain_accessible_in_menu(self):
        for number, profile in [("2","minimal"),("3","balanced"),("4","maximum"),("5","docker")]:
            opts=h.RunOptions(interactive_menu=True)
            with self.subTest(profile=profile), mock.patch.object(h,"gather_system_info",return_value=h.SystemInfo()),                  mock.patch("builtins.input",return_value=number), contextlib.redirect_stdout(io.StringIO()):
                self.assertTrue(h.interactive_plan(opts))
                self.assertEqual(h.selected_modules(opts),list(h.PROFILES[profile]))

    def test_guide_is_read_only_and_explains_review(self):
        with mock.patch.object(h,"Logger",side_effect=AssertionError("logger created")),              mock.patch.object(h,"save_run_state",side_effect=AssertionError("state written")),              contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(h.main(["--beginner-guide"]),0)
        self.assertIn("exit code 4",out.getvalue())
        self.assertIn("second independent SSH login",out.getvalue())


class BackupTests(Base):
    def test_first_snapshot_wins_and_restore_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); target=root/"config"; target.write_text("old")
            target.chmod(0o640)
            h.BACKUP=h.BackupManager(root/"backups",h.CommandRunner())
            h.atomic_write(target,"new",0o600)
            h.atomic_write(target,"newer",0o600)
            h.BACKUP.rollback()
            self.assertEqual(target.read_text(),"old")
            self.assertEqual(stat.S_IMODE(target.stat().st_mode),0o640)
            self.assertFalse(h.BACKUP.rollback_errors)

    def test_new_file_removed_on_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); target=root/"new.conf"
            h.BACKUP=h.BackupManager(root/"backups",h.CommandRunner())
            h.atomic_write(target,"new",0o600)
            h.BACKUP.rollback()
            self.assertFalse(target.exists())

    def test_unchanged_write_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); target=root/"config"; target.write_text("unchanged"); target.chmod(0o600)
            h.BACKUP=h.BackupManager(root/"backups",h.CommandRunner())
            self.assertFalse(h.atomic_write(target,"unchanged",0o600))
            self.assertEqual(h.BACKUP._saved,{})

    def test_directory_snapshot_restores_child(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); folder=root/"configs"; folder.mkdir()
            target=folder/"child.conf"; target.write_text("old")
            h.BACKUP=h.BackupManager(root/"backups",h.CommandRunner())
            h.BACKUP.backup_file(folder)
            h.atomic_write(target,"new")
            h.atomic_write(folder/"new.conf","new")
            h.BACKUP.rollback()
            self.assertEqual(target.read_text(),"old")
            self.assertFalse((folder/"new.conf").exists())

    def test_atomic_write_refuses_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); target=root/"original"; target.write_text("safe"); link=root/"link"; link.symlink_to(target)
            with self.assertRaises(h.HardeningError): h.atomic_write(link,"bad")
            self.assertEqual(target.read_text(),"safe")

    def test_atomic_write_read_only_refused(self):
        h._DRY_RUN=True
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/"file"
            with self.assertRaises(h.HardeningError): h.atomic_write(target,"bad")
            self.assertFalse(target.exists())

    def test_commit_prevents_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); target=root/"config"; target.write_text("old")
            h.BACKUP=h.BackupManager(root/"backups",h.CommandRunner())
            h.atomic_write(target,"new"); h.BACKUP.commit(); h.BACKUP.rollback()
            self.assertEqual(target.read_text(),"new")

    def test_rollback_errors_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            bm=h.BackupManager(Path(tmp),h.CommandRunner())
            bm.register_undo("injected failure",mock.Mock(side_effect=OSError("injected")))
            bm.rollback()
            self.assertEqual(bm.rollback_errors,["injected failure"])


class CommandTests(Base):
    def test_apt_update_cached_only_on_success(self):
        runner=h.CommandRunner()
        with mock.patch.object(h.subprocess,"run",return_value=subprocess.CompletedProcess([],0,"","")) as call:
            runner.run(["apt-get","update","-qq"]);runner.run(["apt-get","update","-qq"])
            self.assertEqual(call.call_count,1)

    def test_failed_apt_update_can_retry(self):
        runner=h.CommandRunner()
        with mock.patch.object(h.subprocess,"run",side_effect=[subprocess.CompletedProcess([],1,"",""),
                                                              subprocess.CompletedProcess([],0,"","")]) as call:
            runner.run(["apt-get","update"],check=False);runner.run(["apt-get","update"])
            self.assertEqual(call.call_count,2)

    def test_no_command_output_or_tokens_logged(self):
        runner=h.CommandRunner()
        with mock.patch.object(h.subprocess,"run",return_value=subprocess.CompletedProcess([],0,"SECRET_KEY","SECRET_ERR")):
            runner.run(["wg","SECRET_ARG"])
        self.assertNotIn("SECRET",str(h.GLOBAL_LOG.mock_calls))

    def test_capture_failed_is_empty(self):
        runner=h.CommandRunner()
        with mock.patch.object(h.subprocess,"run",return_value=subprocess.CompletedProcess([],1,"old","error")):
            self.assertEqual(runner.capture(["systemctl","is-active","x"]),"")


class FirewallTests(Base):
    def test_oci_preserves_raw_policy(self):
        runner=mock.Mock()
        runner.exists.side_effect=lambda cmd: cmd in ("iptables","ufw")
        runner.capture.side_effect=lambda args: "Status: inactive" if args[0]=="ufw" else "-P INPUT ACCEPT\n-A INPUT -j REJECT"
        self.assertEqual(h.firewall_kind(runner,h.SystemInfo(provider=h.Provider.ORACLE)),"iptables")

    def test_active_ufw_first(self):
        runner=mock.Mock();runner.exists.return_value=True;runner.capture.return_value="Status: active"
        self.assertEqual(h.firewall_kind(runner,h.SystemInfo()),"ufw")

    def test_cidr(self):
        self.assertTrue(h.valid_cidr("192.0.2.1/32"))
        self.assertTrue(h.valid_cidr("2001:db8::1/128"))
        self.assertFalse(h.valid_cidr("invalid"))

    def test_admin_cidr_ipv6(self):
        with mock.patch.dict(os.environ,{"SSH_CONNECTION":"2001:db8::1 12345 2001:db8::2 22"}):
            self.assertEqual(h.admin_source_cidr(),"2001:db8::1/128")


class RecoveryTests(Base):
    def test_recovery_source_compiles(self):
        compile(h.NETWORK_RECOVERY_SOURCE,"network-recover.py","exec")

    def test_recovery_restores_first_snapshot_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); target=root/"test-config"; target.write_text("original")
            h.BACKUP=h.BackupManager(root/"backups",h.CommandRunner())
            h.BACKUP.backup_file(target)
            h.atomic_write(target,"changed")
            d=h.BACKUP.session_dir
            state={"ufw_present":False,"ufw_active":False,"ssh_socket":False,"ssh_socket_loaded":False,
                   "ssh_service":True,"ssh_service_enabled":True}
            (d/"network.json").write_text(json.dumps(state))
            script=d/"network-recover.py";script.write_text(h.NETWORK_RECOVERY_SOURCE)
            with mock.patch.object(subprocess,"run",return_value=subprocess.CompletedProcess([],0,"","")) as command:
                for _ in range(2):
                    with self.assertRaises(SystemExit) as e:
                        exec(compile(h.NETWORK_RECOVERY_SOURCE,str(script),"exec"),{"__file__":str(script)})
                    self.assertEqual(e.exception.code,0)
                self.assertEqual(target.read_text(),"original")
                self.assertTrue(command.called)
            self.assertEqual(json.loads((d/"recovery.result.json").read_text())["errors"],[])

    def test_committed_recovery_does_not_execute_commands(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp);(d/"committed").touch()
            with mock.patch.object(subprocess,"run") as command:
                with self.assertRaises(SystemExit) as e:
                    exec(compile(h.NETWORK_RECOVERY_SOURCE,"network-recover.py","exec"),{"__file__":str(d/"network-recover.py")})
                self.assertEqual(e.exception.code,0)
                command.assert_not_called()

    def test_timeout_guard_refuses_late_changes(self):
        guard=mock.Mock()
        guard.ensure_active.side_effect=h.HardeningError("expired")
        h._NETWORK_GUARD=guard
        with mock.patch.object(subprocess,"run") as cmd, self.assertRaises(h.HardeningError):
            h.CommandRunner().run(["systemctl","restart","ssh"])
        cmd.assert_not_called()


class ModuleRegressionTests(Base):
    def test_virtualbox_is_not_oci(self):
        self.assertEqual(h.classify_provider("Oracle Corporation VirtualBox")[0],h.Provider.OTHER)

    def test_aide_existing_baseline_is_not_deleted(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp); db=base/"aide.db.gz"; db.write_bytes(b"trusted")
            runner=mock.Mock()
            self.assertTrue(h.init_aide_database(runner,base))
            self.assertEqual(db.read_bytes(),b"trusted")
            runner.run.assert_not_called()

    def test_luks_key_is_enrolled_and_tested(self):
        runner=mock.Mock()
        h.enroll_luks_key(runner,"/lab/volume.img",Path("/lab/key"))
        calls=[call.args[0] for call in runner.run.call_args_list]
        self.assertEqual(calls[0][:2],["cryptsetup","luksAddKey"])
        self.assertIn("--test-passphrase",calls[1])
        self.assertEqual(calls[1][-1],"/lab/volume.img")

    def test_ssh_retains_existing_root_and_identity_settings(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);drop=root/"sshd_config.d";drop.mkdir()
            path=drop/"99-vps-hardening.conf";main=root/"sshd_config"
            path.write_text("# VPS Hardening v4\nPermitRootLogin no\nAuthorizedKeysCommand /usr/bin/managed-keys\n")
            main.write_text("Include /etc/ssh/sshd_config.d/*.conf\n")
            with mock.patch.multiple(h,SSH_DROPIN_FILE=path,SSH_CONFIG_MAIN=main):
                h.apply_sshd_dropin("22",password_auth=None,allow_root=None)
            self.assertIn("PermitRootLogin no",path.read_text())
            self.assertIn("AuthorizedKeysCommand /usr/bin/managed-keys",path.read_text())
            self.assertNotIn("PasswordAuthentication yes",path.read_text())

    def test_docker_merge_preserves_existing_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);path=root/"daemon.json"
            path.write_text(json.dumps({"data-root":"/srv/docker","log-opts":{"max-file":"7"},"icc":True}))
            h.BACKUP=h.BackupManager(root/"backups",h.CommandRunner())
            runner=mock.Mock();runner.capture.return_value=""
            with mock.patch.object(h,"DOCKER_DAEMON_JSON",path),mock.patch.object(h,"prompt_yes_no",return_value=True),contextlib.redirect_stdout(io.StringIO()):
                h.harden_docker(runner,h.RunOptions(),h.SystemInfo(has_docker=True),mock.Mock())
            cfg=json.loads(path.read_text())
            self.assertEqual(cfg["data-root"],"/srv/docker")
            self.assertEqual(cfg["log-opts"],{"max-file":"7","max-size":"10m"})
            self.assertTrue(cfg["icc"])
            calls=[call.args[0] for call in runner.run.call_args_list]
            self.assertLess(calls.index(["dockerd","--validate","--config-file",str(path)]),calls.index(["systemctl","restart","docker"]))

    def test_raw_custom_input_policy_not_treated_as_unconditional_deny(self):
        runner=mock.Mock();runner.capture.return_value="-P INPUT ACCEPT\n-A INPUT -p tcp --dport 1234 -j DROP"
        self.assertFalse(h._iptables_input_has_terminal_deny(runner))

    def test_network_guard_arms_and_commits_with_independent_helper(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);bm=mock.Mock();bm.session_dir=root
            runner=mock.Mock()
            runner.exists.side_effect=lambda name: name=="systemd-run"
            runner.capture.side_effect=lambda cmd: "active" if cmd[1:3]==["is-active","ssh.service"] or str(cmd[-1]).endswith(".timer") else ""
            guard=h.NetworkGuard(runner,bm)
            guard.arm()
            self.assertTrue((root/"network-recover.py").is_file())
            self.assertTrue(any(c.args[0][0]=="systemd-run" for c in runner.run.call_args_list))
            guard.confirm()
            self.assertTrue((root/"committed").exists())
            bm.commit.assert_called_once()



if __name__ == "__main__":
    unittest.main()
