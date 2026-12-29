"""Regression fixtures for verified outcomes and adopted controls (no live writes)."""
import contextlib
import io
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock
from test_hardening import h, Base


def result(argv, stdout="", rc=0):
    return h.CommandResult(argv,rc,stdout)


def apt_fixture(os_id="ubuntu"):
    pairs={
        "APT::Periodic::Update-Package-Lists":"1",
        "APT::Periodic::Unattended-Upgrade":"1",
        "Unattended-Upgrade::Automatic-Reboot":"false",
        "Unattended-Upgrade::Remove-Unused-Kernel-Packages":"false",
        "Unattended-Upgrade::Remove-Unused-Dependencies":"false",
        "Unattended-Upgrade::Remove-New-Unused-Dependencies":"false",
    }
    patterns={
        "ubuntu":["origin=Ubuntu,archive=${distro_codename}-security",
                  "origin=UbuntuESMApps,archive=${distro_codename}-apps-security",
                  "origin=UbuntuESM,archive=${distro_codename}-infra-security"],
        "debian":["origin=Debian,codename=${distro_codename},label=Debian-Security",
                  "origin=Debian,codename=${distro_codename}-security,label=Debian-Security"],
    }[os_id]
    return "\n".join(f'{k} "{v}";' for k,v in pairs.items())+"\n"+'Unattended-Upgrade::Origins-Pattern "";\n'+"\n".join(f'Unattended-Upgrade::Origins-Pattern:: "{x}";' for x in patterns)+"\n"


class VerificationContractTests(Base):
    def test_port_dispatch_propagates_module_outcomes(self):
        for name,fn in [("fail2ban","setup_fail2ban"),("crowdsec","setup_crowdsec"),
                         ("wireguard","setup_wireguard"),("geoip","setup_geoip")]:
            expected=h.outcome("test","REVIEW",h.evidence("test","not verified","REVIEW"))
            with self.subTest(name=name),mock.patch.object(h,fn,return_value=expected) as call:
                self.assertIs(h.run_module(name,mock.Mock(),h.RunOptions(),h.SystemInfo(),"22",mock.Mock()),expected)
                call.assert_called_once()

    def test_contract_rejects_missing_outcome(self):
        with self.assertRaises(h.HardeningError):
            h.checked_result("test",None,0.1)

    def test_contract_rejects_empty_verified_claim(self):
        with self.assertRaises(h.HardeningError):
            h.checked_result("test",h.outcome("success","VERIFIED"),0.1)

    def test_contract_downgrades_mixed_verified_and_unknown_checks(self):
        item=h.checked_result("test",h.outcome("partial","VERIFIED",
            h.evidence("A","observed"),h.evidence("B","unknown","REVIEW")),1)
        self.assertEqual(item["state"],"REVIEW")

    def test_explicit_skipped_never_becomes_verified(self):
        item=h.checked_result("test",h.ModuleOutcome("skipped / declined"),0)
        self.assertEqual(item["state"],"SKIPPED")

    def test_immediate_and_saved_results_print_check_details(self):
        item=h.checked_result("test",h.outcome("done","VERIFIED",h.evidence("Check","Live value 2")),1)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            h.show_module_result(item)
        self.assertIn("[VERIFIED] Check: Live value 2",out.getvalue())
        with contextlib.redirect_stdout(io.StringIO()) as out:
            h.emit_report({"results":[item]},h.RunOptions())
        self.assertIn("VERIFIED=1",out.getvalue())
        self.assertIn("Live value 2",out.getvalue())

    def test_current_ssh_port_ignores_stale_connection_port(self):
        runner=mock.Mock();runner.exists.return_value=True;runner.capture.return_value="port 29872\n"
        runner.run.return_value=result(["ss"],"LISTEN 0 128 0.0.0.0:29872 0.0.0.0:*\n")
        with mock.patch.dict(os.environ,{"SSH_CONNECTION":"192.0.2.1 40000 192.0.2.2 22"}):
            self.assertEqual(h.current_ssh_port(runner),"29872")

    def test_apply_run_history_is_independent_of_last_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);state=root/"state.json"
            with mock.patch.multiple(h,STATE_DIR_DEFAULT=root,STATE_FILE_DEFAULT=state):
                h.save_run_state({"mode":"last apply","results":[{"module":"sysctl","state":"VERIFIED"}]})
                h.save_run_state({"mode":"last apply","results":[{"module":"auditd","state":"REVIEW"}]})
            histories=list((root/"runs").glob("*.json"))
            self.assertEqual(len(histories),2)
            self.assertTrue(all((x.stat().st_mode & 0o777)==0o600 for x in histories))

    def test_guidance_only_has_explicit_manual_result(self):
        for name in ("fwknop","geoip"):
            with contextlib.redirect_stdout(io.StringIO()):
                item=h.checked_result(name,h.run_module(name,mock.Mock(),h.RunOptions(),h.SystemInfo(),"22",mock.Mock()),0)
            self.assertEqual(item["state"],"MANUAL")

    def test_core_profiles_do_not_select_new_risky_modules(self):
        for profile in ("minimal","balanced","maximum","docker"):
            chosen=h.selected_modules(h.RunOptions(profile=profile))
            self.assertFalse(set(chosen)&{"shared-memory","temporary-mounts","unused-protocols","core-limits","sudo-policy","legacy-review"})


class EffectiveConfigurationTests(Base):
    def test_telegram_failed_message_does_not_save_new_credentials(self):
        runner=mock.Mock()
        with mock.patch.object(h.TelegramConfig,"load",return_value=None),mock.patch.object(h.TelegramConfig,"save") as save,mock.patch.object(h.TelegramNotifier,"verify_token",return_value=True),mock.patch.object(h.TelegramNotifier,"test",return_value=False),mock.patch.object(h,"prompt_yes_no",return_value=True),mock.patch.object(h,"telegram_credentials",return_value=("123:"+("a"*35),"12345")),mock.patch.object(h,"selection_prompt",return_value="0"),contextlib.redirect_stdout(io.StringIO()):
            out=h.setup_telegram(runner,h.RunOptions(),h.SystemInfo(hostname="test",primary_ip="192.0.2.1"))
        self.assertEqual(out.state,"FAILED");save.assert_not_called()

    def test_apt_policy_accepts_security_only_ubuntu_and_debian(self):
        for distro in ("ubuntu","debian"):
            checks=h.verify_apt_policy(apt_fixture(distro),distro)
            self.assertEqual(checks[0]["status"],"VERIFIED")

    def test_apt_policy_rejects_reboot_override(self):
        with self.assertRaises(h.HardeningError):
            h.verify_apt_policy(apt_fixture().replace('Automatic-Reboot "false"','Automatic-Reboot "true"'),"ubuntu")

    def test_apt_policy_rejects_additional_origins(self):
        for additional in ('Unattended-Upgrade::Origins-Pattern:: "origin=Ubuntu,archive=noble-updates";\n',
                           'Unattended-Upgrade::Allowed-Origins:: "Ubuntu:noble";\n'):
            with self.subTest(additional=additional),self.assertRaises(h.HardeningError):
                h.verify_apt_policy(apt_fixture()+additional,"ubuntu")

    def test_apt_policy_rejects_missing_periodic_setting(self):
        with self.assertRaises(h.HardeningError):
            h.verify_apt_policy(apt_fixture().replace('APT::Periodic::Unattended-Upgrade "1";',''),"ubuntu")

    def test_updates_refuse_timers_if_effective_policy_invalid(self):
        runner=mock.Mock();runner.run.return_value=result(["apt-config","dump"],"")
        with mock.patch.object(h,"prompt_yes_no",return_value=True),mock.patch.object(h,"install_unattended_upgrades"),mock.patch.object(h,"write_auto_upgrades"),self.assertRaises(h.HardeningError):
            h.setup_auto_updates(runner,h.RunOptions(),h.SystemInfo(os_id="ubuntu"),mock.Mock())
        runner.run.assert_called_once_with(["apt-config","dump"])

    def test_updates_verify_active_and_enabled_timers(self):
        runner=mock.Mock();runner.run.return_value=result(["apt-config","dump"],apt_fixture())
        runner.capture.side_effect=lambda a: "enabled" if a[1]=="is-enabled" else "active"
        with mock.patch.object(h,"prompt_yes_no",return_value=True),mock.patch.object(h,"install_unattended_upgrades"),mock.patch.object(h,"write_auto_upgrades"):
            out=h.setup_auto_updates(runner,h.RunOptions(),h.SystemInfo(os_id="ubuntu"),mock.Mock())
        self.assertEqual(out.state,"VERIFIED")
        self.assertEqual(len(out.checks),3)

    def test_apparmor_zero_enforcing_not_success(self):
        runner=mock.Mock();runner.exists.return_value=True;runner.capture.side_effect=lambda a:"enabled" if a[1]=="is-enabled" else "active"
        runner.run.return_value=result(["aa-status"],"2 profiles are loaded.\n0 profiles are in enforce mode.\n")
        with mock.patch.object(h,"apparmor_kernel_available",return_value=True):
            out=h.setup_apparmor(runner,h.RunOptions(),h.SystemInfo(),mock.Mock())
        self.assertEqual(out.state,"REVIEW")

    def test_apparmor_existing_enforcement_verified_preserved(self):
        runner=mock.Mock();runner.exists.return_value=True;runner.capture.side_effect=lambda a:"enabled" if a[1]=="is-enabled" else "active"
        runner.run.return_value=result(["aa-status"],"3 profiles are loaded.\n2 profiles are in enforce mode.\n")
        with mock.patch.object(h,"apparmor_kernel_available",return_value=True):
            out=h.setup_apparmor(runner,h.RunOptions(),h.SystemInfo(),mock.Mock())
        self.assertEqual(out.state,"PRESERVED")
        self.assertIn("2 enforced",out.status)

    def test_fail2ban_effective_runtime_port_and_settings(self):
        runner=mock.Mock()
        vals={"maxretry":"4","findtime":"600","bantime":"3600"}
        runner.capture.side_effect=lambda a:vals[a[-1]]
        runner.run.side_effect=lambda a,**kw: result(a,"The jail sshd has the following actions:\niptables-multiport\n" if a[-1]=="actions" else "29872")
        checks=h.verify_fail2ban_runtime(runner,"29872")
        self.assertTrue(all(c["status"]=="VERIFIED" for c in checks))
        checks=h.verify_fail2ban_runtime(runner,"22")
        self.assertEqual(checks[-1]["status"],"REVIEW")

    def test_audit_watch_exact_path_permissions_and_key(self):
        desired={"/etc/passwd":"vps_identity","/etc/group":"vps_identity"}
        self.assertEqual(h.verified_audit_watches("-w /etc/passwd -p wa -k vps_identity\n-w /etc/group -p w -k vps_identity\n",desired),{"/etc/passwd"})
        self.assertEqual(h.verified_audit_watches("-w /etc/passwd -p wa -k wrong\n",desired),set())

    def test_auditd_retains_existing_active_policy_and_checks_kernel(self):
        with tempfile.TemporaryDirectory() as tmp:
            rule=Path(tmp)/"local.rules";rule.write_text("local policy")
            runner=mock.Mock();runner.exists.return_value=True;runner.capture.side_effect=lambda a:"enabled" if a[1]=="is-enabled" else "active"
            runner.run.side_effect=lambda a,**kw: result(a,"enabled 1\nlost 0\n" if a[-1]=="-s" else "-w /etc/passwd -p wa -k test\n")
            with mock.patch.object(h,"AUDIT_RULES_FILE",rule),mock.patch.object(h,"prompt_yes_no",return_value=True):
                out=h.setup_auditd(runner,h.RunOptions(),h.SystemInfo(),mock.Mock())
            self.assertEqual(out.state,"PRESERVED");self.assertEqual(rule.read_text(),"local policy")


class AdoptedControlTests(Base):
    def test_fstab_only_changes_single_existing_tmpfs(self):
        original="UUID=disk / ext4 defaults 0 1\ntmpfs /dev/shm tmpfs rw,size=1G,exec,suid,dev 0 0 # retain\n"
        revised=h.protected_fstab(original,"/dev/shm")
        self.assertIn("UUID=disk / ext4 defaults 0 1",revised)
        self.assertIn("rw,size=1G,nodev,noexec,nosuid",revised)
        self.assertIn("# retain",revised)
        self.assertEqual(h.protected_fstab(revised,"/dev/shm"),revised)

    def test_fstab_refuses_missing_duplicate_non_tmpfs(self):
        self.assertIsNone(h.protected_fstab("","/tmp"))
        self.assertIsNone(h.protected_fstab("tmpfs /tmp tmpfs defaults 0 0\ntmpfs /tmp tmpfs defaults 0 0\n","/tmp"))
        self.assertIsNone(h.protected_fstab("UUID=x /tmp ext4 defaults 0 0\n","/tmp"))

    def test_mount_live_verification_and_persistent_readback(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"fstab";path.write_text("tmpfs /dev/shm tmpfs rw,size=1G 0 0\n")
            h.BACKUP=h.BackupManager(Path(tmp)/"backups",h.CommandRunner())
            runner=mock.Mock()
            with mock.patch.object(h,"FSTAB_PATH",path),mock.patch.object(h,"prompt_yes_no",return_value=True),mock.patch.object(h,"mount_record",side_effect=[("tmpfs",{"rw","size=1G"}),("tmpfs",{"rw","size=1G","nodev","nosuid","noexec"})]):
                checks=h.protect_mount(runner,"/dev/shm")
            self.assertTrue(all(c["status"]=="VERIFIED" for c in checks))
            self.assertIn("noexec",path.read_text())

    def test_mount_wrong_live_flags_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"fstab";runner=mock.Mock()
            h.BACKUP=mock.Mock()
            with mock.patch.object(h,"FSTAB_PATH",path),mock.patch.object(h,"prompt_yes_no",return_value=True),mock.patch.object(h,"mount_record",return_value=("tmpfs",{"rw","nodev"})),self.assertRaises(h.HardeningError):
                h.protect_mount(runner,"/dev/shm")

    def test_mount_missing_exact_target_never_remounts(self):
        runner=mock.Mock()
        with mock.patch.object(h,"mount_record",return_value=None):
            checks=h.protect_mount(runner,"/tmp")
        self.assertEqual(checks[0]["status"],"REVIEW")
        runner.run.assert_not_called()

    def test_protocol_dry_run_requires_exact_false_install(self):
        self.assertTrue(h.protocol_dry_run_blocks("install /bin/false\n"))
        self.assertTrue(h.protocol_dry_run_blocks("install /usr/bin/false\n"))
        self.assertFalse(h.protocol_dry_run_blocks("insmod /lib/modules/dccp.ko\n"))
        self.assertFalse(h.protocol_dry_run_blocks("install /bin/false || /bin/true\n"))

    def test_legacy_modules_are_registered_but_opt_in(self):
        for name in ("shared-memory","temporary-mounts","unused-protocols","core-limits","sudo-policy"):
            self.assertIn(name,h.MODULES);self.assertIn(name,h.EXPERIMENTAL)

    def test_generated_cron_scripts_parse_as_bash(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp)
            with mock.patch.multiple(h,LYNIS_CRON=base/"lynis",AIDE_CRON=base/"aide",RKHUNTER_CRON=base/"rootkit"):
                h.write_lynis_cron();h.write_aide_cron(mock.Mock());h.write_rootkit_cron()
            for path in base.iterdir():
                with self.subTest(script=path.name):
                    proc=subprocess.run(["bash","-n",str(path)],capture_output=True,text=True)
                    self.assertEqual(proc.returncode,0,proc.stderr)


if __name__=="__main__":
    unittest.main()
