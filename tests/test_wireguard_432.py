"""Pure/mock OCI VPN regressions; never execute real iptables or WireGuard."""
import base64
import contextlib
import io
import json
import pathlib
import tempfile
import time
from unittest import mock

from test_hardening import Base,h

KEY=base64.b64encode(b'\x01'*32).decode()
PEER=base64.b64encode(b'\x02'*32).decode()
OTHER=base64.b64encode(b'\x03'*32).decode()
PUBLIC=base64.b64encode(b'\x04'*32).decode()
NET="10.200.200.0/24"
CFG=h.wg_config_values("wg0","10.200.200.1/24",55251,"ens3")
OLD="-A INPUT -p udp -m udp --dport 51820 -j ACCEPT"
WEB="-A INPUT ! -i lo -p tcp -m multiport --dports 80,443 -j PORTFOLIO_WEB_GUARD"
SSH="-A INPUT -p tcp -m tcp --dport 29872 -j ACCEPT"
DENY="-A INPUT -j REJECT --reject-with icmp-host-prohibited"
DROP22="-A INPUT -p tcp -m tcp --dport 22 -m conntrack --ctstate NEW -j DROP"
FDENY="-A FORWARD -j REJECT --reject-with icmp-host-prohibited"
WGIN="-A FORWARD -i wg0 -j ACCEPT"
WGOUT="-A FORWARD -o wg0 -j ACCEPT"
NAT="-A POSTROUTING -s 10.200.200.0/24 -o ens3 -j MASQUERADE"
NEW="-A INPUT -p udp -m udp --dport 55251 -j ACCEPT"
FORWARD=h.wg_rule_spec(CFG,"FORWARD")[0]
LEGACY={
    ("filter","INPUT"):[WEB,OLD,DROP22,SSH,DENY],
    ("filter","FORWARD"):[FDENY,WGIN,WGOUT,WGIN,WGOUT],
    ("nat","POSTROUTING"):[NAT,NAT],
}

def persisted(chains=None):
    chains=LEGACY if chains is None else chains
    return "\n".join(["# fixture","*filter",":INPUT ACCEPT [0:0]",":FORWARD ACCEPT [0:0]",
        ":OUTPUT ACCEPT [0:0]",":PORTFOLIO_WEB_GUARD - [0:0]",*chains[("filter","INPUT")],
        *chains[("filter","FORWARD")],"-A PORTFOLIO_WEB_GUARD -j RETURN","COMMIT","*nat",
        ":PREROUTING ACCEPT [0:0]",":INPUT ACCEPT [0:0]",":OUTPUT ACCEPT [0:0]",":POSTROUTING ACCEPT [0:0]",
        *chains[("nat","POSTROUTING")],"COMMIT",""])

def config(hooks=False):
    text=f"# VPS Hardening v4.2 — WireGuard server\n[Interface]\nAddress = 10.200.200.1/24\nListenPort = 55251\nPrivateKey = {KEY}\n"
    if hooks:
        for k,v in h.wg_legacy_hooks(CFG).items():text+=f"{k} = {v}\n"
    return text+f"\n[Peer]\nPublicKey = {PEER}\nAllowedIPs = 10.200.200.2/32\n"

class FirewallRunner:
    """Model exact insertion/deletion and -S read-back without privileges."""
    def __init__(self,chains=LEGACY):
        self.chains={k:list(v) for k,v in chains.items()}
        self.calls=[]
        self.fail=None
    def run(self,args,**kwargs):
        args=list(args);self.calls.append(args)
        if args[:3]!=["iptables","-w","5"]:raise AssertionError(args)
        rest=args[3:];table="filter"
        if rest[:1]==["-t"]:table=rest[1];rest=rest[2:]
        op,chain=rest[:2];current=self.chains[(table,chain)]
        if op=="-S":
            return h.CommandResult(args,0,"\n".join(["-P "+chain+" ACCEPT",*current])+"\n")
        if self.fail==op:raise h.HardeningError("synthetic failure")
        if op=="-D":
            rule="-A "+chain+" "+" ".join(rest[2:])
            idx=next(i for i,v in enumerate(current) if h.wg_rule_key(v)==h.wg_rule_key(rule))
            current.pop(idx)
        elif op=="-I":
            current.insert(int(rest[2])-1,"-A "+chain+" "+" ".join(rest[3:]))
        else:raise AssertionError(args)
        return h.CommandResult(args,0)

class Undo:
    def __init__(self):self.actions=[]
    def register_undo(self,label,action):self.actions.append(action)
    def rollback(self):
        for action in reversed(self.actions):action()

class WireGuardRules(Base):
    def test_old_port_and_order_fixture(self):
        bad=persisted()
        good=h.wg_persisted_plan(bad,CFG,51820)
        self.assertNotIn(OLD,good)
        self.assertIn(NEW,good)
        self.assertLess(good.index(NEW),good.index(DENY))
        for rule in (WEB,SSH,DROP22,"-A PORTFOLIO_WEB_GUARD -j RETURN"):
            self.assertIn(rule,good)
        self.assertEqual(good.count(NAT),1)
        self.assertEqual(good.count(FDENY),1)
        self.assertNotIn(WGIN,good);self.assertNotIn(WGOUT,good)
        self.assertLess(good.index(FORWARD[0]),good.index(FDENY))
        self.assertLess(good.index(FORWARD[1]),good.index(FDENY))
        self.assertIn("! -d 169.254.0.0/16",good)
        self.assertEqual(h.wg_persisted_plan(good,CFG,51820),good)

    def test_never_retire_other_input_without_consent(self):
        self.assertIn(OLD,h.wg_persisted_plan(persisted(),CFG))

    def test_valid_existing_port_before_reject_kept(self):
        rules=[WEB,NEW,DROP22,SSH,DENY]
        self.assertEqual(h.wg_chain_plan(CFG,"INPUT",rules,"ACCEPT")[0],rules)

    def test_incorrect_existing_port_after_reject_moved_no_duplicates(self):
        rules=[WEB,DENY,NEW,NEW]
        after,_=h.wg_chain_plan(CFG,"INPUT",rules,"ACCEPT")
        self.assertEqual(after,[WEB,NEW,DENY])

    def test_normalize_state_order_and_implicit_udp_match(self):
        self.assertEqual(h.wg_rule_key(NEW),h.wg_rule_key(NEW.replace(" -m udp","")))
        self.assertEqual(h.wg_rule_key(FORWARD[0]),h.wg_rule_key(FORWARD[0].replace("NEW,RELATED,ESTABLISHED","RELATED,ESTABLISHED,NEW")))

    def test_custom_forward_and_nat_refused(self):
        for chain,row in (("FORWARD","-A FORWARD -i ens3 -j DROP"),("POSTROUTING","-A POSTROUTING -o docker0 -j MASQUERADE")):
            with self.subTest(chain=chain),self.assertRaises(h.HardeningError):
                h.wg_chain_plan(CFG,chain,[row],"DROP")

    def test_unrestricted_input_forward_refused(self):
        for chain in ("INPUT","FORWARD"):
            with self.subTest(chain=chain),self.assertRaises(h.HardeningError):
                h.wg_chain_plan(CFG,chain,[],"ACCEPT")

    def test_drop_policy_supported(self):
        self.assertEqual(h.wg_chain_plan(CFG,"FORWARD",[],"DROP")[0],FORWARD)

    def test_bad_saved_file_no_mutation(self):
        for broken in ("",persisted().replace("*nat","*unknown"),persisted().replace(":FORWARD ACCEPT",":FORWARD2 ACCEPT")):
            with self.subTest(text=broken[:10]),self.assertRaises(h.HardeningError):
                h.wg_persisted_plan(broken,CFG)

    def test_rollback_restores_exact_runtime_order_and_duplicates(self):
        runner=FirewallRunner();bm=Undo()
        for table,chain in h.WG_CHAINS:
            original=LEGACY[(table,chain)]
            after,owned=h.wg_chain_plan(CFG,chain,original,"ACCEPT",51820)
            h.wg_apply_chain(runner,bm,table,chain,original,after,owned)
            self.assertTrue(h.wg_rule_equal(runner.chains[(table,chain)],after))
        self.assertFalse(any("-F" in cmd for cmd in runner.calls))
        bm.rollback()
        self.assertEqual(runner.chains,LEGACY)

    def test_noop_has_no_mutations(self):
        runner=FirewallRunner();bm=Undo()
        original=[WEB,NEW,DENY]
        runner.chains[("filter","INPUT")]=original.copy()
        after,owned=h.wg_chain_plan(CFG,"INPUT",original,"ACCEPT")
        h.wg_apply_chain(runner,bm,"filter","INPUT",original,after,owned)
        self.assertEqual(runner.calls,[])

    def test_mutation_failure_rollback(self):
        runner=FirewallRunner();bm=Undo()
        after,owned=h.wg_chain_plan(CFG,"FORWARD",LEGACY[("filter","FORWARD")],"ACCEPT")
        runner.fail="-I"
        with self.assertRaises(h.HardeningError):
            h.wg_apply_chain(runner,bm,"filter","FORWARD",LEGACY[("filter","FORWARD")],after,owned)
        runner.fail=None;bm.rollback()
        self.assertEqual(runner.chains,LEGACY)

    def test_concurrent_change_refused(self):
        runner=FirewallRunner();bm=Undo()
        after,owned=h.wg_chain_plan(CFG,"INPUT",LEGACY[("filter","INPUT")],"ACCEPT",51820)
        runner.chains[("filter","INPUT")].insert(0,"-A INPUT -j DROP")
        with self.assertRaises(h.HardeningError):
            h.wg_apply_chain(runner,bm,"filter","INPUT",LEGACY[("filter","INPUT")],after,owned)
        self.assertEqual(bm.actions,[])

    def test_plan_validates_before_live_changes(self):
        runner=mock.Mock();runner.run.return_value=h.CommandResult([],1)
        with mock.patch.object(h,"wg_root_file",return_value=persisted()),self.assertRaises(h.HardeningError):
            h.wg_plan_firewall(runner,CFG,51820)
        self.assertEqual(runner.run.call_count,1)
        self.assertEqual(runner.run.call_args.args[0],["iptables-restore","--test"])

class WireGuardConfig(Base):
    def test_legacy_hooks_and_peers_recognized(self):
        cfg=h.wg_parse_config(config(True),"wg0","ens3")
        self.assertTrue(cfg["legacy_hooks"])
        self.assertEqual(cfg["peers"],{PEER:"10.200.200.2/32"})
        self.assertEqual(cfg["port"],55251)
        self.assertEqual(cfg["private_key"],KEY)

    def test_no_hooks_required_for_persistent_only(self):
        self.assertFalse(h.wg_parse_config(config(),"wg0","ens3")["legacy_hooks"])

    def test_custom_hooks_and_save_config_refused(self):
        for entry in ("PostUp = touch /tmp/no","SaveConfig = true","Table = off"):
            with self.subTest(entry=entry),self.assertRaises(h.HardeningError):
                h.wg_parse_config(config().replace("[Peer]",entry+"\n[Peer]"),"wg0","ens3")

    def test_custom_peer_preshared_key_refused(self):
        with self.assertRaises(h.HardeningError):
            h.wg_parse_config(config()+f"PresharedKey = {OTHER}\n","wg0","ens3")

    def test_invalid_and_duplicate_peer_addresses_refused(self):
        for address in ("0.0.0.0/0","10.200.200.1/32","10.200.200.255/32","10.0.0.2/32","10.200.200.2/24"):
            with self.subTest(address=address),self.assertRaises(h.HardeningError):
                h.wg_parse_config(config().replace("10.200.200.2/32",address),"wg0","ens3")
        with self.assertRaises(h.HardeningError):
            h.wg_parse_config(config()+f"\n[Peer]\nPublicKey = {OTHER}\nAllowedIPs = 10.200.200.2/32\n","wg0","ens3")

    def test_bad_key_and_invalid_vpn_network(self):
        self.assertFalse(h.wg_public_key("not a key"))
        self.assertFalse(h.wg_public_key(base64.b64encode(bytes(32)).decode()))
        for addr in ("169.254.0.1/24","127.0.0.1/24","8.8.8.1/24","10.200.200.0/24"):
            with self.subTest(addr=addr),self.assertRaises(h.HardeningError):
                h.wg_config_values("wg0",addr,55251,"ens3")

    def test_runtime_peer_drift_refused_before_edit(self):
        cfg=h.wg_parse_config(config(),"wg0","ens3")
        runner=mock.Mock()
        runner.capture.side_effect=lambda argv,**kw: {"systemctl":"active"}.get(argv[0], "wg0" if argv[-1]=="interfaces" else "55251")
        with mock.patch.object(h,"wg_live_peers",return_value={OTHER:"10.200.200.2/32"}),self.assertRaises(h.HardeningError):
            h.wg_verify_runtime(runner,cfg)

    def test_port_collision_and_negative_retirement(self):
        runner=mock.Mock()
        runner.run.return_value=h.CommandResult([],0,"UNCONN 0 0 0.0.0.0:51820 0.0.0.0:*\n")
        with mock.patch.object(h,"prompt_input",return_value="51820"),self.assertRaises(h.HardeningError):
            h.wg_obsolete_port(runner,55251)

    def test_route_conflict_and_existing_connected_route(self):
        runner=mock.Mock()
        runner.run.return_value=h.CommandResult([],0,json.dumps([{"dst":"10.200.200.0/24","dev":"ens3"}]))
        with self.assertRaises(h.HardeningError):h.wg_check_overlap(runner,CFG)
        runner.run.return_value=h.CommandResult([],0,json.dumps([{"dst":"10.200.200.0/24","dev":"wg0"}]))
        h.wg_check_overlap(runner,CFG,existing=True)

    def test_peer_add_preserves_old_and_never_generates_keys(self):
        runner=mock.Mock();cfg=h.wg_parse_config(config(),"wg0","ens3");bm=Undo();writes=[]
        with mock.patch.multiple(h,wg_root_file=mock.Mock(side_effect=lambda *a,**k:writes[-1] if writes else config()),
                atomic_write=mock.Mock(side_effect=lambda path,data,mode:writes.append(data)),wg_live_peers=mock.Mock(return_value=cfg["peers"]),
                wg_verify_runtime=mock.Mock(),backup=mock.Mock(return_value=bm),prompt_input=mock.Mock(return_value=OTHER),
                prompt_yes_no=mock.Mock(return_value=True)),contextlib.redirect_stdout(io.StringIO()) as out:
            result=h.wg_peer_edit(runner,pathlib.Path("wg0.conf"),config(),cfg,PUBLIC,"2")
        self.assertEqual(result.state,"VERIFIED")
        self.assertEqual(h.wg_parse_config(writes[-1],"wg0","ens3")["peers"],{PEER:"10.200.200.2/32",OTHER:"10.200.200.3/32"})
        self.assertEqual(runner.run.call_args.args[0],["wg","set","wg0","peer",OTHER,"allowed-ips","10.200.200.3/32"])
        self.assertNotIn(KEY,out.getvalue())
        bm.rollback()
        self.assertEqual(runner.run.call_args.args[0],["wg","set","wg0","peer",OTHER,"remove"])

    def test_peer_removal_preserves_other_membership(self):
        text=config()+f"\n[Peer]\nPublicKey = {OTHER}\nAllowedIPs = 10.200.200.3/32\n"
        cfg=h.wg_parse_config(text,"wg0","ens3");runner=mock.Mock();bm=Undo();writes=[]
        with mock.patch.multiple(h,wg_root_file=mock.Mock(side_effect=lambda *a,**k:writes[-1] if writes else text),
                atomic_write=mock.Mock(side_effect=lambda p,d,m:writes.append(d)),wg_live_peers=mock.Mock(return_value=cfg["peers"]),
                wg_verify_runtime=mock.Mock(),backup=mock.Mock(return_value=bm),
                prompt_input=mock.Mock(side_effect=["1","REMOVE 10.200.200.2/32"])),contextlib.redirect_stdout(io.StringIO()):
            result=h.wg_peer_edit(runner,pathlib.Path("wg0.conf"),text,cfg,PUBLIC,"3")
        self.assertEqual(result.state,"VERIFIED")
        self.assertEqual(h.wg_parse_config(writes[-1],"wg0","ens3")["peers"],{OTHER:"10.200.200.3/32"})
        bm.rollback()
        self.assertEqual(runner.run.call_args.args[0],["wg","set","wg0","peer",PEER,"allowed-ips","10.200.200.2/32"])

    def test_handshake_only_not_verified(self):
        runner=mock.Mock();cfg=h.wg_parse_config(config(),"wg0","ens3")
        runner.run.side_effect=[h.CommandResult([],0,f"{PEER} 100 0\n"),h.CommandResult([],0,f"{PEER} {int(time.time())}\n"),h.CommandResult([],0,f"{PEER} 200 0\n")]
        with mock.patch.object(h,"prompt_yes_no",return_value=True),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(h.wg_peer_test(runner,cfg)["status"],"REVIEW")

    def test_no_operator_test_not_verified(self):
        with mock.patch.object(h,"prompt_yes_no",return_value=False),contextlib.redirect_stdout(io.StringIO()):
            runner=mock.Mock();runner.run.return_value=h.CommandResult([],0,"")
            self.assertEqual(h.wg_peer_test(runner,CFG)["status"],"REVIEW")

    def test_success_requires_bidirectional_counter_increase(self):
        runner=mock.Mock();cfg=h.wg_parse_config(config(),"wg0","ens3")
        runner.run.side_effect=[h.CommandResult([],0,f"{PEER} 100 100\n"),
                                h.CommandResult([],0,f"{PEER} {int(time.time())}\n"),
                                h.CommandResult([],0,f"{PEER} 200 200\n")]
        with mock.patch.object(h,"prompt_yes_no",return_value=True),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(h.wg_peer_test(runner,cfg)["status"],"OPERATOR")

    def test_repair_migrates_exact_legacy_hooks_without_keys_or_restart(self):
        text=config(True);cfg=h.wg_parse_config(text,"wg0","ens3");runner=mock.Mock();writes=[]
        runner.capture.return_value="enabled"
        with mock.patch.multiple(h,wg_firewall_preflight=mock.Mock(),wg_check_overlap=mock.Mock(),
                wg_verify_runtime=mock.Mock(return_value=PUBLIC),wg_obsolete_port=mock.Mock(return_value=51820),
                wg_plan_firewall=mock.Mock(return_value=("old","new",[])),wg_apply_firewall=mock.Mock(),
                wg_enable_forwarding=mock.Mock(),wg_root_file=mock.Mock(side_effect=lambda *a,**k:writes[-1] if writes else text),
                atomic_write=mock.Mock(side_effect=lambda p,d,m:writes.append(d)),wg_result=mock.Mock(return_value=h.outcome("review","REVIEW")),
                prompt_yes_no=mock.Mock(return_value=True),print_cloud_guidance=mock.Mock()):
            h.wg_repair(runner,h.SystemInfo(),pathlib.Path("wg0.conf"),text,cfg)
        parsed=h.wg_parse_config(writes[-1],"wg0","ens3")
        self.assertFalse(parsed["legacy_hooks"])
        self.assertEqual(parsed["private_key"],KEY)
        self.assertEqual(parsed["peers"],cfg["peers"])
        runner.run.assert_not_called()

class WireGuardHealth(Base):
    def test_port_drift_is_warning_even_with_forward_rules(self):
        installed={("filter","INPUT"):[WEB,OLD,SSH,DENY],("filter","FORWARD"):[*FORWARD,FDENY],("nat","POSTROUTING"):[NAT]}
        runner=FirewallRunner(installed)
        orig_run=runner.run
        def run(args,**kw):
            if args==["wg","show","all","listen-port"]:return h.CommandResult(args,0,"wg0 55251\n")
            if args[:6]==["ip","-j","-4","addr","show","dev"]:return h.CommandResult(args,0,json.dumps([{"addr_info":[{"family":"inet","local":"10.200.200.1","prefixlen":24}]}]))
            if args==["ip","-j","-4","route","show","default"]:return h.CommandResult(args,0,'[{"dev":"ens3"}]')
            return orig_run(args,**kw)
        runner.run=run
        runner.capture=lambda args:"enabled" if args[0]=="systemctl" else "1"
        with mock.patch.object(h,"wg_root_file",return_value=persisted(installed)):
            rows=h.vpn_firewall_health(runner)
        by_name={row["control"]:row for row in rows}
        self.assertEqual(by_name["VPN UDP access"]["status"],"WARN")
        self.assertEqual(by_name["VPN forwarding"]["status"],"OK")
        self.assertEqual(by_name["VPN firewall persistence"]["status"],"WARN")
        self.assertNotIn("55251",json.dumps(rows))
        self.assertNotIn("10.200.200.",json.dumps(rows))

    def test_health_allowlist_rejects_changes(self):
        runner=h.HealthRunner()
        for args in (["wg","set","wg0","listen-port","22"],["iptables","-I","INPUT","1","-j","ACCEPT"],["ip","-j","-4","addr","show","dev","../secret"]):
            with self.subTest(args=args),self.assertRaises(h.HardeningError):runner.run(args)
